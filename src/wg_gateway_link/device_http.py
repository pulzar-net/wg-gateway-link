"""HTTP to a device's own web UI: connection pools, TLS, and no shared cookies.

Every pool here refuses to keep cookies. A requests.Session stores each
Set-Cookie it sees and sends it on its next request to the same host when
that request has no Cookie header of its own, so one shared pool would hand
one person's device session to the next person who opened that device. The
device's cookies belong to the browser that was given them, or to that
session's sealed jar (jar.py), and to nothing else.
"""

import http.cookiejar
import os
import re
import ssl
import threading

import requests
import urllib3

# A device's console is reached over the tunnel with its own self-signed
# certificate unless it holds one from your console CA (below); urllib3 would
# otherwise log a warning per proxied asset.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# A few connections per gateway, waited for, not one per request: the browser
# asks for a page's chunks at once, and a small device does its TLS handshakes
# one after another. Four handshakes, and the rest of the page queues on them.
UI_CONNECTIONS = 4

# The console CA's certificate. A device whose console holds a certificate
# from it is reached with that certificate checked, against the name the
# caller sends as X-Gateway-Ui-Verify (mgmtUiVerify). Unset: such a request is
# refused rather than downgraded to an unchecked connection.
CONSOLE_CA = os.getenv('CONSOLE_CA_CERT_FILE', '').strip() or None
CONSOLE_NAME = re.compile(os.getenv('CONSOLE_NAME_PATTERN', r'[0-9a-f]{16}\.gateway\.internal'))


class NoCookies(http.cookiejar.DefaultCookiePolicy):
    def set_ok(self, cookie, request):
        return False

    def return_ok(self, cookie, request):
        return False


def cookieless(session):
    session.cookies.set_policy(NoCookies())
    return session


def _pooled():
    session = cookieless(requests.Session())
    for scheme in ('https://', 'http://'):
        session.mount(scheme, requests.adapters.HTTPAdapter(
            pool_connections=64, pool_maxsize=UI_CONNECTIONS, pool_block=True))
    return session


class NamedAdapter(requests.adapters.HTTPAdapter):
    """A pool that checks the certificate against a name, not the address:
    the address is the tunnel's and changes, the name does not."""

    def __init__(self, name):
        self._name = name
        super().__init__(pool_connections=4, pool_maxsize=UI_CONNECTIONS, pool_block=True)

    def init_poolmanager(self, *args, **kwargs):
        kwargs['assert_hostname'] = self._name
        kwargs['server_hostname'] = self._name
        super().init_poolmanager(*args, **kwargs)


shared = _pooled()
_named = {}
_named_lock = threading.Lock()


class NoConsoleCA(Exception):
    """A checked console was asked for and no CA is configured."""


def console_name(value):
    value = (value or '').strip()
    return value if CONSOLE_NAME.fullmatch(value) else None


def session_for(name, pooled=None):
    """(session, verify) for a console that must present `name`, or the
    shared pool and no check when it need not."""
    if not name:
        return (pooled or shared), False
    if not CONSOLE_CA:
        raise NoConsoleCA('This device presents a console certificate, and no console CA is '
                          'configured (CONSOLE_CA_CERT_FILE).')
    with _named_lock:
        session = _named.get(name)
        if session is None:
            session = cookieless(requests.Session())
            session.mount('https://', NamedAdapter(name))
            _named[name] = session
    return session, CONSOLE_CA


class _NamedContext(ssl.SSLContext):
    """Checks the console's certificate against its name, not the tunnel
    address a socket client would otherwise send."""

    console_name = None

    def wrap_socket(self, sock, *args, server_hostname=None, **kwargs):
        return super().wrap_socket(sock, *args, server_hostname=self.console_name, **kwargs)


def tls_context(name):
    """An SSL context for a WebSocket to a console that must present `name`,
    or None when it need not (the caller then takes the device's own)."""
    if not name:
        return None
    if not CONSOLE_CA:
        raise NoConsoleCA('This device presents a console certificate, and no console CA is '
                          'configured (CONSOLE_CA_CERT_FILE).')
    context = _NamedContext(ssl.PROTOCOL_TLS_CLIENT)
    context.console_name = name
    context.load_verify_locations(CONSOLE_CA)
    return context


def single():
    """A cookieless session for one request (a LAN device: its connection
    is closed once answered)."""
    return cookieless(requests.Session())
