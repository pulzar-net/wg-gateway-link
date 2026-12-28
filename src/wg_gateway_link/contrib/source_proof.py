"""Source proof: which address a device's own connection came from.

A plugin, off by default:

    GATEWAY_LINK_PLUGINS=wg_gateway_link.contrib.source_proof
    NETGUARD_ALLOW_INBOUND="tun*:5201"

Some links into a site cannot be dialed: a cellular modem in router mode
answers at its own address and passes nothing in. The other direction still
works when the network carries a device's own connections to this pod and
puts the modem's address on them. So the caller hands the device a token,
the device fetches

    http://<this pod's address on that interface>:5201/p/<token>

through the link, and this records the address the token came from. The
caller then asks (POST /source-proof) and trusts the link when the answer is
the address it expected. It is TCP for a reason: an address is recorded only
after a handshake whose reply went to it, so a source cannot be forged the
way a datagram's can.

Anything behind the modem can send from its address too, and could relay a
token issued to another device. Count this proof only where no one else can
name that address.

The listener answers one fixed-length path and nothing else, keeps a token
for ten minutes, holds at most a few thousand and eight from any one
address, and drops a connection silent for five seconds. It runs once per
pod: a second worker finds the port taken and asks the first through
loopback, as every route does (/seen/<token> answers loopback only).

    SOURCE_PROOF_PORT        the listener's port (5201)
    SOURCE_PROOF_INTERFACE   the interface-name prefix whose first address
                             goes in the url (tun)
"""

import errno
import fcntl
import ipaddress
import json
import logging
import os
import re
import socket
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.request import urlopen

from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse

from ..http_api import Model

log = logging.getLogger(__name__)

PORT = int(os.getenv('SOURCE_PROOF_PORT', '5201'))
INTERFACE = os.getenv('SOURCE_PROOF_INTERFACE', 'tun').strip()
KEEP = 600
LIMIT = 4096
# Tokens one address may hold at once: one source sending garbage cannot push
# every other device's proof out of LIMIT.
PER_SOURCE = 8
TOKEN = re.compile(r'[0-9a-f]{64}')

_seen = {}
_lock = threading.Lock()
_server = None


def record(token, address, now=None):
    """Note that `token` arrived from `address`; the latest arrival wins."""
    now = time.monotonic() if now is None else now
    with _lock:
        for stale in [t for t, (_, at) in _seen.items() if now - at > KEEP]:
            del _seen[stale]
        _seen.pop(token, None)
        own = [t for t, (a, _) in _seen.items() if a == address]
        if len(own) >= PER_SOURCE:
            del _seen[min(own, key=lambda t: _seen[t][1])]
        if len(_seen) >= LIMIT:
            del _seen[min(_seen, key=lambda t: _seen[t][1])]
        _seen[token] = (address, now)


def sent_from(token, now=None):
    """The address `token` last arrived from within KEEP, or None."""
    now = time.monotonic() if now is None else now
    with _lock:
        hit = _seen.get(token)
    return hit[0] if hit and now - hit[1] <= KEEP else None


class _Handler(BaseHTTPRequestHandler):
    server_version = 'source-proof'
    sys_version = ''
    # A connection that sends nothing is dropped, not held.
    timeout = 5

    def log_message(self, fmt, *args):  # noqa: N802 -- http.server's name
        log.debug('%s %s', self.client_address[0], fmt % args)

    def _answer(self, status, body=None):
        data = json.dumps(body).encode() if body is not None else b''
        self.send_response(status)
        self.send_header('Content-Length', str(len(data)))
        if data:
            self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802 -- http.server's name
        kind, _, token = self.path.lstrip('/').partition('/')
        if not TOKEN.fullmatch(token):
            return self._answer(404)
        client = self.client_address[0]
        if kind == 'p':
            record(token, client)
            log.info('source proof %s… from %s', token[:8], client)
            return self._answer(204)
        if kind == 'seen' and ipaddress.ip_address(client).is_loopback:
            return self._answer(200, {'from': sent_from(token)})
        return self._answer(404)


def start(port=PORT):
    """Serve on every address in a daemon thread; None when another worker
    of this pod already does."""
    try:
        server = ThreadingHTTPServer(('0.0.0.0', port), _Handler)
    except OSError as e:
        if e.errno == errno.EADDRINUSE:
            log.info('source proof: :%s is served by another worker', port)
            return None
        raise
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, name='source-proof', daemon=True).start()
    log.info('source proof listening on :%s', port)
    return server


def ask(token, port=PORT):
    """The address `token` arrived from, through the listener, or None."""
    with urlopen(f'http://127.0.0.1:{port}/seen/{token}', timeout=3) as answer:
        return json.load(answer).get('from')


_SIOCGIFADDR = 0x8915


def interface_address(prefix=INTERFACE):
    """This pod's IPv4 address on the first interface named `prefix`*, or None."""
    if not prefix:
        return None
    for _, name in socket.if_nameindex():
        if not name.startswith(prefix):
            continue
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            try:
                packed = struct.pack('256s', name.encode()[:15])
                answer = fcntl.ioctl(s.fileno(), _SIOCGIFADDR, packed)
            except OSError:
                continue
        return socket.inet_ntoa(answer[20:24])
    return None


class SourceProofIn(Model):
    token: Any = None


def register(link):
    @link.on_startup
    def _start():
        global _server
        _server = start()

    @link.on_shutdown
    def _stop():
        global _server
        if _server is not None:
            _server.shutdown()
            _server = None

    @link.health_fields
    def _health():
        return {'sourceProof': {'port': PORT, 'address': interface_address()}}

    @link.router.post('/source-proof')
    async def source_proof(body: SourceProofIn):
        """Where a token arrived from, and where a device sends it.

        Body {token} (64 hex). Answers {from, url}: `from` the address the
        token came from in the last ten minutes, or null; `url` what a device
        fetches through its link to send it, or null with no such interface.
        """
        token = body.token if isinstance(body.token, str) else ''
        if not TOKEN.fullmatch(token):
            return JSONResponse({'error': 'Malformed token.'}, status_code=400)
        try:
            sent = await run_in_threadpool(ask, token)
        except OSError as e:
            log.warning('source proof listener did not answer: %s', e)
            return JSONResponse({'error': 'The source proof listener is not running.'},
                                status_code=503)
        address = interface_address()
        url = f'http://{address}:{PORT}/p/{token}' if address else None
        return {'from': sent, 'url': url}
