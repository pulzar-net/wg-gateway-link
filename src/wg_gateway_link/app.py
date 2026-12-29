"""gateway-link: the one service inside a WireGuard management network.

It holds the route to the gateways and works it: run a command, open an
interactive shell or an SSH channel, reverse-proxy a gateway's (or a LAN
device's) own web UI, relay a WebSocket or a TCP forward, and keep the
WireGuard hub's peer set.

What it deliberately is not:

  * It has no database. The caller holds the gateway records and passes the
    connection details in with each request.
  * It has no users or organizations. A separate decision service decides
    who may do what; by the time a request lands here that decision is made.
    The request carries that service's OIDC client-credentials token (auth.py).
  * It is not reachable from the internet. Only the decision service calls it.

Keeping it this small is the point: the internet-facing service must not be
able to reach the gateway network, and this one can reach it but has almost
no surface of its own. Every address it is given passes reach.py first.
"""

import asyncio
import base64
import binascii
import contextlib
import ipaddress
import itertools
import json
import logging
import os
import re
import socket
import ssl
import threading
import time
from typing import Any

import anyio
import paramiko
import requests
import simple_websocket
import urllib3
from fastapi import APIRouter, Depends, Request, WebSocket
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException
from starlette.responses import HTMLResponse, Response, StreamingResponse

from . import audit, credentials, device_http, ephemeral, error_page, http_api, logs, models
from . import jar as jars
from . import openbao, plugins, recipes, reach, rotation, socks, tunnel_speed
from . import ssh_frames as frames
from .auth import authorized, caller
from .credentials import CredentialError
from .http_api import JSON, Model
from .reach import GATEWAY_VPN_CIDRS, HUB_ADDRESS, UnreachableHost
from .reach import check as check_reachable
from .ssh import (CredentialsNeeded, HostKeyMismatch, HostKeysMissing, execute, open_channel,
                  open_lan_shell, open_shell, run_command)
from .ssh import connect as ssh_connect
from .telnet import AutoLogin, open_lan_telnet

logs.setup('wg-gateway-link', audit=('wg_gateway_link.audit',),
           level=os.getenv('LOG_LEVEL', 'INFO'))
log = logging.getLogger('wg-gateway-link')

# The caller tells this service's own failures from a device's answers by this
# header, which a device's own answers never carry: a device's 404 is its
# page, ours is not.
ERROR_HEADER = os.getenv('ERROR_HEADER', 'X-Gateway-Link-Error')
NETWORK = os.getenv('GATEWAY_LINK_NETWORK', '')
HUB_ENABLED = os.getenv('WIREGUARD_HUB', '1') != '0'
# What the `tui` socket runs instead of a login shell: the gateway's own
# console program. Unset, the socket is refused.
TUI_COMMAND = os.getenv('GATEWAY_TUI_COMMAND', '').strip()

_jar = jars.Jar()
credentials.once = _jar.once
_sweeping = threading.Event()


def _sweep():
    """Sign idle sessions out of their devices, so a device with few session
    slots gets them back."""
    rounds = 0
    while not _sweeping.wait(15):
        rounds += 1
        try:
            for _name, record in _jar.idle_expired():
                _sign_out(record, 'idle')
        except Exception:  # noqa: BLE001 -- the store away; next round
            log.warning('session sweep failed', exc_info=True)
        # Identity records a grant login left (each is removed at once; this
        # takes what a crash between login and removal left), every 10 minutes.
        if rounds % 40 == 0 and openbao.enabled() and openbao.cleaner.configured():
            try:
                removed = openbao.cleaner.sweep()
                if removed:
                    log.info('removed %d identity records left by grant logins', removed)
            except Exception as e:  # noqa: BLE001 -- OpenBao away; next round
                log.warning('identity sweep failed: %s', type(e).__name__)


@contextlib.asynccontextmanager
async def _lifespan(_app):
    for fn in _link.startup:
        await run_in_threadpool(fn)
    sweeper = threading.Thread(target=_sweep, name='session-sweeper', daemon=True)
    sweeper.start()
    if socks.ENABLED:
        await run_in_threadpool(socks.start)
    yield
    _sweeping.set()
    if socks.ENABLED:
        await run_in_threadpool(socks.stop)
    for fn in _link.shutdown:
        await run_in_threadpool(fn)


# Its own rate: the UI proxy carries every asset of a page.
# No generated docs: spec/openapi.yaml is the description, and nothing here is public.
app = http_api.create('wg-gateway-link', rate='3000/minute', lifespan=_lifespan,
                      docs_url=None, redoc_url=None, openapi_url=None)
# Every route but /health. The sockets check the same token themselves, after
# the upgrade, so a refusal can be a red line in a terminal.
guarded = APIRouter(dependencies=[Depends(caller)])

# A gateway's console: pooled, a few connections per gateway (device_http).
_ui_session = device_http.shared


def _one_shot(method, url, **kwargs):
    """A device on a gateway's LAN (no model): a connection per request,
    closed when it is answered. A microcontroller serves a few clients at
    once, and a pool's idle connections would hold every slot."""
    with device_http.single() as session:
        return session.request(method, url, **kwargs)


class _AssetCache:
    """A console's build output, kept here after its first trip.

    Every web UI open may be a new host, so the browser never has these
    cached and asks the device for all of it every time, over the tunnel.
    The console's chunks are named by a hash of their content and served
    `immutable`, so one copy answers for every device on that build. Keyed by
    model as well as path, so two vendors' UIs cannot answer for each other,
    and by encoding. Bounded, oldest out first; per process.
    """

    LIMIT = 64 * 1024 * 1024
    LARGEST = 4 * 1024 * 1024
    NAME = re.compile(r'assets/[\w.-]+-[\w-]{8,}\.(?:js|css|woff2?|svg|png)')

    def __init__(self):
        self._entries = {}
        self._size = 0
        self._lock = threading.Lock()

    def key(self, model, path, request):
        if request.method != 'GET' or request.query_params or not self.NAME.fullmatch(path):
            return None
        gzip = 'gzip' in (request.headers.get('Accept-Encoding') or '')
        return (model or '', path, gzip)

    def get(self, key):
        with self._lock:
            entry = self._entries.pop(key, None)
            if entry is not None:
                self._entries[key] = entry
            return entry

    def put(self, key, headers, body):
        if len(body) > self.LARGEST:
            return
        with self._lock:
            if key in self._entries:
                return
            self._entries[key] = (headers, body)
            self._size += len(body)
            while self._size > self.LIMIT:
                _, (_, old) = self._entries.pop(next(iter(self._entries)))
                self._size -= len(old)


_assets = _AssetCache()


def _failure(request, case, message=None, status=None):
    """One of this service's own errors: JSON for a caller, the error page for
    a browser, both marked with ERROR_HEADER."""
    status = status or error_page.status_of(case)
    headers = {ERROR_HEADER: case}
    if error_page.wants_html(request.headers.get('Accept')):
        return HTMLResponse(error_page.render(case), status_code=status, headers=headers)
    return JSON({'error': message or error_page.CASES[case][2]}, status_code=status,
                headers=headers)


@app.exception_handler(HTTPException)
async def _http_error(request, e):
    if e.status_code == 404 and e.detail == 'Not Found':
        return _failure(request, 'not_found')
    return http_api.http_error(request, e)


@app.exception_handler(Exception)
async def _internal(request, e):
    log.error('unhandled error on %s', request.url.path, exc_info=e)
    return _failure(request, 'internal')


@app.exception_handler(CredentialsNeeded)
@app.exception_handler(HostKeysMissing)
async def _handle_ssh_setup(_request, e):
    return JSON({'error': str(e)}, status_code=409)


def _mismatch(e):
    return {'host': e.host, 'port': e.port, 'expected': e.expected,
            'presented': e.presented, 'presentedKey': e.presented_key}


# The one SSH failure a person can act on (ssh.HostKeyMismatch): the
# fingerprints ride along, and the presented key, so accepting it does not
# mean a second connection to a host that may by then present a third.
@app.exception_handler(HostKeyMismatch)
async def _handle_host_key(_request, e):
    return JSON({'error': str(e), 'hostKeyMismatch': _mismatch(e)}, status_code=409)


@app.exception_handler(paramiko.AuthenticationException)
async def _handle_ssh_auth(_request, e):
    return JSON({'error': 'The gateway refused the credentials offered.'}, status_code=502)


@app.exception_handler(paramiko.SSHException)
async def _handle_ssh(_request, e):
    return JSON({'error': f'SSH to the gateway failed: {e}'}, status_code=502)


@app.exception_handler(CredentialError)
async def _handle_credential(_request, e):
    return JSON({'error': str(e)}, status_code=400)


@app.exception_handler(device_http.NoConsoleCA)
async def _handle_console_ca(request, e):
    return _failure(request, 'unavailable', str(e), 409)


# A connect that never gets an SSH banner (dropped, refused, no route) raises
# at the socket layer, below every paramiko exception. Caught only around the
# SSH call sites: a disk error elsewhere is not "the gateway is off".
_NO_ANSWER = ('No answer from the gateway: it is off, or this server has no '
              'route to the management network.')

# Hop-by-hop headers are not forwarded when proxying.
_HOP_BY_HOP = {
    'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
    'te', 'trailers', 'transfer-encoding', 'upgrade', 'content-encoding',
    'content-length', 'host',
}

# What carries the caller's own credentials on this hop, from a service's
# internal auth or an auth proxy in front: never the device's to see.
_CALLER_ONLY = {
    'authorization', 'cookie', 'x-internal-token', 'x-api-key', 'x-forwarded-access-token',
    'x-auth-request-access-token', 'x-auth-request-user', 'x-auth-request-email',
    'x-forwarded-user', 'x-forwarded-email',
}

# What a device's answer keeps on its way back. Its body passes through as it
# arrived, so its encoding and length are still true.
_RESPONSE_DROP = _HOP_BY_HOP - {'content-encoding', 'content-length'}

# How long ui_proxy waits for the answer once a body is sent: a device checks
# an uploaded firmware image before it replies.
_UPLOAD_READ_TIMEOUT = 300

# How long a body may stall while it is sent. urllib3 sends the whole body
# under the connect timeout, so a page's 20 seconds would abort a firmware
# image the first time a slow link paused.
_UPLOAD_WRITE_TIMEOUT = 120


class _SizedBody:
    """The incoming body, passed on as it arrives with its length intact.

    Not read whole first: that would hold a firmware image in this process.
    And not a bare iterator: requests sends a body it cannot measure as
    chunked, and small device web servers read only Content-Length. __len__
    is what requests measures. read() runs on requests' thread and takes the
    ASGI body chunk by chunk from the event loop, never past the declared
    length.
    """

    def __init__(self, request, length, loop):
        self._chunks = request.stream()
        self._loop = loop
        self._length = length
        self._left = length
        self._held = b''

    def __len__(self):
        return self._length

    async def _next(self):
        try:
            return await self._chunks.__anext__()
        except StopAsyncIteration:
            return b''

    def read(self, size=-1):
        if self._left <= 0:
            return b''
        want = self._left if size is None or size < 0 else min(size, self._left)
        while len(self._held) < want:
            chunk = asyncio.run_coroutine_threadsafe(self._next(), self._loop).result()
            if not chunk:
                break
            self._held += chunk
        chunk, self._held = self._held[:want], self._held[want:]
        self._left -= len(chunk)
        return chunk


def _without_our_cookie(value):
    """A Cookie header with gateway-link's own session cookie taken out."""
    kept = [part for part in (value or '').split(';')
            if part.strip() and part.strip().split('=', 1)[0] != jars.COOKIE]
    return '; '.join(p.strip() for p in kept) or None


def _device_headers(request):
    """What the device's own web server is sent.

    Never our Authorization: on this hop it is the caller's service token,
    and a device is the least trusted thing in the path. The device's own
    Authorization, when the browser sent one, arrives as
    X-Gateway-Authorization and is put back here. Never gateway-link's own
    session cookie either.
    """
    headers = {
        k.title(): v for k, v in request.headers.items()
        if k not in _HOP_BY_HOP and not k.startswith('x-gateway-') and k not in _CALLER_ONLY
    }
    cookie = _without_our_cookie(request.headers.get('cookie'))
    if cookie:
        headers['Cookie'] = cookie
    device_authorization = request.headers.get('X-Gateway-Authorization')
    if device_authorization:
        headers['Authorization'] = device_authorization
    return headers


async def _body(request):
    """What is passed on as the device's request body, and how."""
    declared = request.headers.get('content-length')
    if declared is None:
        return (await request.body()) or None
    length = int(declared)
    return _SizedBody(request, length, asyncio.get_running_loop()) if length else None


def _target(body):
    """Connection details for one gateway, as the caller supplied them.

    Validated here rather than trusted: this process holds the route, so the
    check belongs where the capability is.
    """
    host = check_reachable(body.get('mgmtHost'))
    port = body.get('mgmtUiPort')
    if port not in (None, ''):
        try:
            port = int(port)
        except (TypeError, ValueError):
            raise UnreachableHost('mgmtUiPort is a port number') from None
        if not 1 <= port <= 65535:
            raise UnreachableHost('mgmtUiPort is a port number')
    scheme = body.get('mgmtUiScheme') or 'http'
    if scheme not in ('http', 'https'):
        raise UnreachableHost('mgmtUiScheme is http or https')
    return {
        'mgmt_host': str(host),
        'mgmt_ssh_port': int(body.get('mgmtSshPort') or 22),
        'mgmt_ui_port': port or None,
        'mgmt_ui_scheme': scheme,
        'model': body.get('model'),
        # The name its console certificate must carry, when it holds one from
        # the console CA; otherwise empty.
        'mgmt_ui_verify': device_http.console_name(body.get('mgmtUiVerify')),
        'ssh_user': (body.get('sshUser') or '').strip() or None,
        # "ssh-ed25519 AAAA..." as the gateway itself reported it, or nothing
        # (then the known_hosts file is consulted).
        'ssh_host_key': (body.get('sshHostKey') or '').strip() or None,
        # A certificate for a key this pod made (POST /ssh/keys).
        'ssh_key_id': (body.get('sshKeyId') or '').strip() or None,
        'ssh_certificate': (body.get('sshCertificate') or '').strip() or None,
        # False: the gateway is never offered the fleet key.
        'fleet_key': body.get('fleetKey') not in (False, 'false', '0'),
    }


def _interfaces():
    """Interface names in this pod's network namespace, the sidecars' too."""
    try:
        return [name for _, name in socket.if_nameindex()]
    except OSError:
        return []


class GatewayTarget(Model):
    """How to reach one gateway, as the caller sends it with each call."""
    mgmtHost: Any = None
    mgmtSshPort: Any = None
    mgmtUiPort: Any = None
    mgmtUiScheme: Any = None
    model: Any = None
    mgmtUiVerify: Any = None
    sshUser: Any = None
    sshHostKey: Any = None
    sshKeyId: Any = None
    sshCertificate: Any = None
    fleetKey: Any = None


class Credentialed(GatewayTarget):
    """A target, and optionally a credential block and audit context."""
    credential: Any = None
    audit: Any = None


@app.get('/health')
def health():
    names = _interfaces()
    out = {
        'status': 'ok',
        'models': sorted(models.ADAPTERS),
        'sshKeyConfigured': os.path.isfile(os.getenv('GATEWAY_SSH_KEY_PATH', '')),
        'network': NETWORK,
        'cidrs': GATEWAY_VPN_CIDRS,
        'hub': HUB_ENABLED,
        'tunnelUp': ('wg0' in names) if HUB_ENABLED else None,
        'sessionStore': 'shared' if _jar.shared else 'process',
        'plugins': _plugins,
        'openbao': {'enabled': openbao.enabled(), 'cleaner': openbao.cleaner.configured()},
        'socks': {'enabled': socks.ENABLED, 'port': socks.bound_port(),
                  'grants': socks.registry.count()} if socks.ENABLED else {'enabled': False},
    }
    for fn in _link.health:
        out.update(fn())
    return out


@guarded.post('/hostkey')
def host_key(body: GatewayTarget):
    """The ed25519 host key whatever answers SSH at an address presents.

    Nothing is logged in to and nothing is trusted: the caller compares the
    key with the one a gateway reported for itself.
    """
    try:
        host = str(check_reachable(body.mgmtHost))
    except UnreachableHost as e:
        return JSON({'error': str(e)}, status_code=409)
    port = int(body.mgmtSshPort or 22)
    transport = None
    try:
        sock = socket.create_connection((host, port), timeout=10)
        transport = paramiko.Transport(sock)
        transport.get_security_options().key_types = ['ssh-ed25519']
        transport.start_client(timeout=10)
        key = transport.get_remote_server_key()
        return {'hostKey': f'{key.get_name()} {key.get_base64()}'}
    except (OSError, paramiko.SSHException) as e:
        log.info('no host key from %s:%s: %s', host, port, e)
        return JSON({'error': f'No SSH answer from {host}:{port}.'}, status_code=502)
    finally:
        if transport is not None:
            transport.close()


class SpeedtestIn(GatewayTarget):
    seconds: Any = None


@guarded.post('/gateways/{gateway_id}/speedtest')
def tunnel_speedtest(gateway_id: str, body: SpeedtestIn):
    """The tunnel's speed to one gateway (tunnel_speed.py), on its tunnel
    address and plain-HTTP port only: this measures WireGuard."""
    if not HUB_ADDRESS:
        return JSON({'error': 'This instance has no WireGuard hub.'}, status_code=409)
    tunnel = ipaddress.ip_interface(HUB_ADDRESS).network
    try:
        # This instance's ranges, then the tunnel's alone within them.
        host = str(check_reachable(check_reachable(body.mgmtHost), allowed=[tunnel]))
    except UnreachableHost as e:
        return JSON({'error': str(e)}, status_code=409)
    port = body.mgmtUiPort
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        return JSON({'error': 'The gateway has no tunnel console port.'}, status_code=400)
    seconds = body.seconds
    seconds = seconds if isinstance(seconds, int) and not isinstance(seconds, bool) and 3 <= seconds <= 15 else 10
    try:
        return tunnel_speed.measure(host, port, seconds)
    except (requests.RequestException, ValueError) as e:
        log.info('tunnel speed test to %s failed: %s', gateway_id, e)
        return JSON({'error': 'The gateway did not answer the tunnel test.'}, status_code=502)


@guarded.post('/ssh/keys')
def ssh_key():
    """A keypair for one session. Only the public half leaves this pod; the
    caller has it certified for one gateway and sends the certificate back
    with the call that uses it (ephemeral.py)."""
    key_id, public = ephemeral.create()
    return {'keyId': key_id, 'publicKey': public}


# ── the WireGuard hub ────────────────────────────────────────────────────────
#
# The interface belongs to the `wireguard` sidecar, the only container with
# NET_ADMIN (wireguard/hub.sh). This process hands it the peer set the caller
# pushed and reads back what the interface reports, through a directory the
# two share. It never touches the interface.

WIREGUARD_DIR = os.getenv('WIREGUARD_STATE_DIR', '/run/wireguard')
_WG_KEY = re.compile(r'^[A-Za-z0-9+/]{43}=$')


def _hub_only():
    if not HUB_ENABLED:
        raise HTTPException(404, 'This instance has no WireGuard hub.')


hub = APIRouter(dependencies=[Depends(_hub_only)])


class PeerSet(Model):
    version: Any = None
    peers: Any = None


@hub.put('/wireguard/peers')
def wireguard_peers(body: PeerSet):
    """Replace the hub's peer set.

    Every address must be inside the ranges the reach guard allows, so a bad
    record cannot turn the hub into a way of claiming some other address.

    A peer with `reach` is a person's device: the hub forwards its packets to
    those addresses (gateways) and to nothing else (device-rules.sh). A
    device that names a gateway's key or address is left out rather than
    refusing the set: the gateways' set must always apply.
    """
    version = str(body.version or '')
    peers = body.peers
    if not version or len(version) > 128 or not isinstance(peers, list):
        return JSON({'error': 'A version and a peer list are required.'}, status_code=400)

    gateways, devices = [], []
    for peer in peers:
        peer = peer if isinstance(peer, dict) else {}
        key = str(peer.get('publicKey') or '')
        if not _WG_KEY.match(key):
            return JSON({'error': f'Not a WireGuard public key: {key[:12]}'}, status_code=400)
        try:
            address = str(check_reachable(peer.get('address')))
            reach_ = peer.get('reach')
            if reach_ is not None:
                if not isinstance(reach_, list) or len(reach_) > 4096:
                    return JSON({'error': 'reach is a list of gateway addresses.'}, status_code=400)
                reach_ = sorted({str(check_reachable(a)) for a in reach_},
                                key=ipaddress.ip_address)
        except UnreachableHost as e:
            return JSON({'error': str(e)}, status_code=400)
        if reach_ is None:
            gateways.append({'publicKey': key, 'address': address})
        else:
            devices.append({'publicKey': key, 'address': address, 'reach': reach_})

    keys = {p['publicKey'] for p in gateways}
    gateway_addresses = {p['address'] for p in gateways}
    addresses = set(gateway_addresses)
    clean = list(gateways)
    for device in devices:
        if device['publicKey'] in keys or device['address'] in addresses:
            log.error('device peer at %s collides with a gateway; left out', device['address'])
            continue
        # Never a device as a destination: a device reaches gateways only.
        device['reach'] = [a for a in device['reach'] if a in gateway_addresses]
        keys.add(device['publicKey'])
        addresses.add(device['address'])
        clean.append(device)

    os.makedirs(WIREGUARD_DIR, exist_ok=True)
    tmp = os.path.join(WIREGUARD_DIR, 'peers.json.tmp')
    with open(tmp, 'w') as handle:
        json.dump({'version': version, 'peers': clean}, handle)
    # Atomic, so the hub never reads half a peer list.
    os.replace(tmp, os.path.join(WIREGUARD_DIR, 'peers.json'))
    log.info('wireguard peer set %s: %d gateways, %d devices', version, len(gateways),
             len(clean) - len(gateways))
    return {'version': version, 'peers': len(clean)}


@hub.get('/wireguard/status')
def wireguard_status():
    """The hub's view: its public key, the peer set it applied, and each
    peer's handshake."""
    try:
        with open(os.path.join(WIREGUARD_DIR, 'status.json')) as handle:
            return JSON(json.load(handle))
    except (OSError, ValueError):
        return JSON({'error': 'The tunnel hub is not running.'}, status_code=503)


class PeerKeys(Model):
    keys: Any = None


@hub.post('/wireguard/peers/status')
def wireguard_peer_status(body: PeerKeys):
    """The hub's view of the peers named, and of no others: a shared hub holds
    many organizations' gateways, and a caller's page must never be one filter
    bug away from showing another's endpoints."""
    keys = body.keys
    if (not isinstance(keys, list) or len(keys) > 2000
            or not all(isinstance(k, str) and _WG_KEY.match(k) for k in keys)):
        return JSON({'error': 'A list of up to 2000 WireGuard public keys is required.'},
                    status_code=400)
    try:
        with open(os.path.join(WIREGUARD_DIR, 'status.json')) as handle:
            held = json.load(handle)
    except (OSError, ValueError):
        return JSON({'error': 'The tunnel hub is not running.'}, status_code=503)
    peers = held.get('peers') or {}
    return JSON({
        'version': held.get('version'),
        'publicKey': held.get('publicKey'),
        'peers': {k: peers[k] for k in set(keys) if k in peers},
    })


guarded.include_router(hub)


# ── commands ─────────────────────────────────────────────────────────────────

def _ssh_credential(body, gateway_id, purpose, who, target):
    """The body's ssh-key or ssh-password block, bound to its audit event."""
    credential = credentials.parse(body.get('credential'), allowed=credentials.SSH_KINDS,
                                   context=body.get('audit'), gateway_id=gateway_id)
    if credential is not None:
        audit.binder(credential, purpose=purpose, gateway_id=gateway_id, caller=who,
                     target=target)
    return credential


def _model_command(gateway_id, request, body, command_of, purpose):
    """Run the command the gateway's model names: (adapter, output, exit
    status), or the refusal to answer with."""
    raw = body.model_dump()
    try:
        target = _target(raw)
        adapter = models.for_model(target['model'])
    except UnreachableHost as e:
        return JSON({'error': str(e)}, status_code=409)
    except KeyError as e:
        return JSON({'error': str(e)}, status_code=404)
    credential = _ssh_credential(raw, gateway_id, purpose, getattr(request.state, 'caller', None),
                                 f"{target['mgmt_host']}:{target['mgmt_ssh_port']}")
    try:
        output, exit_status = run_command(target, command_of(adapter), credential=credential)
    except OSError as e:
        log.warning('ssh connect to %s failed: %s', target['mgmt_host'], e)
        return JSON({'error': _NO_ANSWER}, status_code=502)
    return adapter, output, exit_status


@guarded.post('/gateways/{gateway_id}/status')
def status(gateway_id: str, body: Credentialed, request: Request):
    ran = _model_command(gateway_id, request, body, lambda a: a.status_command(), 'status')
    if isinstance(ran, Response):
        return ran
    adapter, output, exit_status = ran
    return {'gatewayId': gateway_id, 'model': adapter.key, 'exitStatus': exit_status,
            'output': output}


@guarded.post('/gateways/{gateway_id}/restart')
def restart(gateway_id: str, body: Credentialed, request: Request):
    ran = _model_command(gateway_id, request, body, lambda a: a.restart_command(), 'restart')
    if isinstance(ran, Response):
        return ran
    _adapter, output, exit_status = ran
    log.info('restarted %s (exit %s)', gateway_id, exit_status)
    return {'exitStatus': exit_status, 'output': output}


# What one exec may carry each way.
EXEC_COMMAND_LIMIT = 8192
EXEC_STDIN_LIMIT = 8 * 1024 * 1024
# Under the 100 seconds a typical CDN waits for an answer.
EXEC_TIMEOUT_LIMIT = 90


class ExecIn(Credentialed):
    command: Any = None
    stdin: Any = None
    timeout: Any = None


@guarded.post('/gateways/{gateway_id}/exec')
def exec_command(gateway_id: str, body: ExecIn, request: Request):
    """One command, with input, for a person the caller has already let in."""
    command = body.command
    if not isinstance(command, str) or not command.strip():
        return JSON({'error': 'A command is required.'}, status_code=400)
    if len(command) > EXEC_COMMAND_LIMIT:
        return JSON({'error': 'That command is too long; send data on stdin.'}, status_code=400)
    try:
        stdin = base64.b64decode(body.stdin or '', validate=True)
    except (binascii.Error, ValueError, TypeError):
        return JSON({'error': 'stdin must be base64.'}, status_code=400)
    if len(stdin) > EXEC_STDIN_LIMIT:
        return JSON({'error': 'stdin is too large.'}, status_code=413)
    try:
        timeout = min(max(float(body.timeout or 30), 1), EXEC_TIMEOUT_LIMIT)
    except (TypeError, ValueError):
        return JSON({'error': 'timeout must be a number of seconds.'}, status_code=400)

    raw = body.model_dump()
    try:
        target = _target(raw)
    except UnreachableHost as e:
        return JSON({'error': str(e)}, status_code=409)
    credential = _ssh_credential(raw, gateway_id, 'exec', getattr(request.state, 'caller', None),
                                 f"{target['mgmt_host']}:{target['mgmt_ssh_port']}")
    try:
        out, err, exit_status, truncated = execute(target, command, stdin, timeout,
                                                   credential=credential)
    except OSError as e:
        log.warning('ssh connect to %s failed: %s', target['mgmt_host'], e)
        return JSON({'error': _NO_ANSWER}, status_code=502)
    log.info('exec on %s: exit %s, %d bytes in, %d out', gateway_id, exit_status,
             len(stdin), len(out) + len(err))
    return {
        'exitStatus': exit_status,
        'timedOut': exit_status is None,
        'truncated': truncated,
        # Bytes, not text: `cat` of a binary is a fair thing to ask for.
        'stdout': base64.b64encode(out).decode(),
        'stderr': base64.b64encode(err).decode(),
    }


# ── SOCKS5 to a site's LAN ───────────────────────────────────────────────────

def _socks_only():
    if not socks.ENABLED:
        raise HTTPException(404, 'This instance has no SOCKS5 endpoint.')


class SocksIn(Credentialed):
    allow: Any = None
    ttlSeconds: Any = None
    maxConnections: Any = None


@guarded.post('/gateways/{gateway_id}/socks', dependencies=[Depends(_socks_only)])
def open_socks(gateway_id: str, body: SocksIn, request: Request):
    """A SOCKS5 credential for this site's LAN, through its gateway (socks.py).

    The gateway is signed in to now, over SSH, and the connection kept for the
    grant's life; the credential block is used for that and dropped.
    """
    raw = body.model_dump()
    try:
        allow = socks.parse_allow(body.allow)
        ttl = _seconds(body.ttlSeconds, 60, socks.MAX_TTL) or socks.DEFAULT_TTL
        limit = _seconds(body.maxConnections, 1, socks.MAX_CONNECTIONS) or socks.DEFAULT_CONNECTIONS
        target = _target(raw)
    except socks.Refused as e:
        return JSON({'error': str(e)}, status_code=400)
    except UnreachableHost as e:
        return JSON({'error': str(e)}, status_code=409)
    who = getattr(request.state, 'caller', None)
    credential = _ssh_credential(raw, gateway_id, 'socks', who,
                                 f"{target['mgmt_host']}:{target['mgmt_ssh_port']}")
    try:
        client = ssh_connect(target, credential=credential)
    except OSError as e:
        log.warning('ssh connect to %s failed: %s', target['mgmt_host'], e)
        return JSON({'error': _NO_ANSWER}, status_code=502)
    grant = socks.Grant(gateway_id, who, target['mgmt_host'], allow, ttl, limit,
                        credentials.parse_context(raw.get('audit')), client)
    try:
        socks.registry.add(grant)
    except socks.Refused as e:
        client.close()
        return JSON({'error': str(e)}, status_code=503)
    audit.emit('socks.grant', gatewayId=gateway_id, grant=audit.session_tag(grant.id), caller=who,
               box=target['mgmt_host'], allow=[str(n) for n, _ in allow], ttl=ttl,
               context=grant.context or None)
    answer = {'grantId': grant.id, 'username': grant.id, 'password': grant.password,
              'port': socks.bound_port(), 'expiresAt': int(grant.expires),
              'maxConnections': limit}
    if socks.ADVERTISE_HOST:
        answer['host'] = socks.ADVERTISE_HOST
    return answer


@guarded.delete('/gateways/{gateway_id}/socks/{grant_id}', dependencies=[Depends(_socks_only)])
def close_socks(gateway_id: str, grant_id: str, request: Request):
    """End a grant: its credential stops working and its connections close."""
    grant = socks.registry.get(grant_id)
    if grant is None or grant.gateway_id != gateway_id:
        return JSON({'error': 'No such grant.'}, status_code=404)
    socks.registry.remove(grant_id)
    closed = socks.end(grant, 'closed', getattr(request.state, 'caller', None))
    return {'closed': True, 'connections': closed}


# ── device web UI ────────────────────────────────────────────────────────────

def _never_connected(error):
    """Whether a proxied request failed before any connection was made (no
    route, refused, connect timeout), as opposed to breaking on one the
    device had accepted."""
    if isinstance(error, requests.ConnectTimeout):
        return True
    reason = error.args[0] if error.args else None
    reason = getattr(reason, 'reason', reason)  # MaxRetryError carries the cause
    return isinstance(reason, (urllib3.exceptions.NewConnectionError,
                               urllib3.exceptions.ConnectTimeoutError))


def _passed_on(status, headers, content=None, stream=None):
    """A device's answer as it came: its own header list, repeats and all,
    and its own Content-Length when it gave one."""
    response = (StreamingResponse(stream, status_code=status) if stream is not None
                else Response(content, status_code=status))
    response.raw_headers = [(k.lower().encode('latin-1'), v.encode('latin-1')) for k, v in headers]
    if content is not None and not any(k.lower() == 'content-length' for k, _ in headers):
        response.raw_headers.append((b'content-length', str(len(content)).encode()))
    return response


def _ui_port(target):
    port = target['mgmt_ui_port']
    if not port:
        try:
            port = models.for_model(target['model']).default_ui_port
        except KeyError:
            port = None
    return port


def _jar_target(target, port):
    return {'host': target['mgmt_host'], 'port': int(port), 'scheme': target['mgmt_ui_scheme'],
            'verify': target['mgmt_ui_verify']}


def _base_url(jar_target):
    return f"{jar_target['scheme']}://{jar_target['host']}:{jar_target['port']}"


def _session_id(request):
    return request.headers.get('X-Gateway-Session') or request.cookies.get(jars.COOKIE)


class UiSessionIn(GatewayTarget):
    credential: Any = None
    audit: Any = None
    # A device behind the gateway, by the label its grant names (gw/label).
    label: Any = None
    idleSeconds: Any = None
    ttlSeconds: Any = None
    # Sign in only once the device answers 401 (a form recipe's device that
    # takes the caller's own header first).
    lazy: Any = None


def _seconds(value, low, high):
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise CredentialError(f'Seconds from {low} to {high}.')
    return value


@guarded.post('/gateways/{gateway_id}/ui-sessions')
async def open_ui_session(gateway_id: str, body: UiSessionIn, request: Request):
    """Sign in to a device's web UI and keep the sign-in here (jar.py).

    The credential block is used for this sign-in and dropped. The answer is
    gateway-link's own session id, for the browser (as the cookie in
    `setCookie`) or for the caller to send as X-Gateway-Session; nothing of
    the device's sign-in leaves this service.
    """
    raw = body.model_dump()
    try:
        target = _target(raw)
    except UnreachableHost as e:
        return _failure(request, 'unavailable', str(e), 409)
    port = _ui_port(target)
    if not port:
        return _failure(request, 'unavailable', 'Gateway has no web UI', 404)
    idle = _seconds(body.idleSeconds, jars.MIN_IDLE, jars.MAX_IDLE)
    ttl = _seconds(body.ttlSeconds, 60, jars.MAX_TTL)
    label = raw.get('label')
    if label is not None and not (isinstance(label, str)
                                  and re.fullmatch(r'[A-Za-z0-9_.:-]{1,64}', label)):
        return JSON({'error': 'A label is 1 to 64 of A-Z a-z 0-9 _ . : -.'}, status_code=400)
    if raw.get('lazy') not in (None, True, False):
        return JSON({'error': 'lazy is true or false.'}, status_code=400)
    credential = credentials.parse(raw.get('credential'), allowed=credentials.HTTP_KINDS,
                                   context=raw.get('audit'), gateway_id=gateway_id, label=label)
    if credential is None:
        return JSON({'error': 'A credential is required.'}, status_code=400)
    where = _jar_target(target, port)
    who = getattr(request.state, 'caller', None)
    audit.binder(credential, purpose='ui-session', gateway_id=gateway_id, caller=who,
                 target=f"{where['host']}:{where['port']}")
    try:
        device = recipes.Device(_base_url(where), where['verify'])
        signed = await run_in_threadpool(recipes.sign_in, credential, device, where['scheme'],
                                         where['port'], bool(raw.get('lazy')))
    except recipes.DeviceFailed as e:
        credential.report('error', detail=str(e))
        return _failure(request, 'device_failed')
    except recipes.LoginRefused as e:
        credential.report('refused', detail=str(e))
        return _failure(request, 'login_refused', status=403)
    except (recipes.RecipeError, CredentialError) as e:
        credential.report('error', detail=str(e))
        return JSON({'error': str(e)}, status_code=422)
    except device_http.NoConsoleCA as e:
        credential.report('error', detail='no console CA')
        return _failure(request, 'unavailable', str(e), 409)
    except requests.RequestException as e:
        credential.report('error', detail=type(e).__name__)
        log.warning('sign-in to %s failed: %s', gateway_id, type(e).__name__)
        return _failure(request, 'offline' if _never_connected(e) else 'dropped')
    finally:
        credential.drop()

    grant = credential.grant_claims
    record = {'gatewayId': gateway_id, 'caller': who, 'target': where, 'kind': credential.kind,
              'cookies': signed.cookies, 'auth': signed.auth, 'headers': signed.headers,
              'logout': signed.logout, 'var': signed.var, 'expired': signed.expired,
              'context': credential.context,
              'person': grant.get('sub'), 'tenant': grant.get('tenant'), 'sid': grant.get('sid'),
              'issuer': grant.get('iss')}
    # Basic, digest, an http or inject recipe and a lazy sign-in keep the
    # device's login sealed in the record, as the device wants it on every
    # request or may ask for it later: such a session is kept short.
    sealed = credential.kind in ('basic', 'digest') or (signed.auth or {}).get('type') in recipes.SEALED
    if sealed:
        ttl = min(ttl or jars.SEALED_TTL, jars.SEALED_TTL)
        idle = min(idle or jars.DEFAULT_IDLE, ttl)
    tags = [_product_session(record['issuer'], record['sid'])] if record['sid'] else []
    session_id, stored = await run_in_threadpool(_jar.create, record, idle, ttl, tags)
    credential.report('ok', session_id=session_id)
    audit.emit('session.open', gatewayId=gateway_id, caller=who,
               session=audit.session_tag(session_id), kind=credential.kind,
               person=record['person'], tenant=record['tenant'], sealedCredential=sealed or None,
               context=credential.context or None)
    if tags and await run_in_threadpool(_jar.ended, tags[0]):
        # The product session ended while this sign-in was under way.
        ended = await run_in_threadpool(_jar.delete, session_id)
        if ended is not None:
            await run_in_threadpool(_sign_out, ended, 'ended', who, session_id)
        return JSON({'error': 'The product session ended during the sign-in.'}, status_code=409)
    return {
        'sessionId': session_id,
        'cookie': {'name': jars.COOKIE, 'value': session_id},
        'setCookie': f'{jars.COOKIE}={session_id}; Path=/; HttpOnly; Secure; SameSite=Lax',
        'idleSeconds': stored['idle'],
        'expiresAt': int(stored['expires']),
    }


def _sign_out(record, why, who=None, session_id=None):
    signed_out = False
    try:
        device = recipes.Device(_base_url(record['target']), record['target'].get('verify'),
                                cookies=record.get('cookies'))
        signed_out = recipes.sign_out(record, device)
    except (device_http.NoConsoleCA, requests.RequestException, recipes.RecipeError, KeyError) as e:
        log.info('sign-out of %s failed: %s', record.get('gatewayId'), type(e).__name__)
    audit.emit('session.close', gatewayId=record.get('gatewayId'), caller=who,
               person=record.get('person'), tenant=record.get('tenant'),
               session=audit.session_tag(session_id) if session_id else None, reason=why,
               signedOut=signed_out, context=record.get('context') or None)
    return signed_out


@guarded.delete('/gateways/{gateway_id}/ui-sessions/{session_id}')
async def close_ui_session(gateway_id: str, session_id: str, request: Request):
    """End a device session: sign out of the device where its recipe knows
    how, and forget everything held for it."""
    # Another gateway's session is not this route's to end.
    held = await run_in_threadpool(_jar.get, session_id, False)
    if held is None or held.get('gatewayId') != gateway_id:
        return JSON({'error': 'No such session.'}, status_code=404)
    record = await run_in_threadpool(_jar.delete, session_id)
    if record is None:
        return JSON({'error': 'No such session.'}, status_code=404)
    signed_out = await run_in_threadpool(
        _sign_out, record, 'closed', getattr(request.state, 'caller', None), session_id)
    return {'closed': True, 'signedOut': signed_out}


# Streams that never end: peeking one would wait for its first megabyte.
_ENDLESS = ('text/event-stream', 'multipart/x-mixed-replace', 'application/x-ndjson',
            'application/stream+json')


def _textual(content_type):
    kind = (content_type or '').split(';')[0].strip().lower()
    if kind in _ENDLESS:
        return False
    return kind.startswith('text/') or kind.endswith(('/json', '+json', '/xml', '+xml'))


def _device_ended(session_id, who):
    """The device's answer says its session is gone (the recipe's
    `expired`): the grant was for one sign-in, so the session ends here too."""
    record = _jar.delete(session_id)
    if record is not None:
        audit.emit('session.close', gatewayId=record.get('gatewayId'), caller=who,
                   person=record.get('person'), tenant=record.get('tenant'),
                   session=audit.session_tag(session_id), reason='expired', signedOut=False,
                   context=record.get('context') or None)


class RotateIn(GatewayTarget):
    credential: Any = None
    audit: Any = None


@guarded.post('/gateways/{gateway_id}/credentials/rotate')
async def rotate_credential(gateway_id: str, body: RotateIn, request: Request):
    """Set a new password on the device's web UI and store it in OpenBao
    (rotation.py): the credential block carries a rotation grant, and the
    device's recipe its rotate steps. The new password is never answered."""
    raw = body.model_dump()
    try:
        target = _target(raw)
    except UnreachableHost as e:
        return _failure(request, 'unavailable', str(e), 409)
    port = _ui_port(target)
    if not port:
        return _failure(request, 'unavailable', 'Gateway has no web UI', 404)
    credential = credentials.parse(raw.get('credential'), allowed=('form', 'web'),
                                   context=raw.get('audit'), gateway_id=gateway_id, use='rotate')
    if credential is None:
        return JSON({'error': 'A credential is required.'}, status_code=400)
    where = _jar_target(target, port)
    who = getattr(request.state, 'caller', None)
    audit.binder(credential, purpose='rotate', gateway_id=gateway_id, caller=who,
                 target=f"{where['host']}:{where['port']}")

    def connect():
        return recipes.Device(_base_url(where), where['verify'])

    def started(old_version, new_version):
        # Before the device is touched: if this process dies, this names the
        # version that holds the password the device still has.
        audit.emit('credential.rotate.start', gatewayId=gateway_id, caller=who,
                   oldVersion=old_version, newVersion=new_version,
                   **credential.audit_fields(), context=credential.context or None)

    try:
        done = await run_in_threadpool(rotation.rotate, credential, connect, where['scheme'],
                                       where['port'], started)
    except (rotation.RotationError, recipes.RecipeError, CredentialError) as e:
        credential.report('error', detail=str(e))
        return JSON({'error': str(e)}, status_code=422)
    except device_http.NoConsoleCA as e:
        credential.report('error', detail='no console CA')
        return _failure(request, 'unavailable', str(e), 409)
    except requests.RequestException as e:
        credential.report('error', detail=type(e).__name__)
        return _failure(request, 'offline' if _never_connected(e) else 'dropped')
    credential.report(done['result'], detail=done['detail'])
    audit.emit('credential.rotate', gatewayId=gateway_id, caller=who, result=done['result'],
               version=done['version'], detail=done['detail'], **credential.audit_fields(),
               context=credential.context or None)
    status = {'ok': 200, 'refused': 409}.get(done['result'], 502)
    return JSON({'rotated': done['result'] == 'ok', 'result': done['result'],
                 'version': done['version'], 'detail': done['detail']}, status_code=status)


def _product_session(issuer, sid):
    return f'product-session\n{issuer or ""}\n{sid}'


# How long an ended product session refuses new device sessions: a grant
# issued just before the end can still be redeemed, and its sign-in run.
_ENDED_MARK = openbao.MAX_LIFE + 2 * openbao.LEEWAY + recipes.LOGIN_SECONDS + 60


class ProductSessionEnd(Model):
    issuer: Any = None


@guarded.post('/product-sessions/{sid}/end')
async def end_product_session(sid: str, body: ProductSessionEnd, request: Request):
    """The person's session at the product ended: end every device web UI
    session opened with a grant carrying this `sid` (from this `issuer`),
    signing out of each device where its recipe knows how."""
    if not 0 < len(sid) <= 256 or not isinstance(body.issuer, str) or not 0 < len(body.issuer) <= 512:
        return JSON({'error': 'A product session id, and its issuer (the grants\' iss).'},
                    status_code=400)
    who = getattr(request.state, 'caller', None)
    ended = await run_in_threadpool(_jar.end_tagged, _product_session(body.issuer, sid),
                                    _ENDED_MARK)
    signed_out = 0
    for _name, record in ended:
        signed_out += bool(await run_in_threadpool(_sign_out, record, 'ended', who))
    return {'ended': len(ended), 'signedOut': signed_out}


def _take_cookies(session_id, set_cookies, path):
    def change(record):
        jars.absorb(record.setdefault('cookies', []), set_cookies, path)
    _jar.update(session_id, change)


def _keep_digest(session_id, state):
    def change(record):
        record['auth'] = state
    _jar.update(session_id, change)


def _answer_http(session_id, login, method, uri, header=None):
    """An http session's Authorization for one request, its nonce count
    taken under the session's lock, so requests sent at once never share
    one. With `header`, the device's challenge is learned first. (learned,
    answer): learned is False when the challenge is one gateway-link cannot
    answer, or the session is gone."""
    out = {'learned': header is None, 'answer': None}

    def change(record):
        auth = record.get('auth') or {}
        if auth.get('type') != 'http':
            return
        if header is not None:
            if not recipes.learn(auth, header):
                return
            out['learned'] = True
        out['answer'] = recipes.answer_ahead(auth, method, uri)
        login.update(state=auth.get('state'), nonce=auth.get('nonce'), nc=auth.get('nc', 0))

    if _jar.update(session_id, change) is None:
        return False, None
    return out['learned'], out['answer']


def _keep_signed(session_id, cookies, headers, var):
    """A lazy session's sign-in, done on the device's 401."""
    def change(record):
        record.update(cookies=cookies, headers=headers, var=var)
    _jar.update(session_id, change)


def _login_refused(session_id, who):
    """The device turned the session's login down: the session ends, and the
    login is not tried again on every request."""
    record = _jar.delete(session_id)
    if record is not None:
        audit.emit('session.close', gatewayId=record.get('gatewayId'), caller=who,
                   person=record.get('person'), tenant=record.get('tenant'),
                   session=audit.session_tag(session_id), reason='refused', signedOut=False,
                   context=record.get('context') or None)


def _device_uri(url, params):
    """The request target as the device sees it, which a Digest answer signs."""
    return requests.Request('GET', url, params=params).prepare().path_url


async def _held_body(request, body):
    """The body as bytes, when it is small enough to keep: one an inject login
    rewrites, or a request sent again after a 401. Else as it was, once."""
    if body is None or isinstance(body, bytes):
        return body, True
    if len(body) > recipes.MAX_BODY:
        return body, False
    return (await request.body()) or None, True


def _short_body(upstream):
    """A whole answer of at most 64 bytes, not encoded, or None."""
    length = upstream.headers.get('Content-Length') or ''
    if upstream.status_code != 200 or not length.isdigit() or int(length) > 64 \
            or upstream.headers.get('Content-Encoding'):
        return None
    return upstream.raw.read(decode_content=False) or b''


# The console's root (/ui/) and every path under it: `path` may be empty.
@guarded.api_route('/gateways/{gateway_id}/ui/{path:path}',
                   methods=['GET', 'POST', 'PUT', 'PATCH', 'DELETE'])
async def ui_proxy(gateway_id: str, path: str, request: Request):
    """Reverse-proxy a gateway's own admin page, or a LAN device's.

    Connection details arrive as headers so the body stays the browser's.
    With a device session (X-Gateway-Session, or gateway-link's cookie), the
    device's sign-in is put back on the way in and its Set-Cookie taken into
    the jar on the way out: the browser never sees the device's cookies.
    """
    try:
        target = _target({
            'mgmtHost': request.headers.get('X-Gateway-Host'),
            'mgmtSshPort': request.headers.get('X-Gateway-Ssh-Port'),
            'mgmtUiPort': request.headers.get('X-Gateway-Ui-Port'),
            'mgmtUiScheme': request.headers.get('X-Gateway-Ui-Scheme'),
            'model': request.headers.get('X-Gateway-Model'),
            'mgmtUiVerify': request.headers.get('X-Gateway-Ui-Verify'),
        })
    except UnreachableHost as e:
        return _failure(request, 'unavailable', str(e), 409)

    port = _ui_port(target)
    if not port:
        return _failure(request, 'unavailable', 'Gateway has no web UI', 404)

    session_id = _session_id(request)
    record = None
    if session_id:
        record = await run_in_threadpool(_jar.get, session_id)
        if record is None:
            return _failure(request, 'expired', 'This device session has ended. Open the '
                                                'device again.', 410)
        if record.get('gatewayId') != gateway_id or record.get('target') != _jar_target(target, port):
            return _failure(request, 'refused', 'This session is for another device.', 403)

    cached_as = _assets.key(target.get('model'), path, request)
    hit = _assets.get(cached_as) if cached_as else None
    if hit is not None:
        return _passed_on(200, hit[0], content=hit[1])

    url = f"{target['mgmt_ui_scheme']}://{target['mgmt_host']}:{port}/{path}"
    body = await _body(request)
    session, verify = device_http.session_for(
        target['mgmt_ui_verify'] if target['mgmt_ui_scheme'] == 'https' else None,
        pooled=_ui_session)
    headers = _device_headers(request)
    params = request.query_params.multi_items()
    auth = None
    login = (record or {}).get('auth') or {}
    kind = login.get('type')
    replayable = False
    if record is not None:
        headers.pop('Authorization', None)
        added = recipes.session_headers(record, '/' + path)
        if 'Cookie' in added and headers.get('Cookie'):
            # The device's own cookies win over any the page set itself.
            own = {c.split('=', 1)[0].strip() for c in added['Cookie'].split(';')}
            kept = [c for c in headers['Cookie'].split(';') if c.split('=', 1)[0].strip() not in own]
            added['Cookie'] = '; '.join([added['Cookie'], *[c.strip() for c in kept]])
        headers.update(added)
        auth = recipes.digest_for(record)
        if kind in ('inject', 'http', 'lazy'):
            body, replayable = await _held_body(request, body)
        if kind == 'inject':
            # The page signed in with stand-ins: the login goes in here.
            rules, creds = login['rules'], login['creds']
            if replayable:
                body = recipes.inject_body(body, rules, creds)
            params = recipes.inject_query('/' + path, params, rules, creds)
            if headers.get('Cookie'):
                headers['Cookie'] = recipes.inject_cookie(headers['Cookie'], rules, creds)
        elif kind == 'http':
            uri = _device_uri(url, params)
            _, answer = await run_in_threadpool(_answer_http, session_id, login, request.method, uri)
            if answer:
                headers['Authorization'] = answer
    request_kwargs = {}
    if not target['model']:
        session, headers['Connection'] = None, 'close'
    if auth is not None:
        request_kwargs['auth'] = auth

    def send():
        return run_in_threadpool(
            session.request if session is not None else _one_shot,
            request.method,
            url,
            params=params,
            data=body,
            headers=headers,
            timeout=(_UPLOAD_WRITE_TIMEOUT, _UPLOAD_READ_TIMEOUT) if body is not None else 20,
            allow_redirects=False,
            stream=True,
            verify=verify,
            **request_kwargs,
        )

    who = getattr(request.state, 'caller', None)
    try:
        upstream = await send()
        if kind == 'http' and replayable and upstream.status_code == 401:
            # The device's challenge, answered; a second 401 to an answer is the
            # login refused, unless it says only that the nonce went stale. A
            # challenge gateway-link cannot answer goes to the page as it came.
            learned, answer = await run_in_threadpool(
                _answer_http, session_id, login, request.method, uri,
                upstream.headers.get('WWW-Authenticate'))
            if learned and answer:
                upstream.close()
                headers['Authorization'] = answer
                upstream = await send()
                again = upstream.headers.get('WWW-Authenticate')
                learned = False
                if upstream.status_code == 401 and recipes.stale(again):
                    learned, answer = await run_in_threadpool(
                        _answer_http, session_id, login, request.method, uri, again)
                if learned and answer:
                    upstream.close()
                    headers['Authorization'] = answer
                    upstream = await send()
                elif upstream.status_code == 401:
                    upstream.close()
                    await run_in_threadpool(_login_refused, session_id, who)
                    return _failure(request, 'login_refused', status=403)
        elif kind == 'lazy' and replayable and upstream.status_code == 401:
            # The device wants its own login after all: sign in, then again.
            upstream.close()
            try:
                device = recipes.Device(_base_url(record['target']), record['target'].get('verify'))
                cookies, signed_headers, var = await run_in_threadpool(recipes.sign_in_late, login, device)
            except recipes.DeviceFailed:
                # The device broke, not the login: the session and its login stay.
                return _failure(request, 'device_failed')
            except recipes.LoginRefused:
                await run_in_threadpool(_login_refused, session_id, who)
                return _failure(request, 'login_refused', status=403)
            except (recipes.RecipeError, device_http.NoConsoleCA) as e:
                return _failure(request, 'unavailable', str(e), 502)
            await run_in_threadpool(_keep_signed, session_id, cookies, signed_headers, var)
            record = {**record, 'cookies': cookies, 'headers': signed_headers}
            headers.update(recipes.session_headers(record, '/' + path))
            upstream = await send()
    except requests.RequestException as e:
        # Not the message: requests puts the query string in it.
        log.warning('proxy to %s:%s/%s failed: %s', target['mgmt_host'], port,
                    path.split('/', 1)[0], type(e).__name__)
        if _never_connected(e):
            return _failure(request, 'offline',
                            f"No answer from {target['mgmt_host']}:{port}: the device is off, "
                            'or this server has no route to the management network.')
        return _failure(request, 'dropped',
                        f"The connection to {target['mgmt_host']}:{port} broke before the "
                        "device answered; its link dropped during the request. Try again.")

    peeked = None
    if record is not None and record.get('expired'):
        rule = record['expired']
        text = None
        if rule.get('body') and _textual(upstream.headers.get('Content-Type')):
            peeked, text = await run_in_threadpool(
                recipes.peek_body, upstream.raw, upstream.headers.get('Content-Encoding'))
        if recipes.expired(record, upstream.status_code, upstream.headers.get('Location'), text):
            upstream.close()
            await run_in_threadpool(_device_ended, session_id, getattr(request.state, 'caller', None))
            return _failure(request, 'expired', 'The device ended this session. Open the device '
                                                'again.', 410)
    headers = [
        (k, v) for k, v in upstream.raw.headers.items() if k.lower() not in _RESPONSE_DROP
    ]
    rewritten = None
    if kind == 'inject' and login['rules'].get('refused'):
        short = await run_in_threadpool(_short_body, upstream)
        if short is not None:
            if recipes.inject_refused(login['rules'], short):
                await run_in_threadpool(_login_refused, session_id, who)
                return _failure(request, 'login_refused', status=403)
            rewritten = short
    if (kind == 'inject' and rewritten is None and upstream.status_code == 200
            and not upstream.headers.get('Content-Encoding')
            and recipes.answers_on('/' + path, login['rules'])):
        whole = await run_in_threadpool(upstream.raw.read, decode_content=False)
        rewritten = recipes.inject_answer('/' + path, whole or b'', login['rules'], login['creds'])
        headers = [(k, v) for k, v in headers if k.lower() != 'content-length']
    if record is not None:
        set_cookies = [v for k, v in headers if k.lower() == 'set-cookie']
        headers = [(k, v) for k, v in headers if k.lower() != 'set-cookie']
        if set_cookies:
            await run_in_threadpool(_take_cookies, session_id, set_cookies, '/' + path)
        if auth is not None:
            state = auth.state()
            if state != record.get('auth'):
                await run_in_threadpool(_keep_digest, session_id, state)
    if rewritten is not None:
        upstream.close()
        return _passed_on(upstream.status_code, headers, content=rewritten)
    # A page that says nothing about caching is checked on every load, so an
    # upgraded console does not load an old page pointing at assets gone.
    if ((upstream.headers.get('Content-Type') or '').startswith('text/html')
            and 'cache-control' not in (k.lower() for k, _ in headers)):
        headers.append(('Cache-Control', 'no-cache'))
    log.info('proxied %s %s for %s', request.method, path or '/', gateway_id)
    if (cached_as and upstream.status_code == 200
            and 'immutable' in (upstream.headers.get('Cache-Control') or '')):
        content = await run_in_threadpool(upstream.raw.read, decode_content=False)
        content = (peeked or b'') + content
        # A cached asset is served to every caller on this model: never with
        # one device's cookies.
        headers = [(k, v) for k, v in headers if k.lower() != 'set-cookie']
        _assets.put(cached_as, headers, content)
        return _passed_on(200, headers, content=content)
    stream = upstream.raw.stream(8192, decode_content=False)
    if peeked:
        stream = itertools.chain((peeked,), stream)
    return _passed_on(upstream.status_code, headers, stream=stream)


# ── sockets ──────────────────────────────────────────────────────────────────
#
# paramiko, telnetlib3's blocking client and simple_websocket are synchronous,
# and every session handler below is a loop of blocking reads and writes with
# a helper thread or two. They run each on a thread of its own, against
# BlockingSocket: the receive/send/close of a blocking WebSocket, carried out
# on the event loop.

# Sessions hold a thread for as long as they are open: their own pool, so
# open terminals cannot starve the HTTP routes.
SESSIONS = anyio.CapacityLimiter(int(os.getenv('GATEWAY_LINK_SESSIONS', '64')))


class BlockingSocket:
    """A FastAPI WebSocket with simple_websocket's blocking interface.

    Callable from any thread: each call is a coroutine run on the socket's
    loop and waited for. A receive that times out answers None; a closed
    socket raises simple_websocket.ConnectionClosed.
    """

    def __init__(self, websocket, loop):
        self._ws = websocket
        self._loop = loop
        self._sending = threading.Lock()
        self.connected = True
        self.headers = websocket.headers
        self.query = websocket.query_params
        self.query_string = websocket.scope.get('query_string', b'').decode('latin-1')
        self.caller = None

    def _run(self, coroutine):
        return asyncio.run_coroutine_threadsafe(coroutine, self._loop).result()

    async def _receive(self, timeout):
        try:
            message = await asyncio.wait_for(self._ws.receive(), timeout)
        except asyncio.TimeoutError:
            return None
        if message['type'] == 'websocket.disconnect':
            self.connected = False
            raise simple_websocket.ConnectionClosed(message.get('code', 1005))
        return message['text'] if message.get('text') is not None else message.get('bytes')

    def receive(self, timeout=None):
        if not self.connected:
            raise simple_websocket.ConnectionClosed()
        return self._run(self._receive(timeout))

    def send(self, data):
        if not self.connected:
            raise simple_websocket.ConnectionClosed()
        with self._sending:
            try:
                self._run(self._ws.send_text(data) if isinstance(data, str)
                          else self._ws.send_bytes(data))
            except Exception as e:              # noqa: BLE001 -- the far side went away
                self.connected = False
                raise simple_websocket.ConnectionClosed() from e

    def close(self, reason=1000, message=None):
        if self.connected:
            self.connected = False
            with contextlib.suppress(Exception):
                self._run(self._ws.close(code=reason, reason=message or ''))

    async def finish(self):
        if self.connected:
            self.connected = False
            with contextlib.suppress(Exception):
                await self._ws.close()


def socket_route(path, handler):
    """A WebSocket route running `handler(ws, **path params)` on its own thread."""

    async def endpoint(websocket: WebSocket):
        await websocket.accept()
        ws = BlockingSocket(websocket, asyncio.get_running_loop())
        try:
            await anyio.to_thread.run_sync(
                lambda: handler(ws, **websocket.path_params), limiter=SESSIONS)
        finally:
            await ws.finish()

    endpoint.__name__ = handler.__name__
    app.add_api_websocket_route(path, endpoint, name=handler.__name__)


def _authorize(ws):
    ws.caller = authorized(ws.headers)
    return ws.caller


# A device's own UI over a WebSocket: what the browser opened on the device
# host, with the connection details as headers, as ui_proxy has them. The
# browser's own handshake headers are its socket's, not the device's.
_SOCKET_OWN = ('sec-websocket-key', 'sec-websocket-version', 'sec-websocket-extensions',
               'sec-websocket-accept', 'sec-websocket-protocol')


def device_socket(target, port, path, query):
    """The device's ws:// (or wss://) URL for one proxied socket."""
    scheme = 'wss' if target['mgmt_ui_scheme'] == 'https' else 'ws'
    return f"{scheme}://{target['mgmt_host']}:{port}/{path}" + (f'?{query}' if query else '')


def _socket_headers(ws, record=None, path='/', query='', session_id=None):
    headers = {k: v for k, v in _device_headers(ws).items() if k.lower() not in _SOCKET_OWN}
    if record is not None:
        headers.pop('Authorization', None)
        headers.update(recipes.session_headers(record, path))
        login = record.get('auth') or {}
        if login.get('type') == 'inject' and headers.get('Cookie'):
            headers['Cookie'] = recipes.inject_cookie(headers['Cookie'], login['rules'], login['creds'])
        elif login.get('type') == 'http' and session_id:
            _, answer = _answer_http(session_id, login, 'GET', path + (f'?{query}' if query else ''))
            if answer:
                headers['Authorization'] = answer
    return headers


def _insecure_tls():
    """A device's console certificate is its own, self-signed, and the tunnel
    is what makes the connection private."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def ui_socket(ws, gateway_id, path=''):
    """Relay a WebSocket to a gateway's web UI, or to a LAN device's through
    the forward its gateway opened, until either side closes."""
    if not _authorize(ws):
        ws.close(reason=1008, message='Unauthorized')
        return
    try:
        target = _target({
            'mgmtHost': ws.headers.get('X-Gateway-Host'),
            'mgmtUiPort': ws.headers.get('X-Gateway-Ui-Port'),
            'mgmtUiScheme': ws.headers.get('X-Gateway-Ui-Scheme'),
            'model': ws.headers.get('X-Gateway-Model'),
            'mgmtUiVerify': ws.headers.get('X-Gateway-Ui-Verify'),
        })
    except UnreachableHost as e:
        ws.close(reason=1008, message=str(e)[:120])
        return
    port = _ui_port(target)
    if not port:
        ws.close(reason=1008, message='No web UI')
        return
    record = None
    session_id = ws.headers.get('X-Gateway-Session') or _cookie(ws.headers, jars.COOKIE)
    if session_id:
        record = _jar.get(session_id)
        if record is None:
            ws.close(reason=1008, message='Session ended')
            return
        # The whole target, as the proxy holds it: LAN devices behind one gateway
        # share its address and differ by port.
        if record.get('gatewayId') != gateway_id or record.get('target') != _jar_target(target, port):
            ws.close(reason=1008, message='This session is for another device')
            return
    try:
        tls = device_http.tls_context(
            target['mgmt_ui_verify'] if target['mgmt_ui_scheme'] == 'https' else None)
    except device_http.NoConsoleCA as e:
        ws.close(reason=1008, message=str(e)[:120])
        return
    url = device_socket(target, port, path, ws.query_string)
    try:
        device = simple_websocket.Client.connect(
            url, headers=_socket_headers(ws, record, '/' + path, ws.query_string, session_id),
            ssl_context=tls or _insecure_tls())
    except Exception as e:                      # noqa: BLE001
        log.warning('socket to %s:%s failed: %s', target['mgmt_host'], port, type(e).__name__)
        ws.close(reason=1011, message='No answer from the device')
        return
    log.info('socket opened to %s for %s', path or '/', gateway_id)
    stop = threading.Event()

    def to_browser():
        try:
            while not stop.is_set():
                message = device.receive(timeout=1)
                if message is not None:
                    ws.send(message)
        except Exception:                       # noqa: BLE001
            pass
        finally:
            stop.set()

    threading.Thread(target=to_browser, daemon=True).start()
    try:
        while not stop.is_set():
            message = ws.receive(timeout=1)
            if message is not None:
                device.send(message)
    except Exception:                           # noqa: BLE001
        pass
    finally:
        stop.set()
        log.info('socket closed to %s for %s', path or '/', gateway_id)
        with contextlib.suppress(simple_websocket.ConnectionClosed):
            device.close()


def _cookie(headers, name):
    for part in (headers.get('cookie') or '').split(';'):
        key, _, value = part.strip().partition('=')
        if key == name:
            return value
    return None


socket_route('/gateways/{gateway_id}/ui-ws/{path:path}', ui_socket)


def shell(ws, gateway_id):
    """Interactive PTY on the login shell."""
    _terminal(ws, gateway_id, None)


def tui(ws, gateway_id):
    """Interactive PTY running the gateway's console program (GATEWAY_TUI_COMMAND)."""
    if not TUI_COMMAND:
        # Refused before anything about this instance is said.
        _red(ws, 'Unauthorized' if not _authorize(ws) else 'No console program is configured here.')
        return
    _terminal(ws, gateway_id, TUI_COMMAND)


def session(ws, gateway_id):
    """One SSH session channel for an SSH front door, in ssh_frames' format.

    The first frame carries the gateway's connection details, its certificate,
    what to run, and optionally a credential block: not query parameters,
    which access logs keep.
    """
    if not _authorize(ws):
        ws.close(reason=1008, message='Unauthorized')
        return
    try:
        first = ws.receive(timeout=15)
        _, body = frames.parse(first)
        target = _target(body.get('target') or {})
        spec = frames.open_spec(body.get('open'))
        credential = _ssh_credential(body, gateway_id, f"channel-{spec['kind']}", ws.caller,
                                     f"{target['mgmt_host']}:{target['mgmt_ssh_port']}")
    except (frames.FrameError, UnreachableHost, CredentialError, TypeError, ValueError) as e:
        ws.send(frames.control({'error': str(e)}))
        return

    log.info('ssh channel (%s) opened to %s', spec['kind'], gateway_id)
    try:
        open_channel(target, ws, spec, credential=credential)
    except HostKeyMismatch as e:
        ws.send(frames.control({'error': str(e), 'hostKeyMismatch': _mismatch(e)}))
    except (CredentialsNeeded, HostKeysMissing) as e:
        ws.send(frames.control({'error': str(e)}))
    except paramiko.AuthenticationException:
        ws.send(frames.control({'error': 'The gateway refused the credentials offered.'}))
    except OSError as e:
        log.warning('ssh connect to %s failed: %s', gateway_id, e)
        ws.send(frames.control({'error': _NO_ANSWER}))
    except Exception as e:                      # noqa: BLE001
        log.exception('ssh channel to %s failed', gateway_id)
        with contextlib.suppress(Exception):
            ws.send(frames.control({'error': f'{type(e).__name__}: {e}'}))
    finally:
        log.info('ssh channel (%s) closed to %s', spec['kind'], gateway_id)


def _forward_ports():
    """The tunnel ports a gateway's LAN forwards answer on (LAN_FORWARD_PORTS,
    "first-last"). The TCP socket dials these and nothing else: it carries
    bytes it cannot read, so the port is the whole of what limits where they
    go, and a gateway's own sshd or web UI is not among them."""
    first, _, last = os.getenv('LAN_FORWARD_PORTS', '40000-40015').partition('-')
    return range(int(first), int(last or first) + 1)


_FORWARD_PORTS = _forward_ports()
_TCP_CONNECT_TIMEOUT = 15


def tcp(ws, gateway_id):
    """One `ssh -J` hop for an SSH front door: raw TCP to a forward the
    gateway opened to a device on its LAN, in ssh_frames' frames."""
    if not _authorize(ws):
        ws.close(reason=1008, message='Unauthorized')
        return
    relay_tcp(ws, gateway_id)


def relay_tcp(ws, gateway_id):
    """tcp's work, apart from the route so it can be driven without one."""
    try:
        _, body = frames.parse(ws.receive(timeout=15))
        host = str(check_reachable((body.get('target') or {}).get('mgmtHost')))
        port = body.get('port')
        if not isinstance(port, int) or port not in _FORWARD_PORTS:
            raise ValueError(f'A tunnel reaches a gateway forward, {_FORWARD_PORTS.start} to '
                             f'{_FORWARD_PORTS.stop - 1}.')
    except (frames.FrameError, UnreachableHost, TypeError, ValueError, AttributeError) as e:
        ws.send(frames.control({'error': str(e)}))
        return
    try:
        upstream = socket.create_connection((host, port), timeout=_TCP_CONNECT_TIMEOUT)
    except OSError as e:
        log.warning('tunnel to %s:%d for %s failed: %s', host, port, gateway_id, e)
        ws.send(frames.control({'error': 'No answer from the device through its gateway.'}))
        return
    upstream.settimeout(None)
    ws.send(frames.control({'ready': True}))
    log.info('tunnel opened to %s:%d for %s', host, port, gateway_id)
    stop = threading.Event()

    def to_front():
        try:
            while not stop.is_set():
                chunk = upstream.recv(32768)
                if not chunk:
                    break
                ws.send(frames.data(chunk))
        except Exception:                       # noqa: BLE001 -- either side closing
            pass
        finally:
            stop.set()
            with contextlib.suppress(Exception):
                ws.send(frames.control({'close': True}))

    threading.Thread(target=to_front, daemon=True).start()
    try:
        while not stop.is_set():
            message = ws.receive(timeout=1)
            if message is None:
                continue
            kind, payload = frames.parse(message)
            if kind == frames.DATA:
                upstream.sendall(payload)
            elif kind == frames.CONTROL and payload.get('close'):
                break
    except Exception:                           # noqa: BLE001
        pass
    finally:
        stop.set()
        with contextlib.suppress(OSError):
            upstream.close()
        log.info('tunnel closed to %s:%d for %s', host, port, gateway_id)


def _red(ws, text):
    ws.send(f'\r\n\x1b[31m{text}\x1b[0m\r\n')


def lan_shell(ws, gateway_id):
    """A browser terminal to a client on the gateway's LAN, through the
    forward the gateway opened for it. The first message, NUL-led, is the
    caller's: the gateway's tunnel address, the forward's port, the account,
    the pinned host key, and a key or credential block when there is one."""
    if not _authorize(ws):
        _red(ws, 'Unauthorized')
        return
    try:
        spec = _lan_shell_spec(ws.receive(timeout=15), gateway_id)
    except (UnreachableHost, CredentialError, TypeError, ValueError, AttributeError) as e:
        _red(ws, e)
        return
    if spec.get('credential') is not None:
        audit.binder(spec['credential'], purpose='lan-shell', gateway_id=gateway_id,
                     caller=ws.caller, target=f"{spec['host']}:{spec['port']}")
    log.info('lan shell opened through %s', gateway_id)
    try:
        open_lan_shell(spec, ws)
    except HostKeyMismatch as e:
        _red(ws, f'{e.host} is presenting an SSH host key that is not the one pinned for it. '
                 f'Expected {e.expected}, got {e.presented}. If it was reinstalled, forget its '
                 'host key and connect again.')
    except CredentialsNeeded as e:
        _red(ws, e)
    except paramiko.AuthenticationException:
        _red(ws, 'Permission denied.')
    except (OSError, paramiko.SSHException) as e:
        log.warning('lan shell through %s failed: %s', gateway_id, e)
        _red(ws, 'No SSH answer from the device through its gateway.')
    except Exception as e:                      # noqa: BLE001
        log.exception('lan shell through %s failed', gateway_id)
        _red(ws, f'{type(e).__name__}: {e}')
    finally:
        log.info('lan shell closed through %s', gateway_id)


def _first_message(message):
    if not isinstance(message, str) or not message.startswith('\x00'):
        raise ValueError('The session was not described.')
    body = json.loads(message[1:])
    if not isinstance(body, dict):
        raise ValueError('The session was not described.')
    return body


def _forward(body, what):
    host = str(check_reachable((body.get('target') or {}).get('mgmtHost')))
    port = body.get('port')
    if not isinstance(port, int) or port not in _FORWARD_PORTS:
        raise ValueError(f'{what} is reached through a gateway forward, '
                         f'{_FORWARD_PORTS.start} to {_FORWARD_PORTS.stop - 1}.')
    label = re.sub(r'[^A-Za-z0-9_.:-]', '', str(body.get('label') or ''))[:64]
    return host, port, label


def _lan_shell_spec(message, gateway_id=None):
    """lan_shell's first message, checked: it may dial a forward port on a
    reachable tunnel address and nothing else, as the TCP socket may."""
    body = _first_message(message)
    host, port, named = _forward(body, 'A LAN client')
    label = named or host
    credential = credentials.parse(body.get('credential'), allowed=credentials.SSH_KINDS,
                                   context=body.get('audit'), gateway_id=gateway_id,
                                   label=named or None, lan=True)
    user = body.get('user')
    if credential is not None and credential.username:
        user = credential.username
    if not isinstance(user, str) or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}', user):
        raise ValueError('No account to sign in as.')
    return {'host': host, 'port': port, 'user': user, 'label': label,
            'privateKey': body.get('privateKey') or None, 'hostKey': body.get('hostKey') or None,
            'credential': credential}


def lan_telnet(ws, gateway_id):
    """A browser telnet session to a client on the gateway's LAN, through the
    forward the gateway opened for it (telnet.py). With a telnet credential
    the prompts are answered here."""
    if not _authorize(ws):
        _red(ws, 'Unauthorized')
        return
    try:
        spec = _lan_telnet_spec(ws.receive(timeout=15), gateway_id)
    except (UnreachableHost, CredentialError, recipes.RecipeError, TypeError, ValueError,
            AttributeError) as e:
        _red(ws, e)
        return
    login = spec.get('login')
    if login is not None:
        audit.binder(login.credential, purpose='lan-telnet', gateway_id=gateway_id,
                     caller=ws.caller, target=f"{spec['host']}:{spec['port']}")
    log.info('lan telnet opened through %s', gateway_id)
    try:
        open_lan_telnet(spec, ws)
    except (OSError, EOFError) as e:
        log.warning('lan telnet through %s failed: %s', gateway_id, e)
        _red(ws, 'No telnet answer from the device through its gateway.')
    except Exception as e:                      # noqa: BLE001
        log.exception('lan telnet through %s failed', gateway_id)
        _red(ws, f'{type(e).__name__}: {e}')
    finally:
        if login is not None:
            login.finish('error', 'no password prompt')
        log.info('lan telnet closed through %s', gateway_id)


def _lan_telnet_spec(message, gateway_id=None):
    """lan_telnet's first message, checked as lan_shell's is."""
    body = _first_message(message)
    host, port, named = _forward(body, 'A LAN client')
    spec = {'host': host, 'port': port, 'label': named or host}
    credential = credentials.parse(body.get('credential'), allowed=('telnet',),
                                   context=body.get('audit'), gateway_id=gateway_id,
                                   label=named or None, lan=True)
    if credential is not None:
        spec['login'] = AutoLogin(credential, recipes.telnet_plan(credential, port))
    return spec


def _terminal(ws, gateway_id, command):
    """The socket is open before the token is checked, so a refusal is a red
    line in the terminal rather than a handshake that silently failed.

    The target comes in the query; a credential never does (query strings are
    logged). With `credential=1` in the query, the first message is a NUL-led
    {"credential": {...}, "audit": {...}}.
    """
    if not _authorize(ws):
        _red(ws, 'Unauthorized')
        return

    try:
        target = _target({
            'mgmtHost': ws.query.get('host'),
            'mgmtSshPort': ws.query.get('sshPort'),
            'model': ws.query.get('model'),
            'sshUser': ws.query.get('user'),
            'sshHostKey': ws.query.get('hostKey'),
            'sshKeyId': ws.query.get('keyId'),
            'sshCertificate': ws.query.get('certificate'),
            'fleetKey': ws.query.get('fleetKey'),
        })
        credential = None
        if ws.query.get('credential') == '1':
            body = _first_message(ws.receive(timeout=15))
            credential = _ssh_credential(body, gateway_id, 'tui' if command else 'shell',
                                         ws.caller,
                                         f"{target['mgmt_host']}:{target['mgmt_ssh_port']}")
    except (UnreachableHost, CredentialError, TypeError, ValueError) as e:
        _red(ws, e)
        return

    kind = 'tui' if command else 'shell'
    log.info('%s opened to %s', kind, gateway_id)
    try:
        open_shell(target, ws, command=command, credential=credential)
    except HostKeyMismatch as e:
        # A control frame as well as the red line: the one SSH failure with
        # something to do about it, and a terminal has no buttons.
        ws.send('\x00' + json.dumps({'hostKeyMismatch': _mismatch(e)}))
        _red(ws, e)
    except (CredentialsNeeded, HostKeysMissing) as e:
        _red(ws, e)
    except paramiko.AuthenticationException:
        _red(ws, 'Permission denied.')
    except OSError as e:
        log.warning('ssh connect to %s failed: %s', gateway_id, e)
        _red(ws, _NO_ANSWER)
    except Exception as e:                      # noqa: BLE001
        log.exception('%s to %s failed', kind, gateway_id)
        _red(ws, f'{type(e).__name__}: {e}')
    finally:
        log.info('%s closed to %s', kind, gateway_id)


socket_route('/gateways/{gateway_id}/shell', shell)
socket_route('/gateways/{gateway_id}/tui', tui)
socket_route('/gateways/{gateway_id}/session', session)
socket_route('/gateways/{gateway_id}/tcp', tcp)
socket_route('/gateways/{gateway_id}/lan-shell', lan_shell)
socket_route('/gateways/{gateway_id}/lan-telnet', lan_telnet)

_link = plugins.Link(app, guarded, reach)
_plugins = plugins.load(_link)
app.include_router(guarded)
