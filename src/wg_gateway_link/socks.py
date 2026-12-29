"""SOCKS5 to one site's LAN, through that site's gateway.

A cloud service that speaks plain TCP to devices at a site (MQTT, SSH,
HTTPS, a device's own protocol) cannot be routed there: every site is
192.168.1.x. A grant names the site instead. The caller (OIDC-authenticated,
as on every route) asks for one with the gateway's target and the LAN addresses
the connection may reach; it gets a SOCKS5 username and password that work
for that site alone, until the grant ends.

    caller ── POST /gateways/{id}/socks ──> grant: username, password, port
    client ── SOCKS5 CONNECT 192.168.1.20:443 (that username) ──> this pod
           ── SSH direct-tcpip, over the tunnel, from the gateway ──> the device

A SOCKS5 password is at most 255 bytes, too short for an access token, so the
token buys a grant and the grant's credential opens connections: 32 random
bytes, bound to one site, its allow list and an expiry.

Every CONNECT is held to the grant: a literal address (no names: DNS would
choose the target after the check), inside one of its allow entries (private
ranges, /16 or narrower), never loopback, link-local or multicast, and within
the grant's connection limit. UDP is not carried. Each connection is audited
with the site, the target and the caller.

The SOCKS5 protocol is asyncio-socks-server's; this module is its policy:
an addon that authenticates, decides and dials, and never lets the library
dial from this pod itself.
"""

import asyncio
import contextvars
import hashlib
import hmac
import ipaddress
import logging
import os
import secrets
import socket
import threading
import time

from asyncio_socks_server import Addon, Address, Connection, Server

from . import audit, reach

log = logging.getLogger(__name__)

ENABLED = os.getenv('SOCKS_ENABLED', '0') == '1'
HOST = os.getenv('SOCKS_HOST', '0.0.0.0')
PORT = int(os.getenv('SOCKS_PORT', '1080'))
# What callers are told to dial, e.g. the Service's name; empty leaves it out.
ADVERTISE_HOST = os.getenv('SOCKS_ADVERTISE_HOST', '').strip()
MAX_GRANTS = int(os.getenv('SOCKS_MAX_GRANTS', '256'))
DEFAULT_TTL = int(os.getenv('SOCKS_TTL_SECONDS', '3600'))
MAX_TTL = 12 * 3600
DEFAULT_CONNECTIONS = 32
MAX_CONNECTIONS = 256
MAX_ALLOW = 256
DIAL_SECONDS = 15
_USER = 'gwl-'


class Refused(Exception):
    """A grant or a connection this module will not make."""


def _never(address):
    return (address.is_loopback or address.is_link_local or address.is_multicast
            or address.is_unspecified or address.is_reserved)


def _ours():
    """Ranges a site's gateway must never be asked to dial: the gateways' own
    tunnel addresses (other sites), the cluster, and the hub."""
    ranges = list(reach._ALLOWED) + list(reach._CLUSTER)
    if reach.HUB_ADDRESS:
        ranges.append(ipaddress.ip_interface(reach.HUB_ADDRESS).network)
    return ranges


def parse_allow(entries):
    """[(network, ports or None)] from the caller's allow list, or Refused."""
    if not isinstance(entries, list) or not entries or len(entries) > MAX_ALLOW:
        raise Refused(f'allow is a list of 1 to {MAX_ALLOW} LAN addresses or ranges.')
    out = []
    for entry in entries:
        entry = {'address': entry} if isinstance(entry, str) else entry
        if not isinstance(entry, dict) or not isinstance(entry.get('address'), str):
            raise Refused('An allow entry is an address or range, with optional ports.')
        try:
            network = ipaddress.ip_network(entry['address'], strict=False)
        except ValueError:
            raise Refused(f"Not an address or range: {entry['address'][:64]}") from None
        widest = 16 if network.version == 4 else 48
        if network.prefixlen < widest:
            raise Refused(f'{network} is wider than a LAN (/{widest} at most).')
        if not network.is_private or _never(network.network_address):
            raise Refused(f'{network} is not a LAN range.')
        if any(network.version == o.version and network.overlaps(o) for o in _ours()):
            raise Refused(f'{network} overlaps the gateways\' own or the cluster\'s ranges.')
        ports = entry.get('ports')
        if ports is not None and not (
                isinstance(ports, list) and 0 < len(ports) <= 64 and all(
                    isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535
                    for p in ports)):
            raise Refused('ports is a list of 1 to 64 port numbers.')
        out.append((network, frozenset(ports) if ports else None))
    return out


class Grant:
    """One site's SOCKS5 credential and the SSH connection to its gateway."""

    def __init__(self, gateway_id, caller, box, allow, ttl, limit, context, client):
        self.id = _USER + secrets.token_hex(12)
        self.password = secrets.token_urlsafe(32)
        self._digest = hashlib.sha256(self.password.encode()).digest()
        self.gateway_id = gateway_id
        self.caller = caller
        self.box = box
        self.allow = allow
        self.expires = time.time() + ttl
        self.limit = limit
        self.context = context
        self.client = client
        self.active = 0
        self.closed = False
        self._lock = threading.Lock()
        self._channels = set()

    def matches(self, password):
        return hmac.compare_digest(self._digest, hashlib.sha256(password.encode()).digest())

    def target(self, host, port):
        """The address a CONNECT may reach, or Refused."""
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            raise Refused('Literal addresses only.') from None
        if _never(address):
            raise Refused(f'{address} is never reachable.')
        for network, ports in self.allow:
            if address in network and (ports is None or port in ports):
                return address
        raise Refused(f'{address}:{port} is not on this grant.')

    def open(self, address, port):
        """A direct-tcpip channel from the gateway to address:port."""
        with self._lock:
            if self.closed:
                raise Refused('The grant has ended.')
            if self.active >= self.limit:
                raise Refused('The grant is at its connection limit.')
            self.active += 1
        try:
            transport = self.client.get_transport()
            if transport is None or not transport.is_active():
                raise Refused("The gateway's connection has dropped; ask for a new grant.")
            channel = transport.open_channel('direct-tcpip', (str(address), port),
                                             ('127.0.0.1', 0), timeout=DIAL_SECONDS)
        except BaseException:
            self.release()
            raise
        with self._lock:
            self._channels.add(channel)
        return channel

    def release(self, channel=None):
        with self._lock:
            self.active = max(self.active - 1, 0)
            self._channels.discard(channel)

    def close(self):
        with self._lock:
            if self.closed:
                return 0
            self.closed = True
            channels = list(self._channels)
            self._channels.clear()
        for channel in channels:
            try:
                channel.close()
            except Exception:  # noqa: BLE001 -- closing what may already be gone
                pass
        try:
            self.client.close()
        except Exception:  # noqa: BLE001
            pass
        return len(channels)

    def describe(self):
        return {'grantId': self.id, 'gatewayId': self.gateway_id,
                'expiresAt': int(self.expires), 'connections': self.active}


class Registry:
    def __init__(self):
        self._grants = {}
        self._lock = threading.Lock()

    def add(self, grant):
        with self._lock:
            live = [g for g in self._grants.values() if not g.closed]
            if len(live) >= MAX_GRANTS:
                raise Refused('This instance holds as many grants as it may.')
            self._grants[grant.id] = grant

    def find(self, username, password):
        """The live grant these SOCKS5 credentials name, or None."""
        with self._lock:
            grant = self._grants.get(username)
        if grant is None or grant.closed or grant.expires < time.time():
            # Same work either way, so a wrong name and a wrong password look alike.
            hmac.compare_digest(b'\0' * 32, hashlib.sha256(password.encode()).digest())
            return None
        return grant if grant.matches(password) else None

    def get(self, grant_id):
        with self._lock:
            return self._grants.get(grant_id)

    def remove(self, grant_id):
        with self._lock:
            return self._grants.pop(grant_id, None)

    def expired(self):
        now = time.time()
        with self._lock:
            gone = [g for g in self._grants.values() if g.closed or g.expires < now]
            for grant in gone:
                self._grants.pop(grant.id, None)
        return gone

    def all(self):
        with self._lock:
            return list(self._grants.values())

    def count(self):
        with self._lock:
            return sum(1 for g in self._grants.values() if not g.closed)


registry = Registry()


def end(grant, reason, caller=None):
    closed = grant.close()
    audit.emit('socks.end', gatewayId=grant.gateway_id, grant=audit.session_tag(grant.id),
               caller=caller or grant.caller, reason=reason, connections=closed,
               context=grant.context or None)
    return closed


def sweep():
    for grant in registry.expired():
        end(grant, 'expired')


# ── the SOCKS5 side ──────────────────────────────────────────────────────────

# on_auth and on_connect run in the same task, one per client connection, so
# the grant found by one is the grant the other holds to.
_grant = contextvars.ContextVar('socks_grant', default=None)
_open = contextvars.ContextVar('socks_open', default=None)


async def _bridge(channel):
    """asyncio streams over a paramiko channel, through a socket pair."""
    ours, theirs = socket.socketpair()

    def down():
        try:
            while True:
                data = channel.recv(32768)
                if not data:
                    break
                theirs.sendall(data)
        except OSError:
            pass
        finally:
            try:
                theirs.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def up():
        try:
            while True:
                data = theirs.recv(32768)
                if not data:
                    break
                channel.sendall(data)
        except OSError:
            pass
        finally:
            try:
                channel.shutdown_write()
            except Exception:  # noqa: BLE001
                pass

    threads = [threading.Thread(target=f, daemon=True, name=f'socks-{f.__name__}')
               for f in (down, up)]
    for thread in threads:
        thread.start()

    def reap():
        for thread in threads:
            thread.join()
        channel.close()
        theirs.close()

    threading.Thread(target=reap, daemon=True, name='socks-reap').start()
    reader, writer = await asyncio.open_connection(sock=ours)
    return reader, writer


class SiteRouter(Addon):
    """The policy: who may connect, where, and how. Never abstains on
    authentication or connection, so the library never dials by itself."""

    async def on_start(self):
        async def sweeper():
            while True:
                await asyncio.sleep(15)
                await asyncio.get_running_loop().run_in_executor(None, sweep)
        self._sweeper = asyncio.get_running_loop().create_task(sweeper())

    async def on_auth(self, username, password):
        grant = registry.find(username, password)
        _grant.set(grant)
        if grant is None:
            audit.emit('socks.auth', result='refused')
        return grant is not None

    async def on_connect(self, flow):
        grant = _grant.get()
        if grant is None:
            raise Refused('Not authenticated.')
        where = f'{flow.dst.host}:{flow.dst.port}'
        try:
            address = grant.target(flow.dst.host, flow.dst.port)
            loop = asyncio.get_running_loop()
            channel = await asyncio.wait_for(
                loop.run_in_executor(None, grant.open, address, flow.dst.port),
                DIAL_SECONDS + 5)
        except Exception as e:
            result = 'refused' if isinstance(e, Refused) else 'error'
            audit.emit('socks.connect', gatewayId=grant.gateway_id,
                       grant=audit.session_tag(grant.id), caller=grant.caller, target=where,
                       result=result, detail=str(e) if isinstance(e, Refused) else type(e).__name__,
                       context=grant.context or None)
            raise
        _open.set((channel, time.monotonic()))
        audit.emit('socks.connect', gatewayId=grant.gateway_id, grant=audit.session_tag(grant.id),
                   caller=grant.caller, target=where, result='ok',
                   context=grant.context or None)
        try:
            reader, writer = await _bridge(channel)
        except Exception:
            grant.release(channel)
            channel.close()
            _open.set(None)
            raise
        return Connection(reader=reader, writer=writer, address=Address('0.0.0.0', 0))

    async def on_udp_associate(self, flow):
        raise Refused('UDP is not carried.')

    async def on_flow_close(self, flow):
        grant, opened = _grant.get(), _open.get()
        if grant is None or opened is None:
            return
        channel, started = opened
        grant.release(channel)
        audit.emit('socks.close', gatewayId=grant.gateway_id, grant=audit.session_tag(grant.id),
                   caller=grant.caller, target=f'{flow.dst.host}:{flow.dst.port}',
                   bytesUp=flow.bytes_up, bytesDown=flow.bytes_down,
                   seconds=round(time.monotonic() - started, 1), context=grant.context or None)


class _Server(Server):
    def _install_signal_handlers(self):
        # Runs on its own thread inside the service, which owns the signals.
        pass


_server = None
_thread = None
_loop = None


def start(host=None, port=None):
    """Serve SOCKS5 on its own thread and event loop; the bound port."""
    global _server, _thread, _loop
    ready = threading.Event()
    router = SiteRouter()

    class Ready(Addon):
        async def on_start(self):
            global _loop
            _loop = asyncio.get_running_loop()
            ready.set()

    # A server-level credential that can never match: SOCKS5 username and
    # password are required, and SiteRouter decides every one.
    _server = _Server(host=HOST if host is None else host, port=PORT if port is None else port,
                      addons=[Ready(), router], auth=('', secrets.token_hex(32)),
                      shutdown_timeout=5.0)
    _thread = threading.Thread(target=_server.run, daemon=True, name='socks5')
    _thread.start()
    if not ready.wait(10):
        raise RuntimeError('The SOCKS5 server did not start.')
    # The listener is bound just after on_start; wait until it answers.
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if _server.port:
            try:
                socket.create_connection(('127.0.0.1', _server.port), timeout=1).close()
                break
            except OSError:
                pass
        time.sleep(0.05)
    else:
        raise RuntimeError('The SOCKS5 server did not start listening.')
    log.info('socks5 listening on %s:%s', _server.host, _server.port)
    return _server.port


def bound_port():
    return _server.port if _server is not None else None


def stop():
    if _server is not None and _loop is not None:
        _loop.call_soon_threadsafe(_server.request_shutdown)
        _thread.join(10)
    for grant in registry.all():
        registry.remove(grant.id)
        end(grant, 'stopped')
