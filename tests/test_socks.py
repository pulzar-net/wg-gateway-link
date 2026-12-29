"""SOCKS5 to one site's LAN, through its gateway.

Pinned, with a stand-in gateway whose direct-tcpip lands on a local echo server:

  - a grant's allow list is LAN ranges only: no 0.0.0.0/0, no public
    address, no loopback, nothing wider than /16;
  - the grant's username and password, and only those, open connections;
    no-auth is never offered;
  - a CONNECT reaches only an allowed address and port, literal addresses
    only, and no UDP; the pod itself never dials;
  - bytes cross both ways through the gateway's channel;
  - the connection limit holds;
  - every grant, connection and close is audited with site, target and
    caller, and the password is in none of it;
  - another gateway's route cannot end a grant; ending it stops its
    credential.

    python test_socks.py
"""

import ipaddress
import json
import logging
import os
import socket
import struct
import threading
import time

os.environ['SOCKS_ENABLED'] = '1'
os.environ['SOCKS_PORT'] = '0'
os.environ['SOCKS_HOST'] = '127.0.0.1'

from fastapi.testclient import TestClient  # noqa: E402

from wg_gateway_link import app as gwlink  # noqa: E402
from wg_gateway_link import audit, socks  # noqa: E402
from wg_gateway_link.auth import caller  # noqa: E402


def echo_server():
    server = socket.socket()
    server.bind(('127.0.0.1', 0))
    server.listen(16)

    def serve(conn):
        with conn:
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                conn.sendall(data.upper())

    def accept():
        while True:
            conn, _ = server.accept()
            threading.Thread(target=serve, args=(conn,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    return server.getsockname()[1]


ECHO = echo_server()
DIALED = []


class Channel:
    def __init__(self, sock):
        self.sock = sock

    def recv(self, n):
        return self.sock.recv(n)

    def sendall(self, data):
        self.sock.sendall(data)

    def shutdown_write(self):
        self.sock.shutdown(socket.SHUT_WR)

    def close(self):
        self.sock.close()


class Transport:
    active = True

    def is_active(self):
        return self.active

    def open_channel(self, kind, dest, src, timeout=None):
        assert kind == 'direct-tcpip'
        DIALED.append(dest)
        return Channel(socket.create_connection(('127.0.0.1', ECHO)))


class Client:
    def __init__(self):
        self.transport = Transport()
        self.closed = False

    def get_transport(self):
        return self.transport

    def close(self):
        self.closed = True


BOXES = []


def fake_connect(target, credential=None):
    client = Client()
    BOXES.append((target, client))
    return client


def check(name, ok, detail=''):
    if not ok:
        raise AssertionError(f'{name}: {detail}')
    print(f'  ok    {name}')


def socks_connect(port, user, password, host, dport, atyp=None):
    """A SOCKS5 client by hand: (auth ok, reply code, socket)."""
    s = socket.create_connection(('127.0.0.1', port), timeout=10)
    s.sendall(b'\x05\x01\x02')
    method = s.recv(2)
    if method != b'\x05\x02':
        return None, method, s
    u, p = user.encode(), password.encode()
    s.sendall(b'\x01' + bytes([len(u)]) + u + bytes([len(p)]) + p)
    status = s.recv(2)
    if status != b'\x01\x00':
        return False, None, s
    if atyp == 'domain':
        name = host.encode()
        address = b'\x03' + bytes([len(name)]) + name
    else:
        address = b'\x01' + ipaddress.ip_address(host).packed
    s.sendall(b'\x05\x01\x00' + address + struct.pack('>H', dport))
    reply = s.recv(10)
    return True, reply[1] if len(reply) > 1 else None, s


class Lines(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage() + json.dumps(getattr(record, 'audit_event', {})))


def main():
    print('socks')
    lines = Lines()
    logging.getLogger().addHandler(lines)
    audit.sink = []
    gwlink.ssh_connect = fake_connect
    gwlink.check_reachable = lambda host: ipaddress.ip_address(host)
    gwlink.app.dependency_overrides[caller] = lambda: None
    target = {'mgmtHost': '100.96.0.2'}

    with TestClient(gwlink.app) as client:
        port = socks.bound_port()
        check('the endpoint is listening', port, port)
        check('/health names it', client.get('/health').json()['socks']['enabled'] is True)

        # tests/run.py: the gateways are 100.96.0.0/16 and 10.0.0.0/8.
        for bad in (['0.0.0.0/0'], ['8.8.8.8'], ['127.0.0.1'], ['10.9.0.0/24'], ['10.42.0.5'],
                    ['172.16.0.0/12'], ['169.254.1.1'],
                    [], 'x', [{'address': '192.168.1.5', 'ports': [0]}]):
            r = client.post('/gateways/g1/socks', json={**target, 'allow': bad})
            check(f'allow {bad!r} refused', r.status_code == 400, r.text)
        check('...before any gateway was signed in to', not BOXES, BOXES)

        r = client.post('/gateways/g1/socks', json={
            **target, 'maxConnections': 1, 'audit': {'org': 'o-17'},
            'allow': ['192.168.1.0/24', {'address': '172.16.5.30', 'ports': [1883]}]})
        check('a grant', r.status_code == 200, r.text)
        grant = r.json()
        user, password = grant['username'], grant['password']
        check('...with its own credential', user.startswith('gwl-') and len(password) >= 40, grant)
        check('...on the endpoint', grant['port'] == port, grant)

        ok, method, s = socks_connect(port, user, 'wrong', '192.168.1.20', 443)
        s.close()
        check('a wrong password is refused', ok is False)
        ok, method, s = socks_connect(port, 'gwl-' + '0' * 24, password, '192.168.1.20', 443)
        s.close()
        check('another username is refused', ok is False)
        s = socket.create_connection(('127.0.0.1', port), timeout=10)
        s.sendall(b'\x05\x01\x00')
        check('no-auth is never offered', s.recv(2) == b'\x05\xff')
        s.close()

        ok, rep, s = socks_connect(port, user, password, '192.168.1.20', 443)
        check('an allowed address connects', ok and rep == 0, rep)
        s.sendall(b'hello device')
        check('bytes cross both ways', s.recv(64) == b'HELLO DEVICE')
        check('...through the gateway', DIALED[-1] == ('192.168.1.20', 443), DIALED)

        ok2, rep2, s2 = socks_connect(port, user, password, '192.168.1.21', 80)
        check('the connection limit holds', ok2 and rep2 == 2, rep2)
        s2.close()
        s.close()
        time.sleep(0.5)

        dialed = len(DIALED)
        for host, dport, kind in (('192.168.2.5', 443, None), ('172.16.5.30', 22, None),
                                  ('127.0.0.1', 80, None), ('8.8.8.8', 53, None),
                                  ('router.lan', 80, 'domain')):
            ok, rep, s = socks_connect(port, user, password, host, dport, kind)
            s.close()
            check(f'{host}:{dport} is not reached', ok and rep == 2, rep)
        ok, rep, s = socks_connect(port, user, password, '172.16.5.30', 1883)
        check('an allowed port on an allowed host is', ok and rep == 0, rep)
        s.close()
        time.sleep(0.5)
        check('nothing refused was dialled', len(DIALED) == dialed + 1, DIALED[dialed:])

        s = socket.create_connection(('127.0.0.1', port), timeout=10)
        s.sendall(b'\x05\x01\x02')
        s.recv(2)
        u, p = user.encode(), password.encode()
        s.sendall(b'\x01' + bytes([len(u)]) + u + bytes([len(p)]) + p)
        s.recv(2)
        s.sendall(b'\x05\x03\x00\x01' + bytes(4) + b'\x00\x00')
        check('UDP is not carried', s.recv(10)[1] == 2)
        s.close()

        r = client.delete(f"/gateways/g2/socks/{user}")
        check("another gateway's route cannot end it", r.status_code == 404, r.text)
        r = client.delete(f"/gateways/g1/socks/{user}")
        check('the grant ends', r.status_code == 200 and r.json()['closed'], r.text)
        check('...and the gateway connection closes', BOXES[-1][1].closed)
        ok, rep, s = socks_connect(port, user, password, '192.168.1.20', 443)
        s.close()
        check('...and its credential stops', ok is False)

    events = [e['event'] for e in audit.sink]
    check('the grant is audited', 'socks.grant' in events, events)
    connects = [e for e in audit.sink if e['event'] == 'socks.connect']
    check('every connection is audited',
          {e['result'] for e in connects} == {'ok', 'refused'}
          and all(e['gatewayId'] == 'g1' and e['target'] for e in connects), connects)
    check('...with the caller context', all(e.get('context') == {'org': 'o-17'} for e in connects))
    closes = [e for e in audit.sink if e['event'] == 'socks.close']
    check('closes carry the bytes', closes and closes[0]['bytesUp'] == 12, closes)
    check('the end is audited', 'socks.end' in events, events)
    text = '\n'.join(lines.lines) + json.dumps(audit.sink)
    check('the password is in no log or audit event', password not in text)
    print('socks: ok')


if __name__ == '__main__':
    main()
