"""The front door's TCP socket (`ssh -J`): what it dials and what it carries.

Pinned:

  - it dials a forward port, 40000 to 40015, and nothing else: not a
    gateway's own sshd or web UI, which a hop that carries bytes it cannot
    read must never reach;
  - the address is held to the reach guard, as every other dial is;
  - `ready` is said once the device has answered, before any byte, and the
    bytes cross both ways untouched;
  - the device closing ends the tunnel with a close.

The route in front of it checks the service token as every socket here does.

Run: python test_tunnel.py
"""

import os
import queue
import socket
import sys
import threading


from wg_gateway_link import app as gwlink  # noqa: E402
from wg_gateway_link import ssh_frames as frames  # noqa: E402


class FakeSocket:
    def __init__(self, *incoming):
        self.incoming = queue.Queue()
        for message in incoming:
            self.incoming.put(message)
        self.sent = queue.Queue()

    def receive(self, timeout=None):
        try:
            return self.incoming.get(timeout=timeout)
        except queue.Empty:
            return None

    def send(self, message):
        self.sent.put(message)

    def next(self):
        return frames.parse(self.sent.get(timeout=5))


def echo_server():
    """An upper-casing echo on a free forward port; closes after one line."""
    for port in gwlink._FORWARD_PORTS:
        server = socket.socket()
        try:
            server.bind(('127.0.0.1', port))
        except OSError:
            server.close()
            continue
        server.listen(1)

        def serve():
            conn, _ = server.accept()
            with conn:
                conn.sendall(b'SSH-2.0-device\r\n')
                conn.sendall(conn.recv(1024).upper())
            server.close()

        threading.Thread(target=serve, daemon=True).start()
        return port
    raise RuntimeError('every forward port is taken on this machine')


def run(ws):
    thread = threading.Thread(target=gwlink.relay_tcp, args=(ws, '0000000000000011'), daemon=True)
    thread.start()
    return thread


def check(name, ok, detail=''):
    if not ok:
        raise AssertionError(f'{name}: {detail}')
    print(f'  ok    {name}')


def main():
    print('tunnel')
    gwlink.check_reachable = lambda host: host

    for port in (22, 443, 39999, 40016):
        ws = FakeSocket(frames.control({'target': {'mgmtHost': '127.0.0.1'}, 'port': port}))
        run(ws).join(5)
        kind, body = ws.next()
        check(f'port {port} is not dialled', kind == frames.CONTROL and 'error' in body, body)

    def unreachable(host):
        raise gwlink.UnreachableHost(f'{host} is not a gateway address')
    gwlink.check_reachable = unreachable
    ws = FakeSocket(frames.control({'target': {'mgmtHost': '10.43.0.10'}, 'port': 40000}))
    run(ws).join(5)
    kind, body = ws.next()
    check('an address the reach guard refuses is not dialled',
          kind == frames.CONTROL and 'not a gateway address' in body.get('error', ''), body)
    gwlink.check_reachable = lambda host: host

    port = echo_server()
    ws = FakeSocket(frames.control({'target': {'mgmtHost': '127.0.0.1'}, 'port': port}))
    thread = run(ws)
    check('ready comes first', ws.next() == (frames.CONTROL, {'ready': True}))
    check("the device's bytes arrive as they were sent",
          ws.next() == (frames.DATA, b'SSH-2.0-device\r\n'))
    ws.incoming.put(frames.data(b'ssh-2.0-client\r\n'))
    check('...and ours reach it', ws.next() == (frames.DATA, b'SSH-2.0-CLIENT\r\n'))
    check('the device closing closes the tunnel', ws.next() == (frames.CONTROL, {'close': True}))
    thread.join(5)
    check('...and ends the socket', not thread.is_alive())
    print('tunnel: ok')


if __name__ == '__main__':
    main()
