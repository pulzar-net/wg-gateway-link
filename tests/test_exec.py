"""A command a person typed, run against a real SSH server in this process.

What is pinned, and why:

  - stdin arrives whole and is then closed. `cat > file` waits for that EOF,
    and pushing a file over stdin is the only way to get one onto a gateway
    whose BusyBox has no base64.
  - stdout and stderr come back apart, with the exit status: a script reading
    the result has to tell an error from output.
  - Output past the limit is cut and said to be, and the command still ends
    rather than blocking on a full window.
  - A command that outlives the deadline comes back with no exit status and
    whatever it had printed, instead of holding the request open.
  - The route refuses what it cannot carry before dialling anything.

Run: python test_exec.py
"""

import base64
import os
import socket
import sys
import threading
import time

import paramiko


from wg_gateway_link import ssh  # noqa: E402

HOST_KEY = paramiko.ECDSAKey.generate()


class Server(paramiko.ServerInterface):
    def __init__(self):
        self.command = None
        self.ready = threading.Event()

    def check_auth_password(self, username, password):
        return paramiko.AUTH_SUCCESSFUL

    def get_allowed_auths(self, username):
        return 'password'

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_exec_request(self, channel, command):
        self.command = command.decode()
        self.ready.set()
        return True


def behave(channel, command):
    """A gateway, as far as these commands go."""
    if command == 'cat':
        data = bytearray()
        while True:
            chunk = channel.recv(65536)
            if not chunk:
                break
            data.extend(chunk)
        channel.sendall(bytes(data))
        channel.send_exit_status(0)
    elif command == 'fail':
        channel.sendall(b'partial\n')
        channel.sendall_stderr(b'no such file\n')
        channel.send_exit_status(2)
    elif command == 'flood':
        block = b'x' * 65536
        for _ in range((ssh.EXEC_OUTPUT_LIMIT // len(block)) + 8):
            channel.sendall(block)
        channel.send_exit_status(0)
    elif command == 'hang':
        channel.sendall(b'started\n')
        time.sleep(3)
        channel.send_exit_status(0)
    channel.close()


def serve(listener):
    """One connection, one exec, per call of `ssh.execute`."""
    while True:
        try:
            sock, _ = listener.accept()
        except OSError:
            return
        transport = paramiko.Transport(sock)
        transport.add_server_key(HOST_KEY)
        server = Server()
        transport.start_server(server=server)
        channel = transport.accept(10)
        if channel is None:
            continue
        server.ready.wait(5)
        threading.Thread(target=behave, args=(channel, server.command), daemon=True).start()


def main():
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(8)
    port = listener.getsockname()[1]
    threading.Thread(target=serve, args=(listener,), daemon=True).start()

    gateway = {'mgmt_host': '127.0.0.1', 'mgmt_ssh_port': port, 'ssh_user': 'root',
               'ssh_host_key': f'{HOST_KEY.get_name()} {HOST_KEY.get_base64()}',
               'fleet_key': False}
    # The fleet key and certificates are the real paths in; neither is what
    # this tests, so the password the server takes stands in for them.
    ssh._connect = lambda g, ask=None, credential=None: _password_connect(g)

    failures = []

    def check(what, got, want):
        print(f"  {'ok  ' if got == want else 'FAIL'}  {what}")
        if got != want:
            print(f'          want: {want!r}\n           got: {got!r}')
            failures.append(what)

    print('ssh.execute')
    payload = os.urandom(300_000) + b'\x00\xff end'
    out, err, status, cut = ssh.execute(gateway, 'cat', payload)
    check('stdin arrives whole, then EOF ends the command', (out == payload, status), (True, 0))

    out, err, status, cut = ssh.execute(gateway, 'fail')
    check('stdout and stderr come back apart, with the status',
          (out, err, status, cut), (b'partial\n', b'no such file\n', 2, False))

    out, err, status, cut = ssh.execute(gateway, 'flood')
    check('output past the limit is cut, said to be, and still ends',
          (len(out), status, cut), (ssh.EXEC_OUTPUT_LIMIT, 0, True))

    started = time.monotonic()
    out, err, status, cut = ssh.execute(gateway, 'hang', timeout=1)
    check('a command past its deadline returns what it printed and no status',
          (out, status, time.monotonic() - started < 2.5), (b'started\n', None, True))

    print('POST /gateways/<id>/exec')
    from wg_gateway_link import app as link_app
    link_app.check_reachable = lambda host: host
    seen = {}

    def fake_execute(target, command, stdin, timeout, credential=None):
        seen.update(target=target, command=command, stdin=stdin, timeout=timeout)
        return b'Linux gw-1\n', b'', 0, False

    link_app.execute = fake_execute
    path = '/gateways/0000000000000017/exec'

    from fastapi.testclient import TestClient
    from wg_gateway_link.auth import caller
    # The service token in front of the route is auth.py's, tested in
    # test_auth.py.
    link_app.app.dependency_overrides[caller] = lambda: None
    client = TestClient(link_app.app)

    def post(body):
        response = client.post(path, json=body)
        return response.status_code, response.json()
    base = {'mgmtHost': '100.96.0.3', 'sshHostKey': gateway['ssh_host_key']}

    status, body = post({**base, 'command': 'uname -a', 'timeout': 600})
    check('runs the command and returns its bytes',
          (status, base64.b64decode(body['stdout']), body['exitStatus'],
           body['timedOut']), (200, b'Linux gw-1\n', 0, False))
    check('the deadline is held under the proxy in front of the caller',
          seen['timeout'], link_app.EXEC_TIMEOUT_LIMIT)
    check('connection details are the gateway\'s, host key included',
          (seen['target']['mgmt_host'], seen['target']['ssh_host_key']),
          ('100.96.0.3', gateway['ssh_host_key']))

    post({**base, 'command': 'cat > /tmp/x',
                            'stdin': base64.b64encode(b'abc').decode()})
    check('stdin is decoded before it is written', seen['stdin'], b'abc')

    for what, extra, want in [
        ('no command', {'command': '  '}, 400),
        ('a command line too long to survive the session',
         {'command': 'echo ' + 'x' * link_app.EXEC_COMMAND_LIMIT}, 400),
        ('stdin that is not base64', {'command': 'cat', 'stdin': 'not base64!'}, 400),
        ('stdin over the limit',
         {'command': 'cat', 'stdin': base64.b64encode(
             b'x' * (link_app.EXEC_STDIN_LIMIT + 1)).decode()}, 413),
    ]:
        seen.clear()
        status, _ = post({**base, **extra})
        check(f'refuses {what} before dialling', (status, seen), (want, {}))

    listener.close()
    if failures:
        print(f'\n{len(failures)} failed')
        sys.exit(1)
    print('\nexec ok')


def _password_connect(gateway):
    client = ssh._client(gateway)
    client.connect(hostname=gateway['mgmt_host'], port=gateway['mgmt_ssh_port'],
                   username='root', password='x', allow_agent=False,
                   look_for_keys=False, timeout=5)
    return client


if __name__ == '__main__':
    main()
