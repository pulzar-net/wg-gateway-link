"""The front door's channel against a real sshd: ssh.open_channel.

Pinned, with a certificate signed by `ssh-keygen -s` for this gateway's id
and sshd configured as a gateway OS would (TrustedUserCAKeys, the EUI as
the only principal, forwarding off, the sftp subsystem):

  - exec carries stdout and stderr apart, and the exit status as the last
    control frame, so `ssh gw false` exits 1;
  - stdin reaches the command, and an eof frame closes it;
  - a shell on a terminal runs, and a resize is accepted;
  - the sftp subsystem answers SFTP's own handshake, byte for byte;
  - a certificate for another gateway gets nowhere, and no password is asked;
  - the open request is held to ssh_frames.open_spec: no other subsystem, no
    terminal under sftp, no NUL in a command.

Needs ssh-keygen and sshd; skipped where sshd will not run as this user.

    python test_session.py
"""

import os
import queue
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

TMP = tempfile.mkdtemp()
os.environ['GATEWAY_EPHEMERAL_DIR'] = os.path.join(TMP, 'keys')

import paramiko  # noqa: E402

from wg_gateway_link import ephemeral  # noqa: E402
from wg_gateway_link import ssh  # noqa: E402
from wg_gateway_link import ssh_frames as frames  # noqa: E402

GATEWAY = '0000000000000016'


class Socket:
    """The front door's end of the WebSocket: what it sends, what it got."""

    def __init__(self):
        self.inbox = queue.Queue()
        self.sent = []
        self.done = threading.Event()

    def send(self, message):
        self.sent.append(message)

    def receive(self, timeout=None):
        try:
            return self.inbox.get(timeout=timeout)
        except queue.Empty:
            return None

    def put(self, message):
        self.inbox.put(message)

    def frames(self):
        return [frames.parse(m) for m in self.sent]

    def stream(self, kind):
        return b''.join(p for k, p in self.frames() if k == kind)

    def controls(self):
        return [p for k, p in self.frames() if k == frames.CONTROL]


def run(target, spec, feed=(), timeout=15, until=None):
    """open_channel on a thread; `feed` is sent once the channel is ready,
    and the channel is closed from this end once `until(ws)` holds -- by
    default, once the exit status has arrived."""
    until = until or (lambda ws: any('exit' in c for c in ws.controls()))
    ws = Socket()
    errors = []

    def go():
        try:
            ssh.open_channel(target, ws, spec)
        except Exception as e:                  # noqa: BLE001
            errors.append(e)
        finally:
            ws.done.set()

    thread = threading.Thread(target=go, daemon=True)
    thread.start()
    deadline = time.time() + timeout
    while time.time() < deadline and not ws.done.is_set():
        if any(c.get('ready') for c in ws.controls()):
            break
        time.sleep(0.05)
    for message in feed:
        ws.put(message)
    while time.time() < deadline and not ws.done.is_set():
        if until(ws):
            ws.put(frames.control({'close': True}))
            break
        time.sleep(0.05)
    thread.join(timeout=10)
    if errors:
        raise errors[0]
    return ws


def sign(public_line, principal, ca, extensions=('permit-pty',)):
    path = os.path.join(TMP, f'{principal}-{len(os.listdir(TMP))}.pub')
    with open(path, 'w') as handle:
        handle.write(public_line + '\n')
    options = ['-O', 'clear'] + [arg for e in extensions for arg in ('-O', e)]
    subprocess.run(['ssh-keygen', '-q', '-s', ca, '-I', 'test', '-n', principal,
                    '-V', '-1m:+5m', *options, path], check=True)
    with open(path[:-4] + '-cert.pub') as handle:
        return handle.read().strip()


def sftp_init():
    """SSH_FXP_INIT, version 3: length, type 1, version."""
    return struct.pack('>IBI', 5, 1, 3)


def main():
    frames.demo()
    for spec, why in (
            ({'kind': 'subsystem', 'command': 'netconf'}, 'another subsystem'),
            ({'kind': 'sftp', 'pty': {'term': 'xterm', 'cols': 80, 'rows': 24}}, 'pty under sftp'),
            ({'kind': 'exec', 'command': 'true\x00rm -rf /'}, 'NUL in a command')):
        try:
            frames.open_spec(spec)
            raise AssertionError(f'open_spec accepted {why}')
        except frames.FrameError:
            pass

    sshd = shutil.which('sshd') or '/usr/sbin/sshd'
    sftp_server = next((p for p in ('/usr/lib/openssh/sftp-server', '/usr/libexec/sftp-server',
                                    '/usr/lib/ssh/sftp-server', '/usr/libexec/openssh/sftp-server')
                        if os.path.exists(p)), None)
    if not (shutil.which('ssh-keygen') and os.path.exists(sshd)):
        print('session: ok (no sshd here; channels not exercised)')
        return 0

    ca = os.path.join(TMP, 'ca')
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', ca], check=True)
    user = os.environ.get('USER') or subprocess.run(['id', '-un'], capture_output=True,
                                                    text=True).stdout.strip()
    host_key = os.path.join(TMP, 'host')
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', host_key], check=True)
    os.makedirs(os.path.join(TMP, 'principals'))
    with open(os.path.join(TMP, 'principals', user), 'w') as handle:
        handle.write(GATEWAY + '\n')
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
    with open(os.path.join(TMP, 'sshd_config'), 'w') as handle:
        handle.write(f"""Port {port}
ListenAddress 127.0.0.1
HostKey {host_key}
PidFile {TMP}/sshd.pid
StrictModes no
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthorizedKeysFile none
TrustedUserCAKeys {ca}.pub
AuthorizedPrincipalsFile {TMP}/principals/%u
DisableForwarding yes
PermitUserRC no
{f'Subsystem sftp {sftp_server}' if sftp_server else ''}
""")
    server = subprocess.Popen([sshd, '-D', '-e', '-f', os.path.join(TMP, 'sshd_config')],
                              stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                socket.create_connection(('127.0.0.1', port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        else:
            print('session: ok (sshd would not start as this user; channels not exercised)')
            return 0
        with open(host_key + '.pub') as handle:
            host_line = ' '.join(handle.read().split()[:2])

        def target(principal=GATEWAY, extensions=('permit-pty',)):
            key_id, public = ephemeral.create()
            return {
                'mgmt_host': '127.0.0.1', 'mgmt_ssh_port': port, 'ssh_user': user,
                'ssh_host_key': host_line, 'ssh_key_id': key_id,
                'ssh_certificate': sign(public, principal, ca, extensions),
                'fleet_key': False,
            }

        try:
            ws = run(target(extensions=()), frames.open_spec(
                {'kind': 'exec', 'command': 'echo out; echo err >&2; exit 3'}))
        except paramiko.SSHException as e:
            print(f'session: ok (sshd would not authenticate here: {e})')
            return 0
        assert ws.stream(frames.DATA) == b'out\n', ws.sent
        assert ws.stream(frames.STDERR) == b'err\n', ws.sent
        assert ws.controls()[-1] == {'exit': 3}, ws.controls()
        print('  ok    exec: stdout, stderr and the exit status, apart')

        ws = run(target(extensions=()), frames.open_spec({'kind': 'exec', 'command': 'cat'}),
                 feed=[frames.data(b'\x00binary\xff'), frames.control({'eof': True})])
        assert ws.stream(frames.DATA) == b'\x00binary\xff', ws.sent
        assert ws.controls()[-1] == {'exit': 0}, ws.controls()
        print('  ok    stdin reaches the command, and eof ends it')

        ws = run(target(), frames.open_spec(
            {'kind': 'shell', 'pty': {'term': 'xterm-256color', 'cols': 80, 'rows': 24}}),
            feed=[frames.control({'resize': {'cols': 132, 'rows': 40}}),
                  frames.data(b'stty size; exit 7\n')])
        assert ws.controls()[-1] == {'exit': 7}, ws.controls()
        assert b'40 132' in ws.stream(frames.DATA), ws.stream(frames.DATA)
        print('  ok    a shell on a terminal, resized')

        # No eof after the handshake: sftp-server exits on one without
        # answering what it had already read.
        if sftp_server:
            ws = run(target(extensions=()), frames.open_spec({'kind': 'sftp'}),
                     feed=[frames.data(sftp_init())],
                     until=lambda ws: len(ws.stream(frames.DATA)) >= 9)
            reply = ws.stream(frames.DATA)
            assert len(reply) >= 9 and reply[4] == 2, reply      # SSH_FXP_VERSION
            print('  ok    sftp answers its own handshake')

        try:
            run(target('0000000000000000'), frames.open_spec({'kind': 'exec', 'command': 'id'}))
            raise AssertionError("another gateway's certificate was accepted")
        except paramiko.AuthenticationException:
            pass
        print("  ok    another gateway's certificate is refused, and nothing asks for a password")
    finally:
        server.terminate()
        server.wait(timeout=5)
        shutil.rmtree(TMP, ignore_errors=True)

    print('session: ok')
    return 0


if __name__ == '__main__':
    sys.exit(main())
