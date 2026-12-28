"""A browser terminal to a client on a gateway's LAN: app.lan_shell's spec and
ssh.open_lan_shell, against an SSH server in this process.

Pinned:

  - the spec dials a forward port, 40000 to 40015, on an address the reach
    guard allows, as an account name and nothing else, and arrives as a
    NUL-led first message, never a query string;
  - with nothing pinned, the host key the client showed goes to the socket
    first, as a NUL frame for the caller, and the rest of the session holds to
    it; with a pin, nothing is reported and a different key stops the
    session before any password is asked for;
  - the caller's key signs in without a prompt; a key the client refuses, or
    none, asks for the password in the terminal, three times as ssh does,
    and the answer is what reaches the client;
  - the shell's bytes cross both ways.

Run: python test_lan_shell.py
"""

import io
import json
import os
import queue
import socket
import sys
import threading


import paramiko  # noqa: E402

from wg_gateway_link import app as gwlink  # noqa: E402
# The device listens on loopback here, which the guard never allows.
# The device stand-ins listen on loopback, which the guard always refuses;
# everything else still goes through it.
_guard = gwlink.check_reachable
gwlink.check_reachable = lambda host: host if host == '127.0.0.1' else _guard(host)
from wg_gateway_link import ssh  # noqa: E402

FAILED = []


def check(name, ok, detail=''):
    print(f"  {'ok  ' if ok else 'FAIL'}  {name}" + ('' if ok else f'  {detail}'))
    if not ok:
        FAILED.append(name)


class Browser:
    """The caller's end of the socket: answers prompts from a list, types once
    the shell is up, and closes when it has seen what it waited for."""

    def __init__(self, answers=(), typed='echo hi\r', until=b'HI'):
        self.answers = list(answers)
        self.inbox = queue.Queue()
        self.sent = []
        self.prompts = []
        self.typed, self.until = typed, until
        self.shell = b''

    def send(self, message):
        self.sent.append(message)
        if isinstance(message, str) and message.startswith('\x00'):
            control = json.loads(message[1:])
            if 'prompt' in control:
                self.prompts.append(control['prompt'])
                answer = self.answers.pop(0) if self.answers else ''
                self.inbox.put('\x00' + json.dumps({'answer': answer}))
            return
        data = message.encode() if isinstance(message, str) else message
        if not self.shell and self.typed:
            self.inbox.put(self.typed)
        self.shell += data
        if self.until in self.shell:
            self.inbox.put(None)
            raise ConnectionError('done')

    def receive(self, timeout=None):
        try:
            return self.inbox.get(timeout=timeout)
        except queue.Empty:
            return None

    def controls(self):
        return [json.loads(m[1:]) for m in self.sent
                if isinstance(m, str) and m.startswith('\x00')]


class Device(paramiko.ServerInterface):
    def __init__(self, password, key):
        self.password, self.key = password, key
        self.tried = []
        self.event = threading.Event()

    def get_allowed_auths(self, username):
        return 'publickey,password'

    def check_auth_password(self, username, password):
        self.tried.append(('password', username, password))
        ok = username == 'pi' and password == self.password
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        self.tried.append(('key', username, key.get_base64()))
        ok = self.key is not None and username == 'pi' and key.get_base64() == self.key.get_base64()
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == 'session' else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, *args):
        return True

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True


def serve(host_key, password='pw', key=None):
    """An SSH server on a free forward port that upper-cases each line back.
    Returns (port, device) once listening; serves as many connections as
    the client makes."""
    for port in gwlink._FORWARD_PORTS:
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            listener.bind(('127.0.0.1', port))
        except OSError:
            listener.close()
            continue
        listener.listen(4)
        break
    device = Device(password, key)

    def one(conn):
        transport = paramiko.Transport(conn)
        transport.add_server_key(host_key)
        try:
            transport.start_server(server=device)
        except Exception:                       # noqa: BLE001
            return
        channel = transport.accept(10)
        if channel is None:
            return
        device.event.wait(5)
        channel.send(b'$ ')
        line = b''
        try:
            while True:
                data = channel.recv(1024)
                if not data:
                    break
                line += data
                if b'\r' in line:
                    channel.send(line.upper().replace(b'ECHO ', b''))
                    line = b''
        except Exception:                       # noqa: BLE001
            pass
        finally:
            transport.close()

    def accept():
        listener.settimeout(20)
        try:
            while True:
                conn, _ = listener.accept()
                threading.Thread(target=one, args=(conn,), daemon=True).start()
        except OSError:
            pass

    threading.Thread(target=accept, daemon=True).start()
    return port, device, listener


def private_line(key):
    out = io.StringIO()
    key.write_private_key(out)
    return out.getvalue()


def openssh_private():
    """An Ed25519 key in OpenSSH format."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    raw = Ed25519PrivateKey.generate()
    text = raw.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                             serialization.NoEncryption()).decode()
    return text, paramiko.Ed25519Key.from_private_key(io.StringIO(text))


def spec(port, **extra):
    return {'host': '127.0.0.1', 'port': port, 'user': 'pi', 'label': 'plc-1', **extra}


def run(browser, what):
    try:
        ssh.open_lan_shell(what, browser)
        return None
    except Exception as e:                      # noqa: BLE001
        return e


def specs():
    print('the first message')
    good = '\x00' + json.dumps({'target': {'mgmtHost': '127.0.0.1'}, 'port': 40003,
                                'user': 'pi', 'label': 'plc-1\x1b[31m', 'privateKey': None})
    parsed = gwlink._lan_shell_spec(good)
    check('read from a NUL-led frame', (parsed['host'], parsed['port'], parsed['user']) ==
          ('127.0.0.1', 40003, 'pi'), parsed)
    check('the label loses what a terminal would act on', parsed['label'] == 'plc-131m', parsed)
    for what, message in [
        ('not NUL-led', json.dumps({'target': {'mgmtHost': '127.0.0.1'}, 'port': 40003, 'user': 'pi'})),
        ('a gateway\'s own sshd', '\x00' + json.dumps({'target': {'mgmtHost': '127.0.0.1'},
                                                        'port': 22, 'user': 'pi'})),
        ('a port past the range', '\x00' + json.dumps({'target': {'mgmtHost': '127.0.0.1'},
                                                        'port': 40016, 'user': 'pi'})),
        ('an account with a space', '\x00' + json.dumps({'target': {'mgmtHost': '127.0.0.1'},
                                                          'port': 40003, 'user': 'pi -o x'})),
        ('an address the guard refuses', '\x00' + json.dumps({'target': {'mgmtHost': '8.8.8.8'},
                                                               'port': 40003, 'user': 'pi'})),
    ]:
        try:
            gwlink._lan_shell_spec(message)
            check(f'refused: {what}', False, 'accepted')
        except (gwlink.UnreachableHost, ValueError, TypeError, AttributeError):
            check(f'refused: {what}', True)


def sessions():
    host = paramiko.Ed25519Key.generate() if hasattr(paramiko.Ed25519Key, 'generate') else None
    host = host or paramiko.RSAKey.generate(2048)
    line = f'{host.get_name()} {host.get_base64()}'

    print('a password, asked in the terminal')
    port, device, listener = serve(host)
    browser = Browser(answers=['wrong', 'pw'])
    error = run(browser, spec(port))
    check('the session ran', error is None or isinstance(error, ConnectionError), repr(error))
    check('the host key went to the caller first', browser.controls()[0] == {'hostKey': line},
          browser.controls()[:1])
    check('asked twice, the second time after a refusal',
          len(browser.prompts) == 2 and browser.prompts[0] == "pi@plc-1's password: "
          and browser.prompts[1].startswith('Permission denied'), browser.prompts)
    check('the answers reached the client as typed',
          [t[2] for t in device.tried if t[0] == 'password'] == ['wrong', 'pw'], device.tried)
    check('the shell carried both ways', b'HI' in browser.shell, browser.shell)
    check('the host key was reported once', [c for c in browser.controls() if 'hostKey' in c]
          == [{'hostKey': line}], browser.controls())
    listener.close()

    print('three wrong answers')
    port, device, listener = serve(host)
    browser = Browser(answers=['a', 'b', 'c'])
    error = run(browser, spec(port, hostKey=line))
    check('refused after three', isinstance(error, paramiko.AuthenticationException), repr(error))
    check('three prompts', len(browser.prompts) == 3, browser.prompts)
    check('nothing reported with a pin', not [c for c in browser.controls() if 'hostKey' in c],
          browser.controls())
    listener.close()

    print('no answer')
    port, device, listener = serve(host)
    browser = Browser(answers=[''])
    error = run(browser, spec(port, hostKey=line))
    check('an empty answer ends it', isinstance(error, ssh.CredentialsNeeded), repr(error))
    listener.close()

    print('the org\'s key')
    text, key = openssh_private()
    port, device, listener = serve(host, key=key)
    browser = Browser()
    error = run(browser, spec(port, privateKey=text, hostKey=line))
    check('signed in with no prompt', not browser.prompts and b'HI' in browser.shell,
          (browser.prompts, browser.shell, repr(error)))
    check('by key, never a password', [t[0] for t in device.tried] == ['key'], device.tried)
    listener.close()

    print('a key the client does not take')
    other, _ = openssh_private()
    port, device, listener = serve(host, key=key)
    browser = Browser(answers=['pw'])
    error = run(browser, spec(port, privateKey=other, hostKey=line))
    check('falls back to the password', len(browser.prompts) == 1 and b'HI' in browser.shell,
          (browser.prompts, repr(error)))
    listener.close()

    print('a different host key')
    impostor = paramiko.RSAKey.generate(2048)
    port, device, listener = serve(impostor)
    browser = Browser(answers=['pw'])
    error = run(browser, spec(port, hostKey=line))
    check('stops the session', isinstance(error, ssh.HostKeyMismatch), repr(error))
    check('before any password', not browser.prompts and not device.tried,
          (browser.prompts, device.tried))
    check('naming the device and both keys', isinstance(error, ssh.HostKeyMismatch)
          and error.host == 'plc-1' and error.expected and error.presented
          and error.expected != error.presented, repr(error))
    listener.close()


if __name__ == '__main__':
    specs()
    sessions()
    if FAILED:
        print(f'\n{len(FAILED)} failed')
        sys.exit(1)
    print('\nlan shell: ok')
