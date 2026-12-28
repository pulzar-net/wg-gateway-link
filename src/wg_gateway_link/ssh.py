"""SSH to a gateway, and to a device on its LAN, over the tunnel.

paramiko is synchronous: one thread holds one interactive session, against
app.py's BlockingSocket. No async rewrite.

How this service signs in to a gateway, in order:

  1. a certificate: a key made for the one session (ephemeral.py), certified
     by the caller's SSH CA for that gateway alone, for a few minutes;
  2. the credential block's ssh-key, when the caller sent one;
  3. the fleet key (GATEWAY_SSH_KEY_PATH), where a deploy mounts one and the
     caller allows it (fleetKey);
  4. the credential block's ssh-password, answered to a password or a single
     keyboard-interactive prompt, only when every key above was refused;
  5. a person typing a password into the terminal, for interactive sessions.

No credential is stored here. Who opened the session is the caller's record.
"""

import base64
import hashlib
import json
import logging
import os
import select
import socket
import threading
import time

import paramiko

from . import ephemeral
from .credentials import CredentialError

logger = logging.getLogger(__name__)

GATEWAY_SSH_USER = os.getenv('GATEWAY_SSH_USER', 'root')
GATEWAY_SSH_KEY_PATH = os.getenv('GATEWAY_SSH_KEY_PATH', '')
# Mounted from the same secret as the private key. This has to be loaded
# explicitly: `load_system_host_keys()` reads ~/.ssh/known_hosts, which does
# not exist in this image, so the file we actually ship was never consulted
# and every connection failed with "not found in known_hosts" regardless of
# what the secret contained.
GATEWAY_SSH_KNOWN_HOSTS = os.getenv(
    'GATEWAY_SSH_KNOWN_HOSTS_PATH', '/etc/gateway-ssh/known_hosts')

class CredentialsNeeded(RuntimeError):
    """No key worked and no password could be obtained."""


class HostKeysMissing(RuntimeError):
    """No pinned host keys, so nothing can be trusted. Deliberately fatal:
    the alternative is trusting whatever answers on the address."""


class HostKeyMismatch(RuntimeError):
    """The gateway presented a key that is not the one we have pinned.

    Reported apart from every other SSH failure because it is the only one an
    operator can resolve from the console, and because the two things it can
    mean are very different. A reflashed gateway generates a new key and has
    not reported it yet — that is most of them, and the fix is to pin what it
    is presenting. The other is that this address is now answered by something
    else, and pinning that would be handing it the session.

    So this carries both fingerprints rather than just saying no. Telling
    somebody the key changed without showing them what to compare is telling
    them to click through it.
    """

    def __init__(self, host, port, expected, presented):
        super().__init__(
            f'{host} is presenting an SSH host key that is not the one pinned '
            f'for it. Expected {expected}, got {presented}.')
        self.host = host
        self.port = port
        self.expected = expected
        self.presented = presented
        # The key itself, in the one line format known_hosts and
        # `ssh-keygen -lf` both speak, so what gets pinned is what a technician
        # can read off the gateway and compare.
        self.presented_key = None


def fingerprint(key):
    """`SHA256:…`, spelled the way ssh and ssh-keygen spell it.

    Not the raw base64: nobody compares 68 characters correctly, and the
    fingerprint is what the gateway prints on its own console.
    """
    if key is None:
        return None
    digest = hashlib.sha256(key.asbytes()).digest()
    return 'SHA256:' + base64.b64encode(digest).decode().rstrip('=')


def key_line(key):
    """`ssh-ed25519 AAAA…`, the half of a known_hosts line that is the key."""
    return None if key is None else f'{key.get_name()} {key.get_base64()}'


_CONNECT_TIMEOUT = 10
_PASSWORD_ATTEMPTS = 3
# Long enough to find the password, short enough that an abandoned tab does
# not hold a worker thread all afternoon.
_PROMPT_TIMEOUT = 120
_COMMAND_TIMEOUT = 30


def _client(gateway=None):
    """A client that trusts this gateway's key, or the fleet file, and nothing else.

    The gateway reports its own host key and the caller stores it with the
    gateway, so the key travels with the gateway rather than with a file baked
    into this pod. That is what makes the management tunnel usable at all: tunnel
    addresses are allocated at enrollment, so a gateway adopted this afternoon
    can never appear in a known_hosts secret written before it existed, and
    every one of them was refused with "not found in known_hosts".

    The file stays for gateways that have not reported since, and is still the
    only source for a fleet that predates this. Neither path ever trusts an
    unknown key: a host key that changed is a gateway that was reinstalled or
    an address now answered by something else, and both deserve a stop.
    """
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())

    reported = (gateway or {}).get('ssh_host_key')
    if reported:
        host, port = str(gateway['mgmt_host']), gateway.get('mgmt_ssh_port') or 22
        # paramiko looks a non-default port up as "[host]:port"; store it the
        # same way or the pin silently misses and the connection is refused.
        name = host if int(port) == 22 else f'[{host}]:{int(port)}'
        try:
            entry = paramiko.hostkeys.HostKeyEntry.from_line(f'{name} {reported}')
        except Exception as e:                      # a malformed key is not fatal
            logger.warning('unusable host key reported for %s: %s', host, e)
            entry = None
        if entry is not None:
            client.get_host_keys().add(name, entry.key.get_name(), entry.key)
            return client

    if not os.path.exists(GATEWAY_SSH_KNOWN_HOSTS) or not os.path.getsize(
            GATEWAY_SSH_KNOWN_HOSTS):
        raise HostKeysMissing(
            'This gateway has not reported an SSH host key, and there are no '
            f'pinned keys at {GATEWAY_SSH_KNOWN_HOSTS}. A gateway on current '
            'firmware reports its key on its next check-in; otherwise set the '
            'GATEWAY_SSH_KNOWN_HOSTS secret.')
    client.load_host_keys(GATEWAY_SSH_KNOWN_HOSTS)
    return client


def _connect(gateway, ask=None, credential=None):
    """Open a session, asking for a password only if there is no other way in.

    `ask(prompt)` is how a person's password is obtained, and returns None if
    they decline. Interactive sessions pass a function that writes the prompt
    into the terminal. Callers with no way to ask pass nothing and get
    CredentialsNeeded instead of a hang.

    `credential` is the caller's ssh-key or ssh-password block (credentials.py),
    used once and dropped; its report() emits the audit event.
    """
    username = (credential.username if credential is not None and credential.username
                else None) or gateway.get('ssh_user') or GATEWAY_SSH_USER
    host = str(gateway['mgmt_host'])

    common = {
        'hostname': host,
        'port': gateway['mgmt_ssh_port'] or 22,
        'username': username,
        'timeout': _CONNECT_TIMEOUT,
        'allow_agent': False,
        'look_for_keys': False,
    }

    def dial(client, **extra):
        """connect(), with a changed host key reported as its own thing."""
        try:
            client.connect(**common, **extra)
        except paramiko.BadHostKeyException as e:
            client.close()
            mismatch = HostKeyMismatch(
                host, common['port'], fingerprint(e.expected_key), fingerprint(e.key))
            mismatch.presented_key = key_line(e.key)
            raise mismatch from None

    try:
        return _authenticate(gateway, ask, credential, username, host, dial)
    finally:
        if credential is not None:
            credential.drop()


def _authenticate(gateway, ask, credential, username, host, dial):
    # Absent means a caller from before certificates, which always used it.
    fleet = gateway.get('fleet_key', True)
    have_fleet = fleet and GATEWAY_SSH_KEY_PATH and os.path.exists(GATEWAY_SSH_KEY_PATH)
    key = password = None
    if credential is not None:
        try:
            if credential.kind == 'ssh-key':
                key = credential.private_key()
            elif credential.kind == 'ssh-password':
                password = credential.secret
        except CredentialError as e:
            credential.report('error', detail=str(e))
            raise CredentialsNeeded(str(e)) from None
    # Whether anything is left to try after a refusal: a refusal is final
    # only when nothing is.
    def more(after):
        order = ['certificate', 'key', 'fleet', 'password', 'ask']
        rest = order[order.index(after) + 1:]
        return any({'key': key is not None, 'fleet': have_fleet,
                    'password': password is not None, 'ask': ask is not None}.get(r, False)
                   for r in rest)

    certificate = gateway.get('ssh_certificate')
    if certificate:
        session_key = ephemeral.take(gateway.get('ssh_key_id'))
        if session_key is None:
            raise CredentialsNeeded('The session key for this gateway has expired. Try again.')
        session_key.load_certificate(certificate)
        client = _client(gateway)
        try:
            dial(client, pkey=session_key)
            return client
        except paramiko.AuthenticationException:
            client.close()
            # A gateway marked as trusting the CA that refuses its certificate
            # is a gateway whose sshd config is not what the caller was told.
            if not more('certificate'):
                raise
            logger.info('certificate refused by %s for %s', host, username)

    if key is not None:
        client = _client(gateway)
        try:
            dial(client, pkey=key)
            credential.report('ok', detail='publickey')
            return client
        except paramiko.AuthenticationException:
            client.close()
            credential.report('refused', detail='publickey')
            if not more('key'):
                raise

    if have_fleet:
        client = _client(gateway)
        try:
            dial(client, key_filename=GATEWAY_SSH_KEY_PATH)
            return client
        except paramiko.AuthenticationException:
            client.close()
            if not more('fleet'):
                raise
            logger.info('fleet key refused by %s for %s', host, username)

    if password is not None:
        client = _client(gateway)
        try:
            # paramiko answers a server that wants keyboard-interactive with
            # the password, to a single prompt only.
            dial(client, password=password)
            credential.report('ok', detail='password')
            return client
        except paramiko.AuthenticationException:
            client.close()
            credential.report('refused', detail='password')
            if ask is None:
                raise

    if ask is None:
        if certificate:
            raise CredentialsNeeded('The gateway refused its certificate.')
        raise CredentialsNeeded(
            'No key or password is available for this gateway, and only an interactive '
            'session can ask a person for one.')

    # Same three tries ssh gives you: a typo should not cost a reconnect.
    notice = ''
    for remaining in range(_PASSWORD_ATTEMPTS - 1, -1, -1):
        typed = ask(f"{notice}{username}@{host}'s password: ")
        if not typed:
            raise CredentialsNeeded('No password was entered.')
        client = _client(gateway)
        try:
            dial(client, password=typed)
            return client
        except paramiko.AuthenticationException:
            client.close()
            if not remaining:
                raise
            notice = 'Permission denied, please try again.\r\n'

    raise CredentialsNeeded('Could not authenticate.')          # unreachable


def connect(gateway, credential=None):
    """A signed-in client for callers that keep the connection (socks.py).
    Never asks a person: CredentialsNeeded when nothing else gets in."""
    client = _connect(gateway, credential=credential)
    transport = client.get_transport()
    if transport is not None:
        transport.set_keepalive(30)
    return client


def run_command(gateway, command, credential=None):
    """Run one command. Returns (combined output, exit status)."""
    client = _connect(gateway, credential=credential)
    try:
        _, stdout, stderr = client.exec_command(command, timeout=_COMMAND_TIMEOUT)
        out = stdout.read().decode('utf-8', 'replace')
        err = stderr.read().decode('utf-8', 'replace')
        return (out + err), stdout.channel.recv_exit_status()
    finally:
        client.close()


# Per stream. A command that prints more than this is a command somebody
# should have piped through `head` or `tail`, and the reply crosses the
# caller and the internet as JSON.
EXEC_OUTPUT_LIMIT = 1024 * 1024


def execute(gateway, command, stdin=b'', timeout=_COMMAND_TIMEOUT, credential=None):
    """Run one command a person typed, with `stdin` as its input.

    Not run_command: that merges the streams and has no input, which is right
    for status and restart and wrong here. Stdin is how a file reaches a
    gateway at all (a BusyBox may have no base64, and a long command line
    drops the session), so it is written whole and then closed, which is the
    EOF `cat > file` is waiting for.

    Returns stdout, stderr, the exit status (None when the deadline passed
    first), and whether either stream was cut at EXEC_OUTPUT_LIMIT. Past the
    limit the stream is still drained, or a chatty command would block on a
    full window and look like it hung.
    """
    client = _connect(gateway, credential=credential)
    try:
        channel = client.get_transport().open_session()
        channel.settimeout(timeout)
        channel.exec_command(command)
        if stdin:
            channel.sendall(stdin)
        channel.shutdown_write()

        out, err = bytearray(), bytearray()
        truncated = False
        deadline = time.monotonic() + timeout
        channel.settimeout(0.0)
        while True:
            busy = False
            for ready, recv, sink in ((channel.recv_ready, channel.recv, out),
                                      (channel.recv_stderr_ready, channel.recv_stderr, err)):
                if ready():
                    data = recv(32768)
                    busy = busy or bool(data)
                    room = EXEC_OUTPUT_LIMIT - len(sink)
                    if len(data) > room:
                        truncated = True
                    sink.extend(data[:max(room, 0)])
            if (channel.exit_status_ready() and not channel.recv_ready()
                    and not channel.recv_stderr_ready()):
                return bytes(out), bytes(err), channel.recv_exit_status(), truncated
            if time.monotonic() > deadline:
                return bytes(out), bytes(err), None, truncated
            if not busy:
                select.select([channel], [], [], 0.2)
    finally:
        client.close()


def _prompter(ws):
    """Ask the browser a question and wait for the answer.

    Control frames are the one exception to "everything on this socket is
    terminal bytes", so they are marked with a NUL — a byte a PTY stream never
    carries meaning in, and one the terminal would not have rendered anyway.
    """
    def ask(prompt):
        ws.send('\x00' + json.dumps({'prompt': prompt, 'echo': False}))
        while True:
            message = ws.receive(timeout=_PROMPT_TIMEOUT)
            if message is None:
                return None                     # closed, or gave up waiting
            if message.startswith('\x00'):
                control = _control(message)
                if 'answer' in control:
                    return control['answer']
                # A resize, sent before there is a PTY to resize.
                continue
            # Keystrokes arriving before the answer belong to nothing yet.
    return ask


def _control(message):
    """A NUL-led frame from the browser, as a dict; {} if it is not one."""
    try:
        control = json.loads(message[1:])
    except ValueError:
        return {}
    return control if isinstance(control, dict) else {}


def _resize(channel, control):
    """Apply a `{"resize": {"cols", "rows"}}` frame, clamped to something a
    PTY can be."""
    size = control.get('resize')
    if not isinstance(size, dict):
        return
    try:
        cols = min(max(int(size.get('cols')), 20), 500)
        rows = min(max(int(size.get('rows')), 5), 200)
    except (TypeError, ValueError):
        return
    channel.resize_pty(width=cols, height=rows)


def open_shell(gateway, ws, command=None, credential=None):
    """Bridge an interactive PTY to a WebSocket until either side closes:
    the login shell, or `command` on the PTY instead of it."""
    client = _connect(gateway, ask=_prompter(ws), credential=credential)
    if command:
        channel = client.get_transport().open_session()
        channel.get_pty(term='xterm-256color', width=120, height=32)
        channel.exec_command(command)
    else:
        channel = client.invoke_shell(term='xterm-256color', width=120, height=32)
    # The shell is open now, not when the socket was: the caller records the
    # shell as opened on this frame, so a gateway that never answered is a
    # failed attempt rather than "opened a root shell". The NUL convention
    # _prompter uses; the caller keeps it from the browser.
    ws.send('\x00' + json.dumps({'connected': True}))
    _bridge(client, channel, ws)


def _bridge(client, channel, ws):
    """Relay a PTY channel and a browser socket until either side closes,
    then close both."""
    channel.settimeout(0.0)
    stop = threading.Event()

    def pump_to_browser():
        while not stop.is_set():
            if not select.select([channel], [], [], 0.2)[0]:
                continue
            try:
                data = channel.recv(4096)
            except Exception:
                break
            if not data:
                break
            try:
                ws.send(data.decode('utf-8', 'replace'))
            except Exception:
                break
        stop.set()

    reader = threading.Thread(target=pump_to_browser, daemon=True)
    reader.start()

    try:
        while not stop.is_set():
            message = ws.receive(timeout=1)
            if message is None:
                continue
            # The browser's own control frames: a NUL is never a keystroke a
            # terminal sends, so nothing typed is mistaken for one.
            if isinstance(message, str) and message.startswith('\x00'):
                _resize(channel, _control(message))
                continue
            channel.send(message)
    except Exception:
        pass
    finally:
        stop.set()
        reader.join(timeout=2)
        channel.close()
        client.close()


# -- a client on a gateway's LAN ----------------------------------------------
#
# Through a forward the gateway opened to it. Not one of ours: it signs in
# with its own accounts, with a key or password the caller sent, or with a
# password asked in the terminal. Its host key is the caller's pin when there
# is one; a client seen for the first time shows its key, which goes back to
# the caller to pin.
#
# A Transport rather than SSHClient.connect, which authenticates in the same
# call as it checks the host key: the password would have to be asked before
# anything had answered, so a client showing the wrong key still had the
# person type it, and every retry was a new connection.

# The host key algorithms that verify a pinned key of each type, so the
# negotiation picks the one that was pinned when the client has several.
_HOST_KEY_ALGORITHMS = {
    'ssh-rsa': ('rsa-sha2-512', 'rsa-sha2-256', 'ssh-rsa'),
}


def _line_fingerprint(line):
    """`SHA256:…` of a known_hosts key line, as fingerprint() spells a key's."""
    try:
        blob = base64.b64decode(line.split()[1])
    except (IndexError, ValueError):
        return line
    return 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')


def _lan_transport(host, port, pinned):
    sock = socket.create_connection((host, port), timeout=_CONNECT_TIMEOUT)
    transport = paramiko.Transport(sock)
    if pinned:
        kind = pinned.split(' ', 1)[0]
        first = _HOST_KEY_ALGORITHMS.get(kind, (kind,))
        options = transport.get_security_options()
        offered = tuple(options.key_types)
        options.key_types = tuple(k for k in first if k in offered) + tuple(
            k for k in offered if k not in first)
    try:
        transport.start_client(timeout=_CONNECT_TIMEOUT)
    except Exception:
        transport.close()
        raise
    return transport


def _lan_connect(spec, ask, report):
    """An authenticated Transport to the LAN device `spec` names.

    `spec`: host and port (the gateway's tunnel address and the forward),
    user, label (what the prompt calls the device), privateKey and hostKey,
    either absent, and credential (an ssh-key or ssh-password block).
    `report(key_line)` is told the host key when none was pinned, before
    anything is asked. Keys first; a stored password only when every key was
    refused; a person's typed password last.
    """
    host, port, user = spec['host'], spec['port'], spec['user']
    name = spec.get('label') or host
    pinned = spec.get('hostKey')
    credential = spec.get('credential')
    transport = _lan_transport(host, port, pinned)
    try:
        presented = transport.get_remote_server_key()
        if pinned and key_line(presented) != pinned.strip():
            raise HostKeyMismatch(name, port, _line_fingerprint(pinned), fingerprint(presented))
        if not pinned:
            report(key_line(presented))

        keys = []
        if spec.get('privateKey'):
            import io
            keys.append((paramiko.Ed25519Key.from_private_key(io.StringIO(spec['privateKey'])),
                         None))
        password = None
        if credential is not None:
            if credential.username:
                user = credential.username
            try:
                if credential.kind == 'ssh-key':
                    keys.insert(0, (credential.private_key(), credential))
                elif credential.kind == 'ssh-password':
                    password = credential.secret
            except CredentialError as e:
                credential.report('error', detail=str(e))
                raise CredentialsNeeded(str(e)) from None
        for key, owner in keys:
            try:
                transport.auth_publickey(user, key)
                if owner is not None:
                    owner.report('ok', detail='publickey')
                return transport
            except paramiko.AuthenticationException:
                if owner is not None:
                    owner.report('refused', detail='publickey')
                logger.info('LAN client refused a key')

        if password is not None:
            try:
                # Falls back to keyboard-interactive with the same answer, to
                # a single prompt, which is how a PAM sshd takes a password.
                transport.auth_password(user, password)
                credential.report('ok', detail='password')
                return transport
            except paramiko.AuthenticationException:
                credential.report('refused', detail='password')
                if not transport.is_active():
                    raise

        notice = ''
        for remaining in range(_PASSWORD_ATTEMPTS - 1, -1, -1):
            typed = ask(f"{notice}{user}@{name}'s password: ")
            if not typed:
                raise CredentialsNeeded('No password was entered.')
            try:
                transport.auth_password(user, typed)
                return transport
            except paramiko.AuthenticationException:
                if not remaining or not transport.is_active():
                    raise
                notice = 'Permission denied, please try again.\r\n'
        raise CredentialsNeeded('Could not authenticate.')      # unreachable
    except Exception:
        transport.close()
        raise
    finally:
        if credential is not None:
            credential.drop()


def open_lan_shell(spec, ws):
    """A login shell on a LAN client, bridged to the socket until either side
    closes. The host key it showed, when nothing was pinned, goes to the
    socket first as a NUL frame for the caller, which keeps it from the
    browser."""
    def report(line):
        ws.send('\x00' + json.dumps({'hostKey': line}))

    transport = _lan_connect(spec, _prompter(ws), report)
    channel = transport.open_session()
    channel.get_pty(term='xterm-256color', width=120, height=32)
    channel.invoke_shell()
    _bridge(transport, channel, ws)


def open_channel(gateway, ws, spec, credential=None):
    """One SSH session channel for the front door, until either side ends it.

    `spec` is ssh_frames.open_spec's: a shell, one command or sftp, with a
    terminal or without. Nothing here asks for a password -- the front door is
    a certificate's or the fleet key's, and a gateway that wants a password is
    refused rather than prompted. The exit status goes back as the last
    control frame, so `ssh gateway false` exits 1 at the far end too.
    """
    from . import ssh_frames as frames

    client = _connect(gateway, credential=credential)
    sending = threading.Lock()

    def send(message):
        with sending:
            ws.send(message)

    try:
        channel = client.get_transport().open_session(timeout=_CONNECT_TIMEOUT)
        pty = spec.get('pty')
        if pty:
            channel.get_pty(term=pty['term'], width=pty['cols'], height=pty['rows'])
        if spec['kind'] == 'shell':
            channel.invoke_shell()
        elif spec['kind'] == 'exec':
            channel.exec_command(spec['command'])
        else:
            channel.invoke_subsystem('sftp')
        send(frames.control({'ready': True}))
        stop = threading.Event()

        def pump():
            try:
                while not stop.is_set():
                    select.select([channel], [], [], 0.5)
                    moved = False
                    while channel.recv_ready():
                        send(frames.data(channel.recv(32768)))
                        moved = True
                    while channel.recv_stderr_ready():
                        send(frames.stderr(channel.recv_stderr(32768)))
                        moved = True
                    if moved:
                        continue
                    if channel.exit_status_ready() or channel.closed:
                        # Drained: the status is the last thing said. -1 is
                        # paramiko's "none came" (killed by a signal, or the
                        # connection dropped), which is not a status to pass on.
                        status = channel.recv_exit_status()
                        send(frames.control({'exit': status if status >= 0 else None}))
                        break
                    if channel.eof_received:
                        # The gateway closed its stdout and has not exited:
                        # select() reports an EOF as readable forever.
                        stop.wait(0.1)
            except Exception as e:                  # noqa: BLE001 -- the other side reports it
                logger.info('channel to %s ended: %s', gateway.get('mgmt_host'), e)
            finally:
                stop.set()

        reader = threading.Thread(target=pump, daemon=True)
        reader.start()
        try:
            while not stop.is_set():
                message = ws.receive(timeout=1)
                if message is None:
                    continue
                kind, payload = frames.parse(message)
                if kind == frames.DATA:
                    channel.sendall(payload)
                elif kind == frames.CONTROL:
                    if 'resize' in payload and pty:
                        dims = frames.size(payload['resize'])
                        if dims:
                            channel.resize_pty(width=dims['cols'], height=dims['rows'])
                    if payload.get('eof'):
                        channel.shutdown_write()
                    if payload.get('close'):
                        break
                # stderr only ever flows from the gateway; one sent towards
                # it is dropped rather than written to its stdin.
        except Exception as e:                      # noqa: BLE001 -- a closed socket, mostly
            logger.info('channel from front door ended: %s', e)
        finally:
            stop.set()
            reader.join(timeout=5)
            channel.close()
    finally:
        client.close()
