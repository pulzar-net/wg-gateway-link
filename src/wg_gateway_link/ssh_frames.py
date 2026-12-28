"""One SSH channel, carried over a WebSocket: the SSH front door's wire format.

An SSH front door (such as ssh-gate) terminates a person's SSH connection;
gateway-link opens its own to the gateway; the decision service sits between
the two, deciding and recording. Each hop is a WebSocket, and each SSH
session channel is one WebSocket carrying this.

Every message is binary, and its first byte says what it is:

    0x00  control, JSON: open, ready, resize, eof, exit, error
    0x01  data: stdin towards the gateway, stdout back
    0x02  stderr, from the gateway only

The browser terminal's socket carries text frames with a NUL-led JSON control
frame. This is a different socket on a different path, and binary throughout,
because sftp is binary and a byte stream has no NUL to spare.

The open request names what the channel runs, and nothing else gets through:
a shell, one command, or the sftp subsystem; a terminal or none. Validated
here, at every hop, so that a hop that mangles it cannot widen it.

A tunnel (`ssh -J`) is a socket of its own carrying the same frames: its
first control frame is `{"tunnel": {"host", "port"}}`, what ssh was told to
reach, and after it data both ways and a close. Only the decision service
turns the name into an address.
"""

import json
import re

CONTROL, DATA, STDERR = 0, 1, 2

KINDS = ('shell', 'exec', 'sftp')
# A command line longer than this is a script, and belongs in a file.
MAX_COMMAND = 8192
# What a control frame may be; data frames are bounded by the sender's reads.
MAX_CONTROL = 64 * 1024
_TERM = re.compile(r'^[A-Za-z0-9._+-]{1,64}$')


class FrameError(ValueError):
    pass


def control(body):
    return bytes([CONTROL]) + json.dumps(body, separators=(',', ':')).encode()


def data(chunk):
    return bytes([DATA]) + bytes(chunk)


def stderr(chunk):
    return bytes([STDERR]) + bytes(chunk)


def parse(message):
    """(kind, payload): a dict for control, bytes otherwise. FrameError for
    anything that is not one of the three."""
    if not isinstance(message, (bytes, bytearray)) or not message:
        raise FrameError('Not a channel frame.')
    kind, payload = message[0], bytes(message[1:])
    if kind == CONTROL:
        if len(payload) > MAX_CONTROL:
            raise FrameError('Control frame too large.')
        try:
            body = json.loads(payload)
        except ValueError:
            raise FrameError('Control frame is not JSON.') from None
        if not isinstance(body, dict):
            raise FrameError('Control frame is not an object.')
        return CONTROL, body
    if kind in (DATA, STDERR):
        return kind, payload
    raise FrameError(f'Unknown frame type {kind}.')


def size(body):
    """{'cols', 'rows'} clamped to something a PTY can be, or None."""
    if not isinstance(body, dict):
        return None
    try:
        cols = min(max(int(body.get('cols')), 1), 1000)
        rows = min(max(int(body.get('rows')), 1), 1000)
    except (TypeError, ValueError):
        return None
    return {'cols': cols, 'rows': rows}


def open_spec(body):
    """The channel an open request asks for, normalized, or FrameError.

    {'kind': 'shell' | 'exec' | 'sftp', 'command': str or None,
     'pty': {'term', 'cols', 'rows'} or None}
    """
    if not isinstance(body, dict):
        raise FrameError('The open request is not an object.')
    kind = body.get('kind')
    if kind not in KINDS:
        raise FrameError(f'A channel runs one of {", ".join(KINDS)}.')
    command = body.get('command')
    if kind == 'exec':
        if not isinstance(command, str) or not command.strip():
            raise FrameError('exec needs a command.')
        if len(command.encode()) > MAX_COMMAND or '\x00' in command:
            raise FrameError(f'A command is at most {MAX_COMMAND} bytes, without NUL.')
    else:
        command = None
    pty = body.get('pty')
    if pty is not None:
        dims = size(pty)
        term = pty.get('term') if isinstance(pty, dict) else None
        if dims is None or not isinstance(term, str) or not _TERM.match(term):
            raise FrameError('A terminal needs a type and a size.')
        pty = {'term': term, **dims}
    # sftp is a byte protocol; a terminal under it would translate line ends
    # and corrupt every file it carried.
    if kind == 'sftp' and pty is not None:
        raise FrameError('sftp runs without a terminal.')
    return {'kind': kind, 'command': command, 'pty': pty}


_HOST = re.compile(r'^[A-Za-z0-9.-]{1,129}$')


def tunnel_spec(body):
    """{'host', 'port'}: where a tunnel asks to go, as ssh sent it, or
    FrameError. A name, never an address: what it reaches is the decision
    service's."""
    if not isinstance(body, dict):
        raise FrameError('The tunnel request is not an object.')
    host, port = body.get('host'), body.get('port')
    if not isinstance(host, str) or not _HOST.match(host):
        raise FrameError('A tunnel names a device.')
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise FrameError('A tunnel names a port from 1 to 65535.')
    return {'host': host, 'port': port}


def demo():
    assert parse(control({'a': 1})) == (CONTROL, {'a': 1})
    assert parse(data(b'\x00\xff')) == (DATA, b'\x00\xff')
    for bad in (b'', 'text', b'\x07x', b'\x00[1]', b'\x00{'):
        try:
            parse(bad)
            raise AssertionError(f'accepted {bad!r}')
        except FrameError:
            pass
    assert open_spec({'kind': 'exec', 'command': 'uptime'}) == {
        'kind': 'exec', 'command': 'uptime', 'pty': None}
    assert open_spec({'kind': 'shell', 'command': 'ignored',
                      'pty': {'term': 'xterm', 'cols': 5000, 'rows': 0}})['pty'] == {
        'term': 'xterm', 'cols': 1000, 'rows': 1}
    assert tunnel_spec({'host': 'plc-1.site-a', 'port': 22}) == {'host': 'plc-1.site-a',
                                                                  'port': 22}
    for bad in ({'host': '10.0.0.1:22', 'port': 22}, {'host': 'a b', 'port': 22},
                {'host': 'plc', 'port': 0}, {'host': 'plc', 'port': True}, 'plc'):
        try:
            tunnel_spec(bad)
            raise AssertionError(f'accepted {bad!r}')
        except FrameError:
            pass
    for bad in ({'kind': 'subsystem'}, {'kind': 'exec'}, {'kind': 'exec', 'command': 'a\x00b'},
                {'kind': 'exec', 'command': 'x' * (MAX_COMMAND + 1)},
                {'kind': 'shell', 'pty': {'term': 'x; rm', 'cols': 80, 'rows': 24}},
                {'kind': 'sftp', 'pty': {'term': 'xterm', 'cols': 80, 'rows': 24}}):
        try:
            open_spec(bad)
            raise AssertionError(f'accepted {bad!r}')
        except FrameError:
            pass
    print('ssh frames ok')


if __name__ == '__main__':
    demo()
