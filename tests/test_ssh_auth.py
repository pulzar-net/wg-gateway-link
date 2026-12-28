"""Which credential gets tried, in what order, and how often.

The interesting part of `_connect` is not the connecting — it is the fallback:
key first, password only if there is no key or the key is refused, three tries
then give up, and never silently hang waiting for an answer nobody can give.
Each of those has been wrong at some point.
"""

import paramiko


from wg_gateway_link import credentials, ssh


class FakeClient:
    """Records how it was asked to authenticate, and fails on cue."""

    def __init__(self, refuse):
        self.refuse = refuse
        self.attempts = []

    def connect(self, **kwargs):
        self.attempts.append(kwargs)
        if self.refuse(kwargs):
            raise paramiko.AuthenticationException('nope')

    def close(self):
        pass


def harness(monkey_refuse, key_path=''):
    """Point ssh._client at a fake, and collect every client it builds."""
    built = []

    def _client(gateway=None):
        client = FakeClient(monkey_refuse)
        built.append(client)
        return client

    ssh._client = _client
    ssh.GATEWAY_SSH_KEY_PATH = key_path
    return built


GATEWAY = {'mgmt_host': '10.0.0.1', 'mgmt_ssh_port': 22, 'ssh_user': None}


def never_ask(prompt):
    raise AssertionError(f'should not have asked: {prompt}')


def run():
    original_client, original_key = ssh._client, ssh.GATEWAY_SSH_KEY_PATH
    try:
        # A working key never asks for a password.
        built = harness(lambda kw: False, key_path=__file__)  # any existing file
        ssh._connect(GATEWAY, ask=never_ask)
        assert len(built) == 1, built
        assert 'key_filename' in built[0].attempts[0]

        # No key configured and no way to ask is an error, not a hang.
        harness(lambda kw: False)
        try:
            ssh._connect(GATEWAY)
        except ssh.CredentialsNeeded:
            pass
        else:
            raise AssertionError('expected CredentialsNeeded without a key')

        # Key refused, password accepted: two clients, key then password.
        built = harness(lambda kw: 'key_filename' in kw, key_path=__file__)
        asked = []
        ssh._connect({**GATEWAY, 'ssh_user': 'ops'},
                     ask=lambda prompt: asked.append(prompt) or 'hunter2')
        assert len(asked) == 1, asked
        assert "ops@10.0.0.1's password" in asked[0]
        assert built[-1].attempts[0]['password'] == 'hunter2'

        # The account is the gateway's own when it has one, and the default
        # when it does not.
        built = harness(lambda kw: True)
        asked = []
        try:
            ssh._connect({**GATEWAY, 'ssh_user': 'admin'},
                         ask=lambda p: asked.append(p) or None)
        except ssh.CredentialsNeeded:
            pass
        assert asked[0].startswith('admin@'), asked

        harness(lambda kw: True)
        asked = []
        try:
            ssh._connect(GATEWAY, ask=lambda p: asked.append(p) or None)
        except ssh.CredentialsNeeded:
            pass
        assert asked[0].startswith(f'{ssh.GATEWAY_SSH_USER}@'), asked

        # Wrong password: three tries, then give up. The second prompt says so.
        built = harness(lambda kw: True)
        asked = []
        try:
            ssh._connect(GATEWAY, ask=lambda prompt: asked.append(prompt) or 'x')
        except paramiko.AuthenticationException:
            pass
        else:
            raise AssertionError('expected the third failure to propagate')
        assert len(asked) == ssh._PASSWORD_ATTEMPTS, asked
        assert 'Permission denied' in asked[1]

        # Declining the prompt stops immediately rather than burning attempts.
        harness(lambda kw: True)
        asked = []
        try:
            ssh._connect(GATEWAY, ask=lambda prompt: asked.append(prompt) or None)
        except ssh.CredentialsNeeded:
            pass
        else:
            raise AssertionError('expected CredentialsNeeded on an empty answer')
        assert len(asked) == 1, asked

        # A size sent while a password is being asked for is not the answer.
        frames = iter(['\x00{"resize": {"cols": 140, "rows": 40}}', 'x',
                       '\x00{"answer": "hunter2"}'])

        class Socket:
            def send(self, message):
                pass

            def receive(self, timeout=None):
                return next(frames)

        assert ssh._prompter(Socket())('password: ') == 'hunter2'

        # Applied to the PTY, clamped, and ignored when it is not a size.
        resized = []

        class Channel:
            def resize_pty(self, width, height):
                resized.append((width, height))

        ssh._resize(Channel(), ssh._control('\x00{"resize": {"cols": 9000, "rows": 1}}'))
        ssh._resize(Channel(), ssh._control('\x00{"resize": {"cols": "wide"}}'))
        ssh._resize(Channel(), ssh._control('\x00not json'))
        assert resized == [(500, 5)], resized

        credential_order()
        print('ssh auth: ok')
    finally:
        ssh._client, ssh.GATEWAY_SSH_KEY_PATH = original_client, original_key


def credential(kind, secret, username='tech'):
    events = []
    made = credentials.parse({'kind': kind, 'username': username, 'secret': secret})
    made.report = lambda result, **detail: events.append((result, detail.get('detail')))
    return made, events


def credential_order():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    pem = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption()).decode()
    # A credential key goes before the fleet key, and the person is never asked.
    built = harness(lambda kw: False, key_path=__file__)
    made, events = credential('ssh-key', pem)
    ssh._connect(GATEWAY, ask=never_ask, credential=made)
    assert 'pkey' in built[0].attempts[0] and built[0].attempts[0]['username'] == 'tech'
    assert events == [('ok', 'publickey')], events
    assert made._secret is None, 'the secret outlived its use'

    # A stored password only after every key was refused, then not asked.
    built = harness(lambda kw: 'password' not in kw, key_path=__file__)
    made, events = credential('ssh-password', 's3cret')
    ssh._connect(GATEWAY, ask=never_ask, credential=made)
    assert [list(c.attempts[0]) for c in built][-1].count('password') == 1
    assert 'key_filename' in built[0].attempts[0], 'the fleet key went first'
    assert events == [('ok', 'password')], events

    # Refused, with nobody to ask: the refusal, and an audit event saying so.
    harness(lambda kw: True)
    made, events = credential('ssh-password', 'wrong')
    try:
        ssh._connect(GATEWAY, credential=made)
    except paramiko.AuthenticationException:
        pass
    else:
        raise AssertionError('a refused password must fail')
    assert events == [('refused', 'password')], events

    # A key block that is not a key is the caller's error, named, not echoed.
    harness(lambda kw: False)
    made, events = credential('ssh-key', 'not a key at all')
    try:
        ssh._connect(GATEWAY, credential=made)
    except ssh.CredentialsNeeded as e:
        assert 'not a key at all' not in str(e)
    assert events and events[0][0] == 'error'


if __name__ == '__main__':
    run()
