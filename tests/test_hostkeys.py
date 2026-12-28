"""Which host key gets pinned, and what happens when it changes."""

import paramiko

from wg_gateway_link import ssh


def test_host_key_pinning():
    """Self-check: which key gets pinned, and what happens when it changes."""
    key_line_text = ('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ9DvjMWnUBlnUlmYfLWyF3JOiEr'
                     'CcSDBRIC2OgXpqQg')
    other_line_text = ('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB2sVCFnHi5BkK7xBz6Qfx0Nog'
                       'Q4LcbOmpvvFVMXDFFP')

    client = ssh._client({'mgmt_host': '100.96.0.2', 'mgmt_ssh_port': 22,
                      'ssh_host_key': key_line_text})
    assert client.get_host_keys().lookup('100.96.0.2') is not None
    # A gateway on a non-default port is stored the way paramiko looks it up.
    client = ssh._client({'mgmt_host': '100.96.0.2', 'mgmt_ssh_port': 2222,
                      'ssh_host_key': key_line_text})
    assert client.get_host_keys().lookup('[100.96.0.2]:2222') is not None
    assert client.get_host_keys().lookup('100.96.0.2') is None
    # Nonsense from a device is not trusted: it falls through to the file, and
    # with no file there is nothing to trust, so the connection is refused
    # rather than made blindly.
    try:
        ssh._client({'mgmt_host': '100.96.0.2', 'mgmt_ssh_port': 22,
                 'ssh_host_key': 'not-a-key'})
        assert False, 'a malformed key must not open the door'
    except ssh.HostKeysMissing:
        pass

    pinned = paramiko.hostkeys.HostKeyEntry.from_line(f'h {key_line_text}').key
    presented = paramiko.hostkeys.HostKeyEntry.from_line(f'h {other_line_text}').key

    # A gateway answering with a different key is its own failure, carrying
    # both fingerprints and the key that would be pinned — not an SSHException
    # with a sentence in it, which is what an operator used to get and could
    # do nothing with.
    class Changed:
        def connect(self, **kwargs):
            raise paramiko.BadHostKeyException('100.96.0.2', presented, pinned)

        def close(self):
            pass

    keep = ssh._client
    ssh._client = lambda gateway=None: Changed()
    try:
        ssh._connect({'mgmt_host': '100.96.0.2', 'mgmt_ssh_port': 2222,
                  'ssh_user': 'root'}, ask=lambda prompt: 'pw')
        assert False, 'a changed host key must not connect'
    except ssh.HostKeyMismatch as e:
        assert (e.host, e.port) == ('100.96.0.2', 2222), (e.host, e.port)
        assert e.expected == ssh.fingerprint(pinned), e.expected
        assert e.presented == ssh.fingerprint(presented), e.presented
        assert e.presented_key == other_line_text, e.presented_key
        # Shown as a fingerprint, because nobody compares 68 characters of
        # base64 correctly and the fingerprint is what the gateway prints on
        # its own console.
        assert e.presented.startswith('SHA256:') and '=' not in e.presented
    finally:
        ssh._client = keep

    # And it does not become three password attempts: a key that changed is
    # not a credential problem, so it stops before anybody is asked to type
    # anything into a host that might not be the gateway.
    asked = []
    ssh._client = lambda gateway=None: Changed()
    try:
        ssh._connect({'mgmt_host': '100.96.0.2', 'mgmt_ssh_port': 22},
                 ask=lambda prompt: asked.append(prompt) or 'pw')
    except ssh.HostKeyMismatch:
        pass
    finally:
        ssh._client = keep
    assert len(asked) <= 1, asked

    print('ssh host key pinning ok')


if __name__ == '__main__':
    test_host_key_pinning()
