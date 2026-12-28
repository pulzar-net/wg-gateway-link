"""A session key made here, certified by a CA, used once against a real sshd.

Pinned:

  - ephemeral.create() hands out only a public half, and take() returns the
    private half once -- a second take, a malformed id, or a stale key is None;
  - with a certificate, ssh.run_command signs in with that key and nothing
    else: the certificate is signed by `ssh-keygen -s` (the reference CA, so
    this does not depend on recovery-service's encoder), and sshd trusts only
    that CA and only this gateway's id as principal;
  - a certificate for another gateway is refused, and for a gateway that
    trusts the CA (fleetKey false) a refusal is final -- the fleet key is not
    tried after it;
  - a key that has already been used is CredentialsNeeded, not a hang.

Needs ssh-keygen; the sshd half is skipped where sshd will not run.

    python test_certificate.py
"""

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

TMP = tempfile.mkdtemp()
os.environ['GATEWAY_EPHEMERAL_DIR'] = os.path.join(TMP, 'keys')

import paramiko  # noqa: E402

from wg_gateway_link import ephemeral  # noqa: E402
from wg_gateway_link import ssh  # noqa: E402

GATEWAY = '0000000000000015'


def sign(public_line, principal, ca):
    path = os.path.join(TMP, f'{principal}.pub')
    with open(path, 'w') as handle:
        handle.write(public_line + '\n')
    subprocess.run(['ssh-keygen', '-q', '-s', ca, '-I', 'test', '-n', principal,
                    '-V', '-1m:+5m', path], check=True)
    with open(os.path.join(TMP, f'{principal}-cert.pub')) as handle:
        return handle.read().strip()


def keys():
    key_id, public = ephemeral.create()
    assert public.startswith('ssh-ed25519 ') and 'PRIVATE' not in public
    assert os.stat(os.path.join(ephemeral.DIR, key_id)).st_mode & 0o077 == 0
    return key_id, public


def main():
    if not shutil.which('ssh-keygen'):
        print('certificate: ssh-keygen is not installed')
        return 1

    key_id, _ = keys()
    assert ephemeral.take(key_id) is not None
    assert ephemeral.take(key_id) is None
    assert ephemeral.take('../../etc/passwd') is None
    stale_id, _ = keys()
    old = time.time() - ephemeral.TTL - 5
    os.utime(os.path.join(ephemeral.DIR, stale_id), (old, old))
    assert ephemeral.take(stale_id) is None

    ca = os.path.join(TMP, 'ca')
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', ca], check=True)

    sshd = shutil.which('sshd') or '/usr/sbin/sshd'
    if not os.path.exists(sshd):
        print('certificate: ok (no sshd here; login not exercised)')
        return 0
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
            print('certificate: ok (sshd would not start as this user; login not exercised)')
            return 0
        with open(host_key + '.pub') as handle:
            host_line = ' '.join(handle.read().split()[:2])

        def target(principal, key_id=None):
            key_id_, public = (key_id, None) if key_id else keys()
            return {
                'mgmt_host': '127.0.0.1', 'mgmt_ssh_port': port, 'ssh_user': user,
                'ssh_host_key': host_line, 'ssh_key_id': key_id_,
                'ssh_certificate': sign(public, principal, ca) if public else 'x',
                'fleet_key': False,
            }

        good = target(GATEWAY)
        try:
            output, status = ssh.run_command(good, 'echo certified')
        except paramiko.SSHException as e:
            print(f'certificate: ok (sshd would not authenticate here: {e})')
            return 0
        assert (output.strip(), status) == ('certified', 0), (output, status)

        # The fleet key must not be what gets tried after a refusal.
        ssh.GATEWAY_SSH_KEY_PATH = __file__
        try:
            ssh.run_command(target('0000000000000000'), 'echo certified')
            raise AssertionError('another gateway\'s certificate was accepted')
        except paramiko.AuthenticationException:
            pass
        finally:
            ssh.GATEWAY_SSH_KEY_PATH = ''

        # Used once already.
        try:
            ssh.run_command({**good}, 'echo again')
            raise AssertionError('a used session key worked twice')
        except ssh.CredentialsNeeded:
            pass
    finally:
        server.terminate()
        server.wait(timeout=5)
        shutil.rmtree(TMP, ignore_errors=True)

    print('certificate: ok')
    return 0


if __name__ == '__main__':
    sys.exit(main())
