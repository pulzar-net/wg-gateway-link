"""One SSH keypair per session, made here and never kept.

A fleet key is one private key that opens every gateway, mounted into the one
pod that can reach them. This avoids holding anything like it: the decision
service asks for a session key, gets back only the public half, has its SSH
CA certify it for one gateway for a few minutes, and hands the certificate
back with the request that uses it. The private half never leaves this
container and is used once.

Kept in /dev/shm rather than in a dict, so the request that made the key and
the request that uses it need not land in the same server process. tmpfs,
0600, deleted on first use, and anything older than TTL is swept: a key whose
certificate has expired is worth nothing, but nothing is the right amount to
leave lying around.
"""

import io
import os
import re
import secrets
import time

import paramiko
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

DIR = os.getenv('GATEWAY_EPHEMERAL_DIR', '/dev/shm/gateway-link-keys')
# Longer than the certificate is good for, so a key is never swept between
# being certified and being used; the certificate's own validity is what
# actually bounds it.
TTL = int(os.getenv('GATEWAY_EPHEMERAL_TTL', '360'))
_ID = re.compile(r'^[0-9a-f]{32}$')


def _sweep():
    cutoff = time.time() - TTL
    try:
        for name in os.listdir(DIR):
            path = os.path.join(DIR, name)
            try:
                if os.path.getmtime(path) < cutoff:
                    os.unlink(path)
            except OSError:
                pass
    except OSError:
        pass


def create():
    """A fresh Ed25519 keypair. Returns (key id, "ssh-ed25519 AAAA..." public line)."""
    os.makedirs(DIR, mode=0o700, exist_ok=True)
    _sweep()
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.OpenSSH,
                                serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                           serialization.PublicFormat.OpenSSH).decode()
    key_id = secrets.token_hex(16)
    fd = os.open(os.path.join(DIR, key_id), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as handle:
        handle.write(private)
    return key_id, public


def take(key_id):
    """The private key for `key_id`, removed as it is read; None if gone."""
    if not key_id or not _ID.match(key_id):
        return None
    path = os.path.join(DIR, key_id)
    try:
        stale = os.path.getmtime(path) < time.time() - TTL
        with open(path) as handle:
            text = handle.read()
        os.unlink(path)
    except OSError:
        return None
    if stale:
        return None
    return paramiko.Ed25519Key(file_obj=io.StringIO(text))
