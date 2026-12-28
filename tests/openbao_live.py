"""Grants against a real OpenBao: `bao server -dev` configured by
openbao/apply.sh, exactly as a deployment is. CI runs it (the openbao job);
BAO names the binary.

  - a grant redeems its one credential, and the token is spent;
  - the identity record its login left is gone at once;
  - a sign-in token is spent by its one read;
  - a rotation grant writes the next version, with check-and-set;
  - the cleaner can remove identity records and read no secret;
  - a sweep removes what a crash left behind.

    BAO=/path/to/bao python tests/openbao_live.py
"""

import os
import socket
import subprocess
import sys
import tempfile
import time
import uuid

import jwt
import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT = 'root-' + uuid.uuid4().hex
ISSUER = 'https://product.example'
AUDIENCE = 'wg-gateway-link'
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def check(name, ok, detail=''):
    if not ok:
        raise AssertionError(f'{name}: {detail}')
    print(f'  ok    {name}')


def main():
    work = tempfile.mkdtemp()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pubkeys = os.path.join(work, 'grant-keys.pem')
    with open(pubkeys, 'wb') as handle:
        handle.write(key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    port = free_port()
    addr = f'http://127.0.0.1:{port}'
    server = subprocess.Popen(
        [os.environ.get('BAO', 'bao'), 'server', '-dev', f'-dev-root-token-id={ROOT}',
         f'-dev-listen-address=127.0.0.1:{port}'],
        stdout=open(os.path.join(work, 'server.log'), 'w'), stderr=subprocess.STDOUT, cwd=work)
    try:
        for _ in range(100):
            try:
                if requests.get(f'{addr}/v1/sys/health', timeout=1).status_code == 200:
                    break
            except requests.ConnectionError:
                time.sleep(0.1)
        else:
            raise RuntimeError('bao did not start')
        env = {**os.environ, 'BAO_ADDR': addr, 'BAO_TOKEN': ROOT, 'GRANT_ISSUER': ISSUER,
               'GRANT_AUDIENCE': AUDIENCE, 'GRANT_PUBKEYS_FILE': pubkeys}
        subprocess.run(['sh', os.path.join(REPO, "charts", "wg-gateway-link", "files", "openbao", "apply.sh")], env=env, check=True)
        subprocess.run(['sh', os.path.join(REPO, "charts", "wg-gateway-link", "files", "openbao", "apply.sh")], env=env, check=True)
        print('  ok    apply.sh configures it, and again')
        run(addr, key, work)
    finally:
        server.terminate()
        server.wait(10)
    print('openbao live: ok')


def run(addr, key, work):
    root = {'X-Vault-Token': ROOT}

    def put(path, data):
        r = requests.post(f'{addr}/v1/creds/data/{path}', json={'data': data}, headers=root,
                          timeout=5)
        assert r.status_code == 200, r.text

    def role(name):
        r = requests.get(f'{addr}/v1/auth/jwt/role/{name}', headers=root, timeout=5)
        assert r.status_code == 200, r.text
        return r.json()['data']

    grant_role, rotate_role = role('grant'), role('rotate')
    check('a sign-in token lives 60 s, a rotation\'s 300 s (three sign-ins and a rollback)',
          grant_role['token_ttl'] == 60 and rotate_role['token_ttl'] == 300
          and rotate_role['token_explicit_max_ttl'] == 300, (grant_role['token_ttl'],
                                                            rotate_role['token_ttl']))
    check('the roles\' leeways are 5 s', all(r[k] == 5 for r in (grant_role, rotate_role)
                                             for k in ('expiration_leeway', 'not_before_leeway',
                                                       'clock_skew_leeway')))

    put('dealer-17/hub-admin', {'kind': 'form', 'secret': 'hub-pass', 'username': 'admin'})
    put('dealer-17/other', {'kind': 'form', 'secret': 'other-pass', 'username': 'admin'})
    put('dealer-18/hub-admin', {'kind': 'form', 'secret': 'theirs', 'username': 'admin'})

    cleaner = requests.post(f'{addr}/v1/auth/token/create', headers=root, timeout=5, json={
        'policies': ['gwl-cleaner'], 'no_default_policy': True, 'ttl': '1h'}).json()
    token_file = os.path.join(work, 'cleaner-token')
    with open(token_file, 'w') as handle:
        handle.write(cleaner['auth']['client_token'])

    os.environ.update({'OPENBAO_ADDR': addr, 'OPENBAO_ALLOW_HTTP': '1', 'GRANT_AUDIENCE': AUDIENCE,
                       'GRANT_ISSUERS': ISSUER, 'OPENBAO_CLEANER_TOKEN_FILE': token_file})
    sys.path.insert(0, os.path.join(REPO, 'src'))
    from wg_gateway_link import credentials, jar, openbao
    credentials.once = jar.Jar(url='', key=b'l' * 32).once

    def grant(**overrides):
        now = int(time.time())
        claims = {'iss': ISSUER, 'aud': AUDIENCE, 'sub': 'person-7', 'iat': now,
                  'exp': now + 60, 'jti': uuid.uuid4().hex, 'tenant': 'dealer-17',
                  'credential': 'hub-admin', 'device': 'g1', 'sid': 's-1', 'use': 'web'}
        claims.update(overrides)
        return jwt.encode(claims, key, algorithm='RS256')

    def entities():
        r = requests.request('LIST', f'{addr}/v1/identity/entity/id', headers=root, timeout=5)
        return r.json()['data']['keys'] if r.status_code == 200 else []

    made = credentials.parse({'kind': 'form', 'grant': grant()},
                             allowed=credentials.HTTP_KINDS, gateway_id='g1')
    check('a grant redeems its credential', made.secret == 'hub-pass' and made.username == 'admin')
    check("...and its login's identity record is gone", entities() == [], entities())

    claims = openbao.claims_of(g := grant())
    redeemed = openbao.redeem(g, claims, keep_for_writes=True)
    # Its one use was the read: the token is spent. (That it could read no
    # other path is proofs/openbao_scope.py's.)
    r = requests.get(f'{addr}/v1/creds/data/dealer-17/hub-admin',
                     headers={'X-Vault-Token': redeemed._token}, timeout=5)
    check('a sign-in token is spent by its read', r.status_code == 403, r.status_code)
    redeemed.done()

    claims = openbao.claims_of(g := grant(use='rotate'))
    rotation = openbao.redeem(g, claims, keep_for_writes=True)
    check('a rotation reads the current version', rotation.stored['secret'] == 'hub-pass')
    version = rotation.write({**rotation.stored, 'secret': 'next-pass'}, cas=rotation.version)
    check('...and writes the next, with check-and-set', version == rotation.version + 1)
    try:
        rotation.write({**rotation.stored, 'secret': 'stale'}, cas=rotation.version)
        check('...refusing a stale check-and-set', False)
    except Exception as e:  # noqa: BLE001
        check('...refusing a stale check-and-set', type(e).__name__ in ('InvalidRequest',
                                                                        'Forbidden'), e)
    rotation.done()
    made = credentials.parse({'kind': 'form', 'grant': grant()},
                             allowed=credentials.HTTP_KINDS, gateway_id='g1')
    check('the next sign-in has the new secret', made.secret == 'next-pass')

    r = requests.get(f'{addr}/v1/creds/data/dealer-17/hub-admin',
                     headers={'X-Vault-Token': cleaner['auth']['client_token']}, timeout=5)
    check('the cleaner reads no secret', r.status_code == 403, r.status_code)

    # A crash between login and removal: the sweep takes it.
    requests.post(f'{addr}/v1/auth/jwt/login', json={'role': 'grant', 'jwt': grant()}, timeout=5)
    left = entities()
    check('a crash leaves an identity record', len(left) == 1, left)
    check('...which the sweep removes', openbao.cleaner.sweep(older_than=0) == 1 and not entities())

    try:
        credentials.parse({'kind': 'form', 'grant': grant(credential='missing')},
                          allowed=credentials.HTTP_KINDS, gateway_id='g1').secret
        check('a missing credential is refused', False)
    except credentials.CredentialError as e:
        check('a missing credential is refused', 'No such credential' in str(e), e)
    check('...and leaves no identity record', entities() == [], entities())


if __name__ == '__main__':
    main()
