"""Can OpenBao's templated policies scope one token to one credential path?

The flow under test (docs/openbao.md, once it exists): the product signs a
grant JWT, valid a minute or two, naming the tenant, the credential and the
use; gateway-link logs in with it at auth/jwt and gets a token with a short
TTL and few uses; one templated policy turns the grant's claims, mapped onto
the identity alias's metadata, into the one path the token may read:

    creds/data/<tenant>/<credential>

This runs a real `bao server -dev` (BAO names the binary) and checks:

  must hold (exit 1 if not)
    - the token reads its own path, and nothing else: not a sibling
      credential, not another tenant, not metadata, no list, no write;
    - the use limit and the role's bound claims hold;
    - an expired grant, another audience, another signer are refused.

  findings (reported, not failed)
    - glob-like claim values: is '*' or '+' in a claim substituted into the
      policy as a glob?
    - one alias per person: if the alias is keyed by the person, does a
      second grant's login re-scope the first grant's token?
    - entities: how many a run of grants leaves behind;
    - audit: whether the person reaches the audit log in the clear.

    BAO=/path/to/bao python proofs/openbao_scope.py
"""

import json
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

BAO = os.environ.get('BAO', 'bao')
ROOT = 'root-' + uuid.uuid4().hex
ISSUER = 'https://product.example'
AUDIENCE = 'wg-gateway-link'

failures = []
findings = []


def check(name, ok, detail=''):
    print(f"  {'ok  ' if ok else 'FAIL'}  {name}" + (f'  ({detail})' if detail and not ok else ''))
    if not ok:
        failures.append(name)


def finding(name, text):
    print(f'  note  {name}: {text}')
    findings.append((name, text))


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class Bao:
    def __init__(self, address):
        self.address = address

    def call(self, method, path, token=ROOT, **kwargs):
        return requests.request(method, f'{self.address}/v1/{path}',
                                headers={'X-Vault-Token': token} if token else {}, timeout=10,
                                **kwargs)

    def ok(self, method, path, **kwargs):
        r = self.call(method, path, **kwargs)
        if r.status_code >= 400:
            raise RuntimeError(f'{method} {path}: {r.status_code} {r.text}')
        return r.json() if r.content else {}


def grant_jwt(key, kid='product-1', **overrides):
    now = int(time.time())
    claims = {'iss': ISSUER, 'aud': AUDIENCE, 'iat': now, 'nbf': now - 5, 'exp': now + 90,
              'jti': uuid.uuid4().hex, 'sub': 'person-7', 'person': 'person-7',
              'tenant': 't1', 'credential': 'c1', 'device': 'gw-1', 'session': 's-1',
              'use': 'device-sign-in'}
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key, algorithm='RS256', headers={'kid': kid})


def main():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.public_key().public_bytes(serialization.Encoding.PEM,
                                        serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    port = free_port()
    workdir = tempfile.mkdtemp()
    audit_log = os.path.join(workdir, 'audit.log')
    # OpenBao takes audit devices from its configuration only, never the API.
    config = os.path.join(workdir, 'audit.hcl')
    with open(config, 'w') as handle:
        handle.write('audit "file" "grants" {\n  options {\n'
                     f'    file_path = "{audit_log}"\n  }}\n}}\n')
    server = subprocess.Popen(
        [BAO, 'server', '-dev', f'-dev-root-token-id={ROOT}',
         f'-dev-listen-address=127.0.0.1:{port}', f'-config={config}'],
        stdout=open(os.path.join(workdir, 'server.log'), 'w'), stderr=subprocess.STDOUT,
        cwd=workdir)
    bao = Bao(f'http://127.0.0.1:{port}')
    try:
        for _ in range(100):
            try:
                if bao.call('GET', 'sys/health', token=None).status_code == 200:
                    break
            except requests.ConnectionError:
                pass
            time.sleep(0.1)
        else:
            print(open(os.path.join(workdir, 'server.log')).read())
            raise RuntimeError('bao did not start')
        version = bao.ok('GET', 'sys/health')['version']
        print(f'openbao {version}')
        run(bao, key, other, pem, audit_log)
    finally:
        server.terminate()
        server.wait(10)

    print()
    print(json.dumps({'failures': failures, 'findings': dict(findings)}, indent=2))
    sys.exit(1 if failures else 0)


def run(bao, key, other, pem, audit_log):
    devices = bao.ok('GET', 'sys/audit')
    check('the audit device is on', any(k.startswith('grants') for k in devices.get('data', devices)),
          devices)
    bao.ok('POST', 'sys/auth/jwt', json={'type': 'jwt'})
    bao.ok('POST', 'auth/jwt/config', json={'jwt_validation_pubkeys': [pem],
                                            'bound_issuer': ISSUER})
    accessor = bao.ok('GET', 'sys/auth')['data']['jwt/']['accessor']
    bao.ok('POST', 'sys/mounts/creds', json={'type': 'kv', 'options': {'version': '2'}})
    for path in ('t1/c1', 't1/c2', 't2/c1', 't1/c1x', 't1/c'):
        bao.ok('POST', f'creds/data/{path}', json={'data': {'secret': f'secret-of-{path}'}})

    meta = f'identity.entity.aliases.{accessor}.metadata'
    policy = (f'path "creds/data/{{{{{meta}.tenant}}}}/{{{{{meta}.credential}}}}" '
              '{ capabilities = ["read"] }\n')
    bao.ok('PUT', 'sys/policies/acl/grant-read', json={'policy': policy})
    role = {'role_type': 'jwt', 'bound_audiences': [AUDIENCE],
            'bound_claims': {'use': 'device-sign-in'},
            'claim_mappings': {'tenant': 'tenant', 'credential': 'credential',
                               'person': 'person', 'device': 'device', 'session': 'session'},
            'token_policies': ['grant-read'], 'token_no_default_policy': True,
            'token_ttl': 120, 'token_explicit_max_ttl': 120, 'token_num_uses': 3,
            'token_type': 'service'}
    # One alias per grant: the alias, and so the policy's view, belong to this grant alone.
    bao.ok('POST', 'auth/jwt/role/grant', json={**role, 'user_claim': 'jti'})
    # One alias per person, to show why not.
    bao.ok('POST', 'auth/jwt/role/by-person', json={**role, 'user_claim': 'sub'})

    def login(token_jwt, role='grant'):
        return bao.call('POST', 'auth/jwt/login', token=None,
                        json={'role': role, 'jwt': token_jwt})

    def token_for(role='grant', **claims):
        r = login(grant_jwt(key, **claims), role)
        if r.status_code != 200:
            raise RuntimeError(f'login: {r.status_code} {r.text}')
        return r.json()['auth']['client_token']

    def read(token, path):
        return bao.call('GET', f'creds/data/{path}', token=token)

    print('scope')
    token = token_for()
    r = read(token, 't1/c1')
    check('the token reads its own credential',
          r.status_code == 200 and r.json()['data']['data']['secret'] == 'secret-of-t1/c1',
          r.status_code)
    for what, method, path in [
            ('a sibling credential', 'GET', 'creds/data/t1/c2'),
            ('another tenant', 'GET', 'creds/data/t2/c1'),
            ('its metadata', 'GET', 'creds/metadata/t1/c1')]:
        r = bao.call(method, path, token=token_for())
        check(f'...not {what}', r.status_code == 403, r.status_code)
    r = bao.call('LIST', 'creds/metadata/t1', token=token_for())
    check('...no list', r.status_code == 403, r.status_code)
    r = bao.call('POST', 'creds/data/t1/c1', token=token_for(), json={'data': {'secret': 'x'}})
    check('...no write', r.status_code == 403, r.status_code)
    r = bao.call('GET', 'creds/data/t1/c1/../c2', token=token_for())
    check('...no dot-dot', r.status_code in (400, 403, 404), r.status_code)

    # Looked up by root: without the default policy the token cannot look up itself.
    info = bao.ok('POST', 'auth/token/lookup', json={'token': token_for()})['data']
    check('the token has only the grant policy', info['policies'] == ['grant-read'],
          info['policies'])
    check('...and a short life', 0 < info['ttl'] <= 120, info['ttl'])

    token = token_for()
    statuses = [read(token, 't1/c1').status_code for _ in range(4)]
    check('the use limit holds', statuses == [200, 200, 200, 403], statuses)

    print('refused grants')
    for what, jwt_text in [
            ('expired', grant_jwt(key, iat=int(time.time()) - 600, nbf=int(time.time()) - 600,
                                  exp=int(time.time()) - 300)),
            ('another audience', grant_jwt(key, aud='someone-else')),
            ('another signer', grant_jwt(other)),
            ('another issuer', grant_jwt(key, iss='https://elsewhere.example')),
            ('another use', grant_jwt(key, use='rotate')),
            ('no use', grant_jwt(key, use=None))]:
        r = login(jwt_text)
        check(f'{what} is refused', r.status_code in (400, 403), r.status_code)

    print('findings')
    for value in ('*', 'c+', '+', 'c*'):
        r = login(grant_jwt(key, credential=value))
        if r.status_code != 200:
            finding(f'credential {value!r}', f'login refused ({r.status_code})')
            continue
        token = r.json()['auth']['client_token']
        reached = [p for p in ('t1/c1', 't1/c2', 't1/c1x', 't1/c')
                   if read(token_for(credential=value), p).status_code == 200]
        finding(f'credential {value!r}', f'reads {reached or "nothing"}')
    for value in ('t1/c2', '../t2/c1'):
        reached = [p for p in ('t1/c1', 't1/c2', 't2/c1')
                   if read(token_for(credential=value), p).status_code == 200]
        finding(f'credential {value!r}', f'reads {reached or "nothing"}')
    reached = [p for p in ('t1/c1', 't1/c2', 't2/c1')
               if read(token_for(tenant='t1/c1', credential=''), p).status_code == 200]
    finding("tenant 't1/c1', credential ''", f'reads {reached or "nothing"}')

    first = token_for('by-person', credential='c1')
    before = read(first, 't1/c1').status_code
    token_for('by-person', credential='c2')
    after_own, after_other = read(first, 't1/c1').status_code, read(first, 't1/c2').status_code
    finding('alias per person',
            f"grant A reads c1: {before}; after grant B (c2) logs in, A reads c1: {after_own}, "
            f"c2: {after_other}")

    first = token_for(credential='c1')
    token_for(credential='c2')
    check('one alias per grant: a later grant does not re-scope an earlier token',
          read(first, 't1/c1').status_code == 200 and read(first, 't1/c2').status_code == 403)

    entities = bao.call('LIST', 'identity/entity/id')
    count = len(entities.json()['data']['keys']) if entities.status_code == 200 else 0
    finding('entities', f'{count} after this run, one per grant login (user_claim jti)')

    text = open(audit_log).read() if os.path.exists(audit_log) else ''
    finding('audit', 'person-7 appears in the clear' if 'person-7' in text
            else 'person-7 does not appear in the clear (hashed or absent)')
    finding('audit secret', 'secret-of-t1/c1 appears in the clear' if 'secret-of-t1/c1' in text
            else 'secret values are hashed')


if __name__ == '__main__':
    main()
