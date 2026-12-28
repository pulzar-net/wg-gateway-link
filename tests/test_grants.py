"""Credential grants: what gateway-link refuses before OpenBao sees a grant,
and what it does with what OpenBao gives back. OpenBao itself is stood in
for here (openbao_live.py runs the real one):

  - a grant for another device, use, audience or issuer is refused, as is one
    living past two minutes, expired, not yet valid, or unsigned or HMAC'd;
  - tenant and credential are one path segment each;
  - a jti is redeemed once;
  - a grant is redeemed only when the secret is first needed, and a stored
    credential of another kind is refused;
  - the stored username and recipe come with it;
  - audit events carry the person, tenant, credential and jti, never the grant;
  - without CREDENTIAL_INLINE_SECRETS a block must carry a grant.

    python tests/test_grants.py
"""

import json
import os
import time
import uuid

os.environ['OPENBAO_ADDR'] = 'http://openbao.invalid:8200'
os.environ['GRANT_AUDIENCE'] = 'wg-gateway-link'
os.environ['GRANT_ISSUERS'] = 'https://product.example'

import jwt  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402

from wg_gateway_link import audit, credentials, jar, openbao  # noqa: E402

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
STORE = jar.Jar(url='', key=b'g' * 32)
credentials.once = STORE.once
REDEEMED = []
STORED = {'kind': 'form', 'secret': 'stored-pass', 'username': 'admin',
          'recipe': 'acme/hub@1'}


def fake_redeem(grant, claims, keep_for_writes=False):
    REDEEMED.append(claims['jti'])
    return openbao.Redeemed(dict(STORED), 3, f"{claims['tenant']}/{claims['credential']}")


openbao.redeem = fake_redeem


def grant(alg='RS256', key=KEY, **overrides):
    now = int(time.time())
    claims = {'iss': 'https://product.example', 'aud': 'wg-gateway-link', 'sub': 'person-7',
              'iat': now, 'exp': now + 90, 'jti': uuid.uuid4().hex, 'tenant': 'dealer-17',
              'credential': 'hub-admin', 'device': 'g1', 'sid': 's-1', 'use': 'web'}
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key, algorithm=alg)


def block(token, **extra):
    return {'kind': 'form', 'grant': token, **extra}


def refused(name, make, why=None, allowed=credentials.HTTP_KINDS, **parse):
    try:
        credentials.parse(make(), allowed=allowed, gateway_id='g1', **parse)
    except credentials.CredentialError as e:
        assert 'eyJ' not in str(e), 'the grant was quoted'
        assert why is None or why in str(e), (name, str(e))
        print(f'  ok    refused: {name}')
        return
    raise AssertionError(f'accepted: {name}')


def main():
    print('grants')
    now = int(time.time())
    for entry in [
        ('another device', lambda: block(grant(device='g2')), 'another device'),
        ('another use', lambda: block(grant(use='shell'))),
        ('rotate for a sign-in', lambda: block(grant(use='rotate'))),
        ('another audience', lambda: block(grant(aud='elsewhere'))),
        ('another issuer', lambda: block(grant(iss='https://other.example'))),
        ('a life over two minutes', lambda: block(grant(exp=now + 600))),
        ('expired', lambda: block(grant(iat=now - 300, exp=now - 200))),
        ('not yet valid', lambda: block(grant(nbf=now + 60))),
        ('a tenant with a slash', lambda: block(grant(tenant='dealer/17'))),
        ('a credential with a glob', lambda: block(grant(credential='*'))),
        ('a credential with dot-dot', lambda: block(grant(credential='../x'))),
        ('no jti', lambda: block(grant(jti=None))),
        ('no sub', lambda: block(grant(sub=None))),
        ('HMAC-signed', lambda: block(grant(alg='HS256', key='k' * 32))),
        ('unsigned', lambda: block(jwt.encode({'sub': 'x'}, None, algorithm='none'))),
        ('not a JWT', lambda: block('not-a-jwt')),
        ('grant and secret both', lambda: block(grant(), secret='x')),
    ]:
        refused(*entry)
    check_lan_device()
    check_replay_and_redemption()
    check_inline_off()
    print('grants: ok')


def check_lan_device():
    token = grant(device='g1/plc-1', use='shell')
    made = credentials.parse({'kind': 'ssh-password', 'grant': token},
                             allowed=credentials.SSH_KINDS, gateway_id='g1', label='plc-1')
    assert made.grant_claims['device'] == 'g1/plc-1'
    refused('a LAN grant for another label',
            lambda: {'kind': 'ssh-password', 'grant': grant(device='g1/plc-2', use='shell')},
            why='another device', allowed=credentials.SSH_KINDS, label='plc-1')
    refused("the gateway's own grant on a labelled call",
            lambda: {'kind': 'ssh-password', 'grant': grant(device='g1', use='shell')},
            why='another device', allowed=credentials.SSH_KINDS, label='plc-1')
    refused("a LAN device's grant on an unlabelled call",
            lambda: {'kind': 'ssh-password', 'grant': grant(device='g1/plc-1', use='shell')},
            why='another device', allowed=credentials.SSH_KINDS)
    refused("a LAN device's grant on a web call to the gateway",
            lambda: block(grant(device='g1/nvr')), why='another device')
    refused('a grant through a forward with no label',
            lambda: {'kind': 'ssh-password', 'grant': grant(device='g1', use='shell')},
            why="device's label", allowed=credentials.SSH_KINDS, lan=True)
    refused('a jti with a trailing newline', lambda: block(grant(jti='a' * 20 + '\n')))
    refused('a tenant with a trailing newline', lambda: block(grant(tenant='dealer-17\n')))
    print('  ok    a LAN device grant names its label')


def check_replay_and_redemption():
    token = grant()
    made = credentials.parse(block(token), allowed=credentials.HTTP_KINDS, gateway_id='g1')
    assert not REDEEMED, 'redeemed before it was needed'
    print('  ok    not redeemed until needed')
    try:
        credentials.parse(block(token), allowed=credentials.HTTP_KINDS, gateway_id='g1')
        raise AssertionError('a replayed grant was accepted')
    except credentials.CredentialError as e:
        assert 'already used' in str(e)
    print('  ok    a jti is redeemed once')

    audit.sink = []
    audit.binder(made, purpose='ui-session', gateway_id='g1', caller='svc')
    made.report('refused')
    event = audit.sink[-1]
    assert not REDEEMED, 'the audit event redeemed it'
    assert {k: event[k] for k in ('person', 'tenant', 'credential', 'issuer', 'device', 'use')} == {
        'person': 'person-7', 'tenant': 'dealer-17', 'credential': 'hub-admin',
        'issuer': 'https://product.example', 'device': 'g1', 'use': 'web'}, event
    assert event['grant'] == made.grant_claims['jti'] and token not in json.dumps(audit.sink)
    print('  ok    audit names the person, tenant, credential and jti, never the grant')

    assert made.secret == 'stored-pass' and made.username == 'admin'
    assert made.recipe == 'acme/hub@1' and len(REDEEMED) == 1
    _ = made.secret
    assert len(REDEEMED) == 1, 'redeemed twice'
    made.drop()
    try:
        made.secret
        raise AssertionError('used after drop')
    except credentials.CredentialError:
        pass
    print('  ok    the stored username and recipe come with the secret, once')

    STORED['kind'] = 'basic'
    other = credentials.parse(block(grant()), allowed=credentials.HTTP_KINDS, gateway_id='g1')
    try:
        other.secret
        raise AssertionError('a basic credential was used as a form one')
    except credentials.CredentialError as e:
        assert 'not a form' in str(e)
    STORED['kind'] = 'form'
    print('  ok    a stored credential of another kind is refused')


def check_inline_off():
    assert not credentials.INLINE
    refused('an inline secret, inline off',
            lambda: {'kind': 'form', 'username': 'u', 'secret': 's'})


if __name__ == '__main__':
    os.environ.pop('CREDENTIAL_INLINE_SECRETS', None)
    credentials.INLINE = False
    main()
