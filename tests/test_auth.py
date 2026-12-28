"""Who may call: an OIDC client-credentials token for this audience, and
nothing else.

Pinned, against a JWKS served on 127.0.0.1 with a key made here:

  - a token signed by the issuer's key, for our audience, passes, and the
    caller is its azp;
  - another audience, another issuer, an expired token, another key, an
    HS256 token signed with the public key, and alg none are refused;
  - OIDC_ALLOWED_CLIENTS, OIDC_REQUIRED_SCOPE and OIDC_REQUIRED_ROLE each
    narrow it, the role read from Keycloak's resource_access or realm_access;
  - malformed role claims refuse rather than raise;
  - no issuer or audience: every guarded route answers 503, /health 200;
  - a discovery document that names another issuer is not trusted.

    python test_auth.py
"""

import base64
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from wg_gateway_link import auth

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PUBLIC_PEM = KEY.public_key().public_bytes(serialization.Encoding.PEM,
                                           serialization.PublicFormat.SubjectPublicKeyInfo)


def _b64(n):
    raw = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode()


numbers = KEY.public_key().public_numbers()
JWKS = {'keys': [{'kty': 'RSA', 'kid': 'k1', 'use': 'sig', 'alg': 'RS256',
                  'n': _b64(numbers.n), 'e': _b64(numbers.e)}]}
DISCOVERY = {}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps(JWKS if self.path == '/jwks' else DISCOVERY).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
BASE = f'http://127.0.0.1:{server.server_address[1]}'
ISSUER = f'{BASE}/realms/demo'


def configure(**env):
    for name in [n for n in os.environ if n.startswith('OIDC_')]:
        del os.environ[name]
    os.environ.update(env)
    auth.settings = auth.Settings()
    auth._jwks = None


def token(key=KEY, alg='RS256', kid='k1', **claims):
    now = int(time.time())
    body = {'iss': ISSUER, 'aud': 'gateway-link', 'azp': 'console', 'iat': now,
            'exp': now + 300, **claims}
    body = {k: v for k, v in body.items() if v is not None}
    return jwt.encode(body, key, algorithm=alg, headers={'kid': kid})


def check(name, ok, detail=''):
    if not ok:
        raise AssertionError(f'{name}: {detail}')
    print(f'  ok    {name}')


def unsigned():
    head = base64.urlsafe_b64encode(json.dumps({'alg': 'none', 'kid': 'k1'}).encode()).rstrip(b'=')
    now = int(time.time())
    body = base64.urlsafe_b64encode(json.dumps(
        {'iss': ISSUER, 'aud': 'gateway-link', 'exp': now + 300}).encode()).rstrip(b'=')
    return f'{head.decode()}.{body.decode()}.'


def main():
    print('auth')
    base = {'OIDC_ISSUER': ISSUER, 'OIDC_AUDIENCE': 'gateway-link',
            'OIDC_JWKS_URL': f'{BASE}/jwks'}
    configure(**base)
    claims = auth.verify(token())
    check('a token for our audience passes', claims and auth.caller_of(claims) == 'console', claims)
    check('an empty token is refused', auth.verify('') is None)
    check('another audience is refused', auth.verify(token(aud='elsewhere')) is None)
    check('another issuer is refused', auth.verify(token(iss='https://idp.example/x')) is None)
    check('an expired token is refused', auth.verify(token(exp=int(time.time()) - 3600)) is None)
    check('a token without exp is refused', auth.verify(token(exp=None)) is None)
    check('another key is refused', auth.verify(token(key=OTHER)) is None)
    check('an unknown kid is refused', auth.verify(token(kid='k9')) is None)
    check('alg none is refused', auth.verify(unsigned()) is None)
    try:
        confused = jwt.encode({'iss': ISSUER, 'aud': 'gateway-link',
                               'exp': int(time.time()) + 300}, PUBLIC_PEM, algorithm='HS256',
                              headers={'kid': 'k1'})
    except jwt.InvalidKeyError:
        confused = None  # PyJWT itself refuses to sign with a PEM key
    check('HS256 signed with the public key is refused',
          confused is None or auth.verify(confused) is None)
    try:
        configure(**base, OIDC_ALGORITHMS='HS256')
        check('HS algorithms are refused at start', False)
    except ValueError:
        check('HS algorithms are refused at start', True)

    configure(**base, OIDC_ALLOWED_CLIENTS='console, portal')
    check('an allowed client passes', auth.verify(token(azp='portal')) is not None)
    check('another client is refused', auth.verify(token(azp='intruder')) is None)

    configure(**base, OIDC_REQUIRED_SCOPE='gateway-link')
    check('the required scope passes', auth.verify(token(scope='openid gateway-link')))
    check('a missing scope is refused', auth.verify(token(scope='openid')) is None)

    configure(**base, OIDC_REQUIRED_ROLE='internal-service', OIDC_ROLE_CLIENT='gateway-link')
    good = {'gateway-link': {'roles': ['internal-service']}}
    check("the role in the role client's roles passes",
          auth.verify(token(resource_access=good)))
    check("the role under another client is refused",
          auth.verify(token(resource_access={'other': {'roles': ['internal-service']}})) is None)
    check('a realm role passes',
          auth.verify(token(realm_access={'roles': ['internal-service']})))
    for bad in (None, 'x', ['internal-service'], {'roles': 'internal-service'}):
        check(f'malformed realm_access {bad!r} refuses rather than raises',
              auth.verify(token(realm_access=bad)) is None)
    check('malformed resource_access refuses rather than raises',
          auth.verify(token(resource_access={'gateway-link': 'internal-service'})) is None)

    configure()
    try:
        auth.verify(token())
        check('nothing configured refuses everything', False)
    except auth.NotConfigured:
        check('nothing configured refuses everything', True)
    check('...and the socket check says no', auth.authorized({'Authorization': 'Bearer x'}) is None)

    from fastapi.testclient import TestClient
    from wg_gateway_link import app as link
    client = TestClient(link.app)
    check('/health needs no token', client.get('/health').status_code == 200)
    answer = client.post('/ssh/keys')
    check('a guarded route answers 503 unconfigured', answer.status_code == 503, answer.text)

    configure(**base)
    answer = client.post('/ssh/keys')
    check('...401 without a token once configured', answer.status_code == 401, answer.text)
    answer = client.post('/ssh/keys', headers={'Authorization': f'Bearer {token()}'})
    check('...200 with one', answer.status_code == 200, answer.text)

    DISCOVERY.update({'issuer': 'https://idp.example/realms/demo', 'jwks_uri': f'{BASE}/jwks'})
    configure(OIDC_ISSUER=ISSUER, OIDC_AUDIENCE='gateway-link')
    try:
        auth.verify(token())
        check('discovery naming another issuer is not trusted', False)
    except auth.NotConfigured:
        check('discovery naming another issuer is not trusted', True)
    DISCOVERY.update({'issuer': ISSUER})
    configure(OIDC_ISSUER=ISSUER, OIDC_AUDIENCE='gateway-link')
    check('discovery naming our issuer is', auth.verify(token()) is not None)
    print('auth: ok')


if __name__ == '__main__':
    main()
