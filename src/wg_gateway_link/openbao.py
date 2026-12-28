"""Credentials from OpenBao, by grant: the secret never passes through the product.

The product signs a grant, a JWT that lives at most two minutes, naming the
person, the tenant and credential, the device and the use. gateway-link checks
it, logs in with it at OpenBao's JWT auth, and reads the one secret the
grant's token may read:

    product ── grant (JWT) ──> gateway-link ── auth/jwt/login ──> OpenBao
                                            <── token: one read, a minute
                                            ── read creds/data/<tenant>/<credential>
                                            <── {kind, secret, username?, recipe?}

OpenBao verifies the grant's signature, issuer, audience, expiry and use (the
role's bound claims); a templated policy scopes the token to the grant's own
path (openbao/policies). gateway-link refuses before that what OpenBao cannot:
a grant for another device, one that lives longer than two minutes, a jti it
has seen before, ids that are not one path segment, and afterwards a stored
credential of another kind than the block says.

Each login leaves an identity record (one alias per grant, keyed by jti: see
openbao/apply.sh for why). The cleaner, whose policy can only list, read and
delete identity entities, deletes it at once and sweeps what a crash left.

  OPENBAO_ADDR              https://openbao.openbao:8200; unset: no grants here
  OPENBAO_CA_CERT           its CA, when not a public one
  OPENBAO_JWT_MOUNT=jwt OPENBAO_KV_MOUNT=creds
  OPENBAO_GRANT_ROLE=grant OPENBAO_ROTATE_ROLE=rotate
  OPENBAO_CLEANER_ROLE      kubernetes auth role (gwl-cleaner), signed in with
                            the pod's service account; or
  OPENBAO_CLEANER_TOKEN_FILE a token file with the gwl-cleaner policy
  OPENBAO_K8S_MOUNT=kubernetes
  GRANT_AUDIENCE            the `aud` grants must carry
  GRANT_ISSUERS             comma-separated `iss` values accepted (optional:
                            OpenBao's bound_issuer checks it too)
"""

import base64
import json
import logging
import os
import re
import threading
import time

log = logging.getLogger(__name__)

ADDR = os.getenv('OPENBAO_ADDR', '').strip().rstrip('/')
CA_CERT = os.getenv('OPENBAO_CA_CERT', '').strip() or True
JWT_MOUNT = os.getenv('OPENBAO_JWT_MOUNT', 'jwt').strip()
KV_MOUNT = os.getenv('OPENBAO_KV_MOUNT', 'creds').strip()
ROLES = {'web': os.getenv('OPENBAO_GRANT_ROLE', 'grant').strip(),
         'shell': os.getenv('OPENBAO_GRANT_ROLE', 'grant').strip(),
         'rotate': os.getenv('OPENBAO_ROTATE_ROLE', 'rotate').strip()}
CLEANER_ROLE = os.getenv('OPENBAO_CLEANER_ROLE', '').strip()
CLEANER_TOKEN_FILE = os.getenv('OPENBAO_CLEANER_TOKEN_FILE', '').strip()
K8S_MOUNT = os.getenv('OPENBAO_K8S_MOUNT', 'kubernetes').strip()
SA_TOKEN = '/var/run/secrets/kubernetes.io/serviceaccount/token'
AUDIENCE = os.getenv('GRANT_AUDIENCE', '').strip()
ISSUERS = {i.strip() for i in os.getenv('GRANT_ISSUERS', '').split(',') if i.strip()}
# Grants and secrets cross the network to OpenBao: plain http only when said.
ALLOW_HTTP = os.getenv('OPENBAO_ALLOW_HTTP', '').strip().lower() in ('1', 'true', 'yes')

MAX_LIFE = 120
LEEWAY = 5
MAX_GRANT = 8192
USES = ('web', 'shell', 'rotate')
# One KV path segment: no '/', so a grant names one credential and no other.
_SEGMENT = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
_JTI = re.compile(r'^[A-Za-z0-9._~+/=-]{16,128}$')
# Where a sweep looks for what a crash left: records older than this.
SWEEP_AGE = 300


class GrantError(ValueError):
    """A grant this service will not redeem. The message never quotes it."""


class StaleVersion(GrantError):
    """A write's check-and-set named a version that is no longer current."""


def enabled():
    return bool(ADDR)


def _secure():
    if ADDR.lower().startswith('http://') and not ALLOW_HTTP:
        raise GrantError('OPENBAO_ADDR is plain http; use https, or set OPENBAO_ALLOW_HTTP.')


def _b64(part):
    return base64.urlsafe_b64decode(part + '=' * (-len(part) % 4))


def claims_of(grant):
    """The grant's claims, unverified: OpenBao verifies the signature when it
    is redeemed, and nothing is read before that succeeds."""
    if not isinstance(grant, str) or len(grant) > MAX_GRANT or grant.count('.') != 2:
        raise GrantError('The grant is not a compact JWT.')
    try:
        header = json.loads(_b64(grant.split('.')[0]))
        claims = json.loads(_b64(grant.split('.')[1]))
    except (ValueError, TypeError):
        raise GrantError('The grant is not a compact JWT.') from None
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise GrantError('The grant is not a compact JWT.')
    if header.get('alg') in (None, 'none') or str(header.get('alg', '')).startswith('HS'):
        raise GrantError('A grant is signed with a public-key algorithm.')
    return claims


def check(claims, *, gateway_id, use, label=None, now=None):
    """What this service refuses before redeeming, as GrantError."""
    now = time.time() if now is None else now
    for name in ('iss', 'aud', 'sub', 'iat', 'exp', 'jti', 'tenant', 'credential', 'device',
                 'sid', 'use'):
        if claims.get(name) in (None, ''):
            raise GrantError(f'The grant has no {name}.')
    if claims['use'] != use:
        raise GrantError(f"The grant is for {claims['use']!r}, not {use!r}.")
    audience = claims['aud'] if isinstance(claims['aud'], list) else [claims['aud']]
    if AUDIENCE and AUDIENCE not in audience:
        raise GrantError('The grant is for another audience.')
    if ISSUERS and claims['iss'] not in ISSUERS:
        raise GrantError('The grant is from an issuer this service does not take.')
    try:
        iat, exp = float(claims['iat']), float(claims['exp'])
        nbf = float(claims.get('nbf', iat))
    except (TypeError, ValueError):
        raise GrantError('The grant\'s times are not numbers.') from None
    if exp - iat > MAX_LIFE:
        raise GrantError(f'A grant lives at most {MAX_LIFE} seconds.')
    if exp <= now - LEEWAY or nbf > now + LEEWAY or iat > now + LEEWAY:
        raise GrantError('The grant is not valid now.')
    for name in ('tenant', 'credential'):
        if not isinstance(claims[name], str) or not _SEGMENT.fullmatch(claims[name]):
            raise GrantError(f'The grant\'s {name} is not an id.')
    if not isinstance(claims['jti'], str) or not _JTI.fullmatch(claims['jti']):
        raise GrantError('The grant\'s jti is not an id.')
    # Exactly the device called: the gateway itself, or with a label the one
    # device behind it, never one for the other.
    wanted = f'{gateway_id}/{label}' if label else gateway_id
    if claims['device'] != wanted:
        raise GrantError('The grant is for another device.')


def describe(claims):
    """What an audit event says of a grant: who, whose, and which, never the grant."""
    return {'person': claims.get('sub'), 'tenant': claims.get('tenant'),
            'credential': claims.get('credential'), 'grant': claims.get('jti'),
            'issuer': claims.get('iss'), 'device': claims.get('device'), 'use': claims.get('use'),
            'sid': claims.get('sid')}


def _client(token=None):
    import hvac
    _secure()
    return hvac.Client(url=ADDR, token=token, verify=CA_CERT, timeout=10)


class Cleaner:
    """The one OpenBao token this service holds: it removes identity records."""

    def __init__(self):
        self._token = None
        self._until = 0
        self._lock = threading.Lock()

    def configured(self):
        return bool(CLEANER_ROLE or CLEANER_TOKEN_FILE)

    def client(self):
        with self._lock:
            if self._token is None or time.time() > self._until:
                if CLEANER_TOKEN_FILE:
                    with open(CLEANER_TOKEN_FILE) as handle:
                        self._token, self._until = handle.read().strip(), time.time() + 300
                else:
                    with open(SA_TOKEN) as handle:
                        jwt = handle.read().strip()
                    answer = _client().auth.kubernetes.login(CLEANER_ROLE, jwt, use_token=False,
                                                             mount_point=K8S_MOUNT)
                    auth = answer['auth']
                    self._token = auth['client_token']
                    self._until = time.time() + max(30, int(auth.get('lease_duration', 300)) - 30)
            return _client(self._token)

    def delete(self, entity_id):
        if not (entity_id and self.configured()):
            return False
        try:
            self.client().secrets.identity.delete_entity(entity_id)
            return True
        except Exception as e:  # noqa: BLE001 -- the sweep takes what this misses
            log.warning('identity record not removed: %s', type(e).__name__)
            return False

    def sweep(self, older_than=SWEEP_AGE):
        """Delete identity records left by grant logins (all their aliases on
        the JWT mount) older than `older_than` seconds. How many."""
        if not self.configured():
            return 0
        client = self.client()
        try:
            listed = client.secrets.identity.list_entities()
        except Exception as e:  # noqa: BLE001 -- none listed is a 404
            if type(e).__name__ == 'InvalidPath':
                return 0
            raise
        removed = 0
        mount = f'auth/{JWT_MOUNT}/'
        for entity_id in listed.get('data', {}).get('keys', []):
            data = client.secrets.identity.read_entity(entity_id)['data']
            aliases = data.get('aliases') or []
            if not aliases or any(a.get('mount_path') != mount for a in aliases):
                continue
            if _age(data.get('creation_time')) < older_than:
                continue
            client.secrets.identity.delete_entity(entity_id)
            removed += 1
        return removed


def _age(stamp):
    from datetime import datetime
    if not stamp:
        return 0
    try:
        made = datetime.fromisoformat(re.sub(r'(\.\d{6})\d*', r'\1', stamp.replace('Z', '+00:00')))
    except ValueError:
        return 0
    return time.time() - made.timestamp()


cleaner = Cleaner()


class Redeemed:
    """A redeemed grant: the stored credential, and for a rotation, the token
    still allowed to write its next version."""

    def __init__(self, stored, version, path, token=None, entity_id=None):
        self.stored = stored
        self.version = version
        self.path = path
        self._token = token
        self.entity_id = entity_id

    def write(self, data, cas):
        """Store the next version (a rotation's), with check-and-set."""
        import hvac
        if self._token is None:
            raise GrantError('This grant does not write.')
        try:
            answer = _client(self._token).secrets.kv.v2.create_or_update_secret(
                self.path, data, cas=cas, mount_point=KV_MOUNT)
        except hvac.exceptions.InvalidRequest as e:
            if 'check-and-set' in str(e):
                raise StaleVersion('check-and-set: not the current version') from None
            raise
        return answer['data']['version']

    def done(self):
        self._token = None
        cleaner.delete(self.entity_id)
        self.entity_id = None


def redeem(grant, claims, *, keep_for_writes=False):
    """Log in with the grant and read its credential: a Redeemed, or GrantError."""
    import hvac
    role = ROLES[claims['use']]
    try:
        answer = _client().auth.jwt.jwt_login(role, grant, use_token=False, path=JWT_MOUNT)
    except (hvac.exceptions.InvalidRequest, hvac.exceptions.Forbidden):
        raise GrantError('OpenBao refused the grant.') from None
    auth = answer['auth']
    token, entity_id = auth['client_token'], auth.get('entity_id')
    path = f"{claims['tenant']}/{claims['credential']}"
    try:
        read = _client(token).secrets.kv.v2.read_secret_version(
            path, mount_point=KV_MOUNT, raise_on_deleted_version=True)
    except hvac.exceptions.InvalidPath:
        cleaner.delete(entity_id)
        raise GrantError('No such credential.') from None
    except hvac.exceptions.Forbidden:
        cleaner.delete(entity_id)
        raise GrantError('OpenBao refused the read.') from None
    stored = read['data']['data']
    version = read['data']['metadata']['version']
    redeemed = Redeemed(stored, version, path, token if keep_for_writes else None, entity_id)
    if not keep_for_writes:
        redeemed.done()
    return redeemed
