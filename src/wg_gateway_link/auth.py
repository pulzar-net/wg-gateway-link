"""Who may call gateway-link: any OIDC client-credentials token for its audience.

gateway-link holds the route to every gateway and decides nothing itself. A
separate decision service (yours) decides who may do what, then calls this
with a service account's access token. This file checks that the token is one:

  signature   against the issuer's published keys (JWKS), RS256 or ES256 by
              default (OIDC_ALGORITHMS)
  iss         equal to OIDC_ISSUER
  aud         contains OIDC_AUDIENCE
  exp         in the future; iat and nbf honoured when present
  azp         one of OIDC_ALLOWED_CLIENTS, when that is set
  scope/role  OIDC_REQUIRED_SCOPE in `scope`, when set; OIDC_REQUIRED_ROLE in
              Keycloak's resource_access/realm_access, when set

The JWKS address is OIDC_JWKS_URL, or read once from the issuer's discovery
document. Nothing is configured, nothing is accepted: every route but /health
answers 503 until OIDC_ISSUER and OIDC_AUDIENCE are set.

`caller` is a FastAPI dependency on every route but /health; `authorized` is
the same check on a WebSocket's handshake headers, for sockets that report a
refusal on themselves once open.
"""

import json
import logging
import os
import threading
import urllib.request

import jwt
from jwt import PyJWKClient
from starlette.exceptions import HTTPException
from starlette.requests import HTTPConnection

log = logging.getLogger(__name__)

_USER_AGENT = {'User-Agent': os.getenv('OIDC_USER_AGENT', 'wg-gateway-link')}


def _env_list(name):
    return [v.strip() for v in os.getenv(name, '').replace(' ', ',').split(',') if v.strip()]


class Settings:
    def __init__(self):
        self.issuer = os.getenv('OIDC_ISSUER', '').strip()
        self.audience = os.getenv('OIDC_AUDIENCE', '').strip()
        self.jwks_url = os.getenv('OIDC_JWKS_URL', '').strip()
        self.algorithms = _env_list('OIDC_ALGORITHMS') or ['RS256', 'ES256']
        self.clients = set(_env_list('OIDC_ALLOWED_CLIENTS'))
        self.scope = os.getenv('OIDC_REQUIRED_SCOPE', '').strip()
        self.role = os.getenv('OIDC_REQUIRED_ROLE', '').strip()
        # Keycloak puts a client's roles under resource_access.<client>.
        self.role_client = os.getenv('OIDC_ROLE_CLIENT', '').strip()
        self.leeway = int(os.getenv('OIDC_LEEWAY_SECONDS', '30'))
        if 'none' in (a.lower() for a in self.algorithms) or any(
                a.upper().startswith('HS') for a in self.algorithms):
            raise ValueError('OIDC_ALGORITHMS takes asymmetric algorithms only')


settings = Settings()


class NotConfigured(Exception):
    """No issuer or audience: refuse everything rather than guess."""


_jwks = None
_jwks_lock = threading.Lock()


def _discover(issuer):
    url = issuer.rstrip('/') + '/.well-known/openid-configuration'
    request = urllib.request.Request(url, headers=_USER_AGENT)
    with urllib.request.urlopen(request, timeout=10) as answer:  # noqa: S310 -- the configured issuer
        document = json.load(answer)
    if document.get('issuer') != issuer:
        raise NotConfigured(f'the discovery document at {url} names another issuer')
    return document['jwks_uri']


def _keys():
    global _jwks
    with _jwks_lock:
        if _jwks is None:
            try:
                url = settings.jwks_url or _discover(settings.issuer)
            except NotConfigured:
                raise
            except Exception as e:  # noqa: BLE001 -- the issuer away: unavailable, not a 500
                log.warning('OIDC discovery failed: %s', type(e).__name__)
                raise NotConfigured("the issuer's discovery document could not be read") from None
            # The key set is cached (lifespan 300 s) and refetched for an unknown
            # kid; no per-key cache, which would keep a retired key trusted.
            _jwks = PyJWKClient(url, cache_keys=False, cache_jwk_set=True, lifespan=300,
                                headers=_USER_AGENT, timeout=10)
        return _jwks


def _roles(claims):
    def roles_of(block):
        roles = block.get('roles') if isinstance(block, dict) else None
        return {r for r in roles if isinstance(r, str)} if isinstance(roles, list) else set()

    roles = roles_of(claims.get('realm_access'))
    access = claims.get('resource_access')
    access = access if isinstance(access, dict) else {}
    for client in [settings.role_client] if settings.role_client else list(access):
        roles |= roles_of(access.get(client))
    return roles


def verify(token):
    """The token's claims when it may call this service, else None.
    NotConfigured when nothing could be accepted."""
    if not (settings.issuer and settings.audience):
        raise NotConfigured('OIDC_ISSUER and OIDC_AUDIENCE must be set')
    if not token:
        return None
    keys = _keys()
    try:
        key = keys.get_signing_key_from_jwt(token).key
        claims = jwt.decode(
            token, key, algorithms=settings.algorithms, issuer=settings.issuer,
            audience=settings.audience, leeway=settings.leeway,
            options={'require': ['exp', 'iss', 'aud']})
    except jwt.InvalidTokenError as e:
        log.warning('rejected call: %s', e)
        return None
    except Exception as e:  # noqa: BLE001 -- key resolution against a wedged JWKS endpoint
        log.warning('rejected call, key unresolved: %s', type(e).__name__)
        return None

    client = claims.get('azp') or claims.get('client_id')
    if settings.clients and client not in settings.clients:
        log.warning('rejected call from client %s: not allowed', client)
        return None
    if settings.scope and settings.scope not in str(claims.get('scope', '')).split():
        log.warning('rejected call from %s: missing scope %s', client, settings.scope)
        return None
    if settings.role and settings.role not in _roles(claims):
        log.warning('rejected call from %s: missing role %s', client, settings.role)
        return None
    return claims


def _bearer(headers):
    header = headers.get('Authorization', '')
    return header[7:].strip() if header[:7].lower() == 'bearer ' else ''


def caller_of(claims):
    return claims.get('azp') or claims.get('client_id') or claims.get('sub')


def caller(request: HTTPConnection):
    """FastAPI dependency: the calling client's id, or a refusal.

    Synchronous on purpose, so FastAPI runs it in its thread pool: a JWKS
    fetch on a cold cache blocks.
    """
    try:
        claims = verify(_bearer(request.headers))
    except NotConfigured as e:
        raise HTTPException(503, str(e))
    if claims is None:
        raise HTTPException(401, 'Unauthorized')
    request.state.caller = caller_of(claims)
    return request.state.caller


def authorized(headers):
    """The same check on a WebSocket's handshake headers: the caller's id,
    or None."""
    try:
        claims = verify(_bearer(headers))
    except NotConfigured:
        return None
    return caller_of(claims) if claims else None
