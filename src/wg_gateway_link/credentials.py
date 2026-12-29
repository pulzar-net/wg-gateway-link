"""The write-only credential block a caller sends to sign in to a device.

    {"kind": "basic" | "digest" | "form" | "web" | "ssh-password" | "ssh-key" | "telnet",
     "username": "admin",              # optional: the stored one, else this
     "grant": "<JWT>",                 # the product's grant: OpenBao holds the secret
     "recipe": "vendor/model@1",       # optional: an installed integration's recipes
                                       #   (vendor/model@1#id names one)
     "recipeDocument": {...},          # optional: one recipe inline (form, http, inject, telnet)
     "form": {"path": "/login", "usernameField": "username",
              "passwordField": "password"}}   # optional: plain form login

The secret itself is in OpenBao (openbao.py): the grant is checked when the
block arrives (device, life, ids, replay) and redeemed when the secret is
first needed, on the thread that uses it. With CREDENTIAL_INLINE_SECRETS=1 a
block may carry `secret` itself instead, for deployments without OpenBao.

The secret is used for one request and dropped. It is never logged, never
echoed, and never written anywhere but, for the HTTP kinds, the sealed session
jar (jar.py), as the least the device needs for the rest of the session.

Every use is an audit event (audit.py): which kind, for which gateway, for
whom (the grant's person, tenant, credential and jti), and whether the device
took it.
"""

import io
import os
import re

import paramiko

from . import openbao

KINDS = ('basic', 'digest', 'form', 'web', 'ssh-password', 'ssh-key', 'telnet')
HTTP_KINDS = ('basic', 'digest', 'form', 'web')
SSH_KINDS = ('ssh-password', 'ssh-key')

MAX_USERNAME = 256
MAX_SECRET = 16 * 1024
_RECIPE_REF = re.compile(r'^[a-z0-9][a-z0-9._-]{0,63}(/[a-z0-9][a-z0-9._-]{0,63})?(@[0-9A-Za-z.+-]{1,32})?'
                         r'(#[a-z_][a-z0-9_-]{0,63})?$')
_FIELD = re.compile(r'^[A-Za-z0-9_.\[\]-]{1,64}$')
_PATH = re.compile(r'^/[A-Za-z0-9._~!$&\'()*+,;=:@/%-]{0,511}$')
INLINE = os.getenv('CREDENTIAL_INLINE_SECRETS', '0') == '1'

# once(key, ttl) -> True the first time a key is claimed: the replay guard,
# set by the app to the session store's (shared across replicas with Redis).
once = None


class CredentialError(ValueError):
    """A block that cannot be used. The message never quotes the secret."""


class Credential:
    """One credential, for one use. repr() and str() never show the secret.

    From a grant, the secret, the stored username and recipe arrive at the
    first read of `secret`, `username` or `recipe`: the redemption.
    """

    __slots__ = ('kind', '_username', '_secret', '_recipe', 'recipe_document', 'form', 'context',
                 'report', '_grant', 'grant_claims', 'use', '_vault')

    def __init__(self, kind, username, secret, recipe=None, recipe_document=None, form=None,
                 context=None, grant=None, grant_claims=None, use=None):
        self.kind = kind
        self._username = username
        self._secret = secret
        self._recipe = recipe
        self.recipe_document = recipe_document
        self.form = form or {}
        # The caller's audit context ({actor, reason, ...}), echoed into events.
        self.context = context or {}
        # Set by whoever uses it: report(result, **detail) emits the audit event.
        self.report = lambda result, **detail: None
        self._grant = grant
        self.grant_claims = grant_claims or {}
        self.use = use
        # A rotation's redemption: the stored version, and the token that
        # may write the next one (openbao.Redeemed).
        self._vault = None

    def _redeem(self):
        grant, self._grant = self._grant, None
        try:
            redeemed = openbao.redeem(grant, self.grant_claims,
                                      keep_for_writes=self.use == 'rotate')
        except openbao.GrantError as e:
            raise CredentialError(str(e)) from None
        except Exception as e:  # noqa: BLE001 -- OpenBao away or answering oddly
            raise CredentialError(f'The credential could not be fetched ({type(e).__name__}).') from None
        try:
            stored = redeemed.stored if isinstance(redeemed.stored, dict) else {}
            if stored.get('kind') != self.kind:
                raise CredentialError(f"The stored credential is not a {self.kind} one.")
            secret = stored.get('secret')
            _check_secret(self.kind, secret)
            if stored.get('username') is not None:
                _check_username(self.kind, stored['username'])
                self._username = stored['username']
            if self._username is None:
                raise CredentialError('The credential has no usable username.')
            if self._recipe is None and self.recipe_document is None and stored.get('recipe'):
                recipe = stored['recipe']
                if isinstance(recipe, dict):
                    self.recipe_document = recipe
                elif isinstance(recipe, str) and _RECIPE_REF.fullmatch(recipe):
                    self._recipe = recipe
        except CredentialError:
            if self.use == 'rotate':
                redeemed.done()
            raise
        self._secret = secret
        if self.use == 'rotate':
            self._vault = redeemed

    @property
    def vault(self):
        """For a rotation grant: the openbao.Redeemed that writes the next
        version. None otherwise."""
        self._ready()
        return self._vault

    def _ready(self):
        if self._grant is not None:
            self._redeem()

    @property
    def secret(self):
        self._ready()
        if self._secret is None:
            raise CredentialError('This credential was already used.')
        return self._secret

    @property
    def username(self):
        self._ready()
        return self._username

    @property
    def recipe(self):
        self._ready()
        return self._recipe

    def audit_fields(self):
        """What its audit events say of it, without redeeming it."""
        fields = openbao.describe(self.grant_claims) if self.grant_claims else {}
        fields['recipe'] = self._recipe or ('inline' if self.recipe_document else None)
        return fields

    def drop(self):
        """Forget the secret, and an unredeemed grant. Python cannot wipe a
        str; this drops the last reference this object holds."""
        self._secret = None
        self._grant = None
        if self._vault is not None:
            vault, self._vault = self._vault, None
            vault.done()

    def __repr__(self):
        return f'Credential(kind={self.kind!r}, username={self._username!r}, secret=<hidden>)'

    __str__ = __repr__

    def private_key(self):
        """The ssh-key secret as a paramiko key, of whichever type it is."""
        text = self.secret
        for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
            try:
                return cls.from_private_key(io.StringIO(text))
            except (paramiko.SSHException, ValueError, IndexError, TypeError):
                continue
        raise CredentialError('The ssh-key secret is not an unencrypted OpenSSH private key.')


def _check_username(kind, username):
    if not isinstance(username, str) or len(username) > MAX_USERNAME or '\x00' in username \
            or '\r' in username or '\n' in username:
        raise CredentialError('The credential has no usable username.')
    if kind in ('basic', 'digest') and ':' in username:
        raise CredentialError('An HTTP username cannot contain a colon.')


def _check_secret(kind, secret):
    if not isinstance(secret, str) or not secret or len(secret) > MAX_SECRET or '\x00' in secret:
        raise CredentialError('The credential has no usable secret.')
    if kind in ('telnet', 'ssh-password') and ('\r' in secret or '\n' in secret):
        raise CredentialError('A password cannot contain a line break.')


def use_of(kind):
    """The grant `use` a credential kind is redeemed for."""
    return 'web' if kind in HTTP_KINDS else 'shell'


def _context(value):
    """The caller's audit context: a flat object of short strings, or nothing."""
    if not isinstance(value, dict):
        return {}
    out = {}
    for key, item in list(value.items())[:16]:
        if isinstance(key, str) and re.fullmatch(r'[A-Za-z][A-Za-z0-9_]{0,31}', key) and isinstance(
                item, (str, int, bool)):
            out[key] = item if not isinstance(item, str) else item[:256]
    return out


parse_context = _context


def parse(block, allowed=KINDS, context=None, *, gateway_id=None, label=None, use=None,
          lan=False):
    """A Credential from a request's block, or CredentialError. None when the
    block is absent. A grant is checked here and claimed once; it is
    redeemed when the secret is first read."""
    if block is None:
        return None
    if not isinstance(block, dict):
        raise CredentialError('The credential block is not an object.')
    kind = block.get('kind')
    if kind not in KINDS:
        raise CredentialError(f'A credential is one of {", ".join(KINDS)}.')
    if kind not in allowed:
        raise CredentialError(f'A {kind} credential does not apply here.')
    username = block.get('username')
    if username is None and kind == 'ssh-key':
        username = ''
    if username is not None:
        _check_username(kind, username)

    grant, claims, secret = block.get('grant'), None, None
    if grant is not None and 'secret' in block:
        raise CredentialError('Send a grant or a secret, not both.')
    use = use or use_of(kind)
    if grant is not None:
        if lan and not label:
            raise CredentialError("A grant for a device behind the gateway needs the device's label.")
        if not openbao.enabled():
            raise CredentialError('This service redeems no grants (OPENBAO_ADDR).')
        try:
            claims = openbao.claims_of(grant)
            openbao.check(claims, gateway_id=gateway_id, use=use, label=label)
        except openbao.GrantError as e:
            raise CredentialError(str(e)) from None
        if once is None or not once(f"grant:{claims['iss']}:{claims['jti']}",
                                    openbao.MAX_LIFE + 2 * openbao.LEEWAY):
            raise CredentialError('This grant was already used.')
    elif INLINE:
        secret = block.get('secret')
        _check_secret(kind, secret)
        if username is None:
            raise CredentialError('The credential has no usable username.')
    else:
        raise CredentialError('The credential block carries a grant.')

    recipe = block.get('recipe')
    if recipe is not None and (not isinstance(recipe, str) or not _RECIPE_REF.fullmatch(recipe)):
        raise CredentialError('A recipe is named like vendor/model@1, or vendor/model@1#id.')
    document = block.get('recipeDocument')
    if document is not None and not isinstance(document, dict):
        raise CredentialError('recipeDocument is a recipe object.')
    if recipe and document:
        raise CredentialError('Name a recipe or send one, not both.')

    form = block.get('form') or {}
    if not isinstance(form, dict):
        raise CredentialError('form is an object.')
    clean = {}
    if form:
        path = form.get('path', '/login')
        if not isinstance(path, str) or not _PATH.match(path) or '?' in path or '..' in path:
            raise CredentialError('form.path is a path on the device.')
        clean['path'] = path
        for key, default in (('usernameField', 'username'), ('passwordField', 'password')):
            name = form.get(key, default)
            if not isinstance(name, str) or not _FIELD.match(name):
                raise CredentialError(f'form.{key} is a field name.')
            clean[key] = name
    return Credential(kind, username, secret, recipe=recipe, recipe_document=document,
                      form=clean, context=_context(context), grant=grant, grant_claims=claims,
                      use=use)
