"""The write-only credential block a caller sends to sign in to a device.

    {"kind": "basic" | "digest" | "form" | "ssh-password" | "ssh-key" | "telnet",
     "username": "admin",
     "secret": "...",                  # password, or an OpenSSH private key
     "recipe": "vendor/model@1",       # optional: a login recipe by name
     "recipeDocument": {...},          # optional: a declarative recipe inline
     "form": {"path": "/login", "usernameField": "username",
              "passwordField": "password"}}   # optional: plain form login

It arrives with one request, is used for that request, and is dropped. It is
never logged, never echoed, and never written anywhere but, for the HTTP
kinds, the sealed session jar (jar.py), as the least the device needs for the
rest of the session. Nothing answers with any part of it.

Every use is an audit event (audit.py): which kind, for which gateway, for
whom, and whether the device took it.
"""

import io
import re

import paramiko

KINDS = ('basic', 'digest', 'form', 'ssh-password', 'ssh-key', 'telnet')
HTTP_KINDS = ('basic', 'digest', 'form')
SSH_KINDS = ('ssh-password', 'ssh-key')

MAX_USERNAME = 256
MAX_SECRET = 16 * 1024
_RECIPE_REF = re.compile(r'^[a-z0-9][a-z0-9._-]{0,63}(/[a-z0-9][a-z0-9._-]{0,63})?(@[0-9A-Za-z.+-]{1,32})?$')
_FIELD = re.compile(r'^[A-Za-z0-9_.\[\]-]{1,64}$')
_PATH = re.compile(r'^/[A-Za-z0-9._~!$&\'()*+,;=:@/%-]{0,511}$')


class CredentialError(ValueError):
    """A block that cannot be used. The message never quotes the secret."""


class Credential:
    """One credential, for one use. repr() and str() never show the secret."""

    __slots__ = ('kind', 'username', '_secret', 'recipe', 'recipe_document', 'form', 'context',
                 'report')

    def __init__(self, kind, username, secret, recipe=None, recipe_document=None, form=None,
                 context=None):
        self.kind = kind
        self.username = username
        self._secret = secret
        self.recipe = recipe
        self.recipe_document = recipe_document
        self.form = form or {}
        # The caller's audit context ({actor, reason, ...}), echoed into events.
        self.context = context or {}
        # Set by whoever uses it: report(result, **detail) emits the audit event.
        self.report = lambda result, **detail: None

    @property
    def secret(self):
        if self._secret is None:
            raise CredentialError('This credential was already used.')
        return self._secret

    def drop(self):
        """Forget the secret. Python cannot wipe a str; this drops the last
        reference this object holds."""
        self._secret = None

    def __repr__(self):
        return f'Credential(kind={self.kind!r}, username={self.username!r}, secret=<hidden>)'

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


def parse(block, allowed=KINDS, context=None):
    """A Credential from a request's block, or CredentialError. None when the
    block is absent."""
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
    if not isinstance(username, str) or len(username) > MAX_USERNAME or '\x00' in username \
            or '\r' in username or '\n' in username:
        raise CredentialError('The credential has no usable username.')
    secret = block.get('secret')
    if not isinstance(secret, str) or not secret or len(secret) > MAX_SECRET or '\x00' in secret:
        raise CredentialError('The credential has no usable secret.')
    if kind in ('basic', 'digest') and ':' in username:
        raise CredentialError('An HTTP username cannot contain a colon.')
    if kind in ('telnet', 'ssh-password') and ('\r' in secret or '\n' in secret):
        raise CredentialError('A password cannot contain a line break.')

    recipe = block.get('recipe')
    if recipe is not None and (not isinstance(recipe, str) or not _RECIPE_REF.fullmatch(recipe)):
        raise CredentialError('A recipe is named like vendor/model@1.')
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
                      form=clean, context=_context(context))
