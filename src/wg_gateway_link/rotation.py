"""Rotating a device's password: a new secret on the device and in OpenBao,
or neither.

A rotation grant (`use: rotate`) redeems the stored credential with a token
that may write its next version (three uses: the read, the write, a
rollback). The order is the one that never loses the password:

  1. the next version, the new secret, is written with check-and-set on the
     version read: a concurrent rotation fails here, before the device;
  2. signed in with the old password, the recipe's `rotate` steps set the new
     one on the device;
  3. a fresh sign-in with the new password, and the recipe's `check`, prove
     it.

When step 2 fails and the old password still signs in, the old secret is
written back (the rollback). When neither password signs in, both versions
stay in OpenBao's history and the result says so: a person must look.
"""

import logging
import secrets as _random
import string

import requests

from . import recipes
from .recipes import LoginRefused, RecipeError

log = logging.getLogger(__name__)

_SYMBOLS = '!#%+-.:=@^_~'


class RotationError(Exception):
    """Nothing was changed: the caller's or the recipe's to fix."""


def new_password(policy):
    """A password of `length` (24) from letters and digits, and with
    `symbols` some of _SYMBOLS: at least one of each class."""
    length = (policy or {}).get('length', 24)
    classes = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if (policy or {}).get('symbols'):
        classes.append(_SYMBOLS)
    alphabet = ''.join(classes)
    while True:
        out = ''.join(_random.choice(alphabet) for _ in range(length))
        if all(any(c in cls for c in out) for cls in classes):
            return out


class _As:
    """The credential as a recipe run sees it, with another password."""

    def __init__(self, credential, password):
        self.kind = credential.kind
        self.username = credential.username
        self.secret = password
        self.recipe = credential.recipe
        self.recipe_document = credential.recipe_document
        self.form = credential.form


def _signs_in(chosen, credential, password, device):
    """A full sign-in with this password, check included: the session's
    cookies and var, or LoginRefused."""
    creds, secrets = recipes._creds(chosen, _As(credential, password))
    device.deadline = recipes.time.monotonic() + recipes.LOGIN_SECONDS
    cookies, headers, var = recipes._run_form(chosen, device, creds, secrets)
    probe = chosen.recipe.get('check')
    if probe is not None:
        sent = recipes.session_headers({'cookies': cookies, 'headers': headers}, probe['path'])
        response, _, _ = device.request(probe.get('method', 'GET'), probe['path'], headers=sent)
        if not recipes._status_ok(probe.get('status'), response.status_code):
            raise LoginRefused(f'check: status {response.status_code}')
    return {'cookies': cookies, 'headers': headers, 'var': var,
            'logout': chosen.recipe.get('logout')}


def _sign_out(session, device):
    if session and session.get('logout'):
        recipes.sign_out(session, device)


def rotate(credential, connect, scheme, port):
    """Rotate the credential's password on the device `connect()` reaches
    (a fresh recipes.Device each call). A result for the audit event and the
    caller: {result, version, detail}; RotationError when nothing changed for
    a reason the caller can fix."""
    try:
        chosen = recipes.choose(credential, scheme, port)
        if chosen is None or 'rotate' not in chosen.recipe:
            raise RotationError("The device's recipe has no rotate steps.")
        vault = credential.vault
        if vault is None:
            raise RotationError('A rotation needs a rotation grant: the new secret is kept in OpenBao.')
        old = credential.secret
        new = new_password(chosen.recipe['rotate'].get('password'))
        stored = dict(vault.stored)
        try:
            version = vault.write({**stored, 'secret': new}, cas=vault.version)
        except Exception as e:  # noqa: BLE001 -- a stale version, OpenBao away
            raise RotationError(f'The next version was not stored ({type(e).__name__}); '
                                'nothing was changed.') from None

        def rollback(why):
            try:
                back = vault.write(stored, cas=version)
            except Exception as e:  # noqa: BLE001
                log.warning('rotation rollback failed: %s', type(e).__name__)
                return {'result': 'error', 'version': version,
                        'detail': f'{why}; the device has the old password, and writing it back '
                                  f'failed ({type(e).__name__}): version {vault.version} holds it'}
            return {'result': 'refused', 'version': back, 'detail': f'{why}; nothing was changed'}

        device = connect()
        try:
            session = _signs_in(chosen, credential, old, device)
        except LoginRefused as e:
            return rollback(f'the device refused the current password ({e})')
        except (RecipeError, requests.RequestException) as e:
            return rollback(f'signing in failed ({type(e).__name__})')
        changed = None
        try:
            creds, secrets = recipes._creds(chosen, credential)
            creds['new_password'] = new
            secrets.names.add('new_password')
            secrets.add(new)
            recipes._run_steps(chosen.recipe['rotate']['steps'], device, creds, secrets,
                               session['var'], 'rotate step')
            changed = True
        except (LoginRefused, RecipeError, requests.RequestException) as e:
            changed = type(e).__name__
        _sign_out(session, device)
        # Proof, or what the device has now: a fresh sign-in with the new one.
        proof = connect()
        try:
            proved = _signs_in(chosen, credential, new, proof)
        except (LoginRefused, RecipeError, requests.RequestException):
            proved = None
        if proved is not None:
            _sign_out(proved, proof)
            return {'result': 'ok', 'version': version,
                    'detail': 'rotated' if changed is True else
                              f'rotated, though the rotate steps reported {changed}'}
        retry = connect()
        try:
            still = _signs_in(chosen, credential, old, retry)
        except (LoginRefused, RecipeError, requests.RequestException):
            still = None
        if still is not None:
            _sign_out(still, retry)
            return rollback('the new password did not sign in' if changed is True
                            else f'the rotate steps failed ({changed})')
        return {'result': 'error', 'version': version,
                'detail': f'neither password signs in now: versions {vault.version} (old) and '
                          f'{version} (new) are both kept'}
    finally:
        credential.drop()
