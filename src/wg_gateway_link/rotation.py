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


def _try_sign_in(chosen, credential, password, connect):
    """A full sign-in with this password on a fresh device, signed out
    again: True, False (refused or failed), never an exception."""
    try:
        device = connect()
        session = _signs_in(chosen, credential, password, device)
    except Exception:  # noqa: BLE001 -- any failure is "does not sign in"
        return False
    try:
        _sign_out(session, device)
    except Exception:  # noqa: BLE001
        pass
    return True


def rotate(credential, connect, scheme, port, started=None):
    """Rotate the credential's password on the device `connect()` reaches
    (a fresh recipes.Device each call). A result for the audit event and the
    caller: {result, version, detail}; RotationError when nothing changed for
    a reason the caller can fix. `started(old_version, new_version)` is
    called once the next version is stored, before the device is touched."""
    try:
        chosen = recipes.choose(credential, scheme, port)
        if chosen is None or 'rotate' not in chosen.recipe:
            raise RotationError("The device's recipe has no rotate steps.")
        if 'check' not in chosen.recipe:
            raise RotationError('A recipe that rotates needs a check: it is the proof.')
        vault = credential.vault
        if vault is None:
            raise RotationError('A rotation needs a rotation grant: the new secret is kept in OpenBao.')
        old = credential.secret
        new = new_password(chosen.recipe['rotate'].get('password'))
        stored = dict(vault.stored)
        # The first device before anything is written: a gateway this
        # service can't reach (no console CA, say) changes nothing.
        device = connect()
        try:
            version = vault.write({**stored, 'secret': new}, cas=vault.version)
        except Exception as e:  # noqa: BLE001 -- a stale version, OpenBao away
            raise RotationError(f'The next version was not stored ({type(e).__name__}); '
                                'nothing was changed.') from None
        if started is not None:
            started(vault.version, version)
        try:
            return _after_write(chosen, credential, vault, stored, old, new, version, device,
                                connect)
        except Exception as e:  # noqa: BLE001 -- whatever broke, find which password works
            log.warning('rotation failed after the write: %s', type(e).__name__)
            return _settle(chosen, credential, vault, stored, old, new, version, connect,
                           f'the rotation broke off ({type(e).__name__})')
    finally:
        credential.drop()


def _rollback(vault, stored, version, why):
    try:
        back = vault.write(stored, cas=version)
    except Exception as e:  # noqa: BLE001
        log.warning('rotation rollback failed: %s', type(e).__name__)
        return {'result': 'error', 'version': version,
                'detail': f'{why}; the device has the old password, and writing it back '
                          f'failed ({type(e).__name__}): version {vault.version} holds it'}
    return {'result': 'refused', 'version': back, 'detail': f'{why}; nothing was changed'}


def _settle(chosen, credential, vault, stored, old, new, version, connect, why):
    """Which password the device takes now decides what OpenBao keeps.
    `why` is None after rotate steps that succeeded."""
    said = why or 'the change was made'
    if _try_sign_in(chosen, credential, new, connect):
        if _try_sign_in(chosen, credential, old, connect):
            return {'result': 'error', 'version': version,
                    'detail': f'{said}; both passwords sign in, so nothing proves the change: '
                              f'version {version} (new) is kept'}
        return {'result': 'ok', 'version': version,
                'detail': 'rotated' if why is None else f'rotated, though {why}'}
    if _try_sign_in(chosen, credential, old, connect):
        return _rollback(vault, stored, version, why or 'the new password did not sign in')
    return {'result': 'error', 'version': version,
            'detail': f'{said}; neither password signs in now: versions {vault.version} (old) '
                      f'and {version} (new) are both kept'}


def _after_write(chosen, credential, vault, stored, old, new, version, device, connect):
    try:
        session = _signs_in(chosen, credential, old, device)
    except LoginRefused as e:
        return _rollback(vault, stored, version, f'the device refused the current password ({e})')
    except (RecipeError, requests.RequestException) as e:
        return _rollback(vault, stored, version, f'signing in failed ({type(e).__name__})')
    changed = True
    try:
        creds, secrets = recipes._creds(chosen, credential)
        creds['new_password'] = new
        secrets.names.add('new_password')
        secrets.add(new)
        recipes._run_steps(chosen.recipe['rotate']['steps'], device, creds, secrets, session['var'],
                           'rotate: step')
    except (LoginRefused, RecipeError, requests.RequestException) as e:
        changed = type(e).__name__
    try:
        _sign_out(session, device)
    except Exception:  # noqa: BLE001
        pass
    if changed is True:
        # Proof: a fresh sign-in with the new one, and the old one refused.
        return _settle(chosen, credential, vault, stored, old, new, version, connect, None)
    return _settle(chosen, credential, vault, stored, old, new, version, connect,
                   f'the rotate steps failed ({changed})')
