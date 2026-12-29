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
from . import openbao
from .recipes import DeviceFailed, LoginRefused, RecipeError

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
    cookies and var, or LoginRefused (DeviceFailed for a 5xx)."""
    creds, secrets = recipes._creds(chosen, _As(credential, password))
    device.deadline = recipes.time.monotonic() + recipes.LOGIN_SECONDS
    cookies, headers, var = recipes._run_form(chosen, device, creds, secrets)
    probe = chosen.recipe.get('check')
    if probe is not None:
        sent = recipes.session_headers({'cookies': cookies, 'headers': headers}, probe['path'])
        response, _, _ = device.request(probe.get('method', 'GET'), probe['path'], headers=sent)
        if response.status_code >= 500:
            raise recipes._not_taken('check', response.status_code)
        if not recipes._status_ok(probe.get('status'), response.status_code):
            raise LoginRefused(f'check: status {response.status_code}')
    return {'cookies': cookies, 'headers': headers, 'var': var,
            'logout': chosen.recipe.get('logout')}


def _sign_out(session, device):
    if session and session.get('logout'):
        recipes.sign_out(session, device)


def _try_sign_in(chosen, credential, password, connect):
    """A full sign-in with this password on a fresh device, signed out
    again: 'ok', 'refused', or 'unreachable' (no answer, or a 5xx, so it
    says nothing of the password); never an exception."""
    try:
        device = connect()
        session = _signs_in(chosen, credential, password, device)
    except DeviceFailed:
        return 'unreachable'
    except LoginRefused:
        return 'refused'
    except Exception:  # noqa: BLE001 -- no connection, no CA, no answer
        return 'unreachable'
    try:
        _sign_out(session, device)
    except Exception:  # noqa: BLE001
        pass
    return 'ok'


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
        except openbao.StaleVersion:
            raise RotationError('Another rotation stored a newer version first; nothing was '
                                'changed.') from None
        except Exception as e:  # noqa: BLE001 -- OpenBao away, or its answer lost
            lost = _lost_write(vault, stored, e)
            if isinstance(lost, RotationError):
                raise lost from None
            return {'result': 'error', 'version': vault.version + 1, 'detail': lost.detail}
        try:
            if started is not None:
                started(vault.version, version)
        except Exception as e:  # noqa: BLE001 -- nothing touched yet: undo the write
            log.warning('rotation start not recorded: %s', type(e).__name__)
            return _rollback(vault, stored, version,
                             f'the rotation could not be recorded ({type(e).__name__})')
        try:
            return _after_write(chosen, credential, vault, stored, old, new, version, device,
                                connect)
        except Exception as e:  # noqa: BLE001 -- whatever broke, find which password works
            log.warning('rotation failed after the write: %s', type(e).__name__)
            return _settle(chosen, credential, vault, stored, old, new, version, connect,
                           f'the rotation broke off ({type(e).__name__})')
    finally:
        credential.drop()


class LostWrite(Exception):
    """The next version may be stored, holding a password the device never
    got, and writing the old one back failed too."""

    def __init__(self, detail):
        super().__init__(detail)
        self.detail = detail


def _lost_write(vault, stored, error):
    """The first write failed without a check-and-set refusal: it may have
    landed with its answer lost. The old secret is written back on top of it,
    which a write that never landed refuses (check-and-set) and harms nothing."""
    try:
        vault.write(stored, cas=vault.version + 1)
    except openbao.StaleVersion:
        pass        # the first write never landed
    except Exception as e:  # noqa: BLE001
        return LostWrite(f'storing the next version failed ({type(error).__name__}) and so did '
                         f'writing the old one back ({type(e).__name__}): version '
                         f'{vault.version + 1} may hold a password the device never got; '
                         f'version {vault.version} holds the one it has')
    return RotationError(f'The next version was not stored ({type(error).__name__}); '
                         'nothing was changed.')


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
    with_new = _try_sign_in(chosen, credential, new, connect)
    if with_new == 'ok':
        with_old = _try_sign_in(chosen, credential, old, connect)
        if with_old == 'ok':
            return {'result': 'error', 'version': version,
                    'detail': f'{said}; both passwords sign in, so nothing proves the change: '
                              f'version {version} (new) is kept'}
        if with_old == 'unreachable':
            return {'result': 'error', 'version': version,
                    'detail': f'{said}; the new password signs in, but the device stopped '
                              f'answering before the old one could be tried: version {version} '
                              '(new) is kept'}
        return {'result': 'ok', 'version': version,
                'detail': 'rotated' if why is None else f'rotated, though {why}'}
    with_old = _try_sign_in(chosen, credential, old, connect)
    if with_old == 'ok':
        return _rollback(vault, stored, version, why or 'the new password did not sign in')
    if 'unreachable' in (with_new, with_old):
        return {'result': 'error', 'version': version,
                'detail': f'{said}; the device could not be reached to tell which password it '
                          f'takes (new: {with_new}, old: {with_old}): versions {vault.version} '
                          f'(old) and {version} (new) are both kept'}
    return {'result': 'error', 'version': version,
            'detail': f'{said}; the device refuses both passwords now: versions {vault.version} '
                      f'(old) and {version} (new) are both kept'}


def _after_write(chosen, credential, vault, stored, old, new, version, device, connect):
    try:
        session = _signs_in(chosen, credential, old, device)
    except DeviceFailed as e:
        return _rollback(vault, stored, version, f'the device failed while signing in ({e})')
    except LoginRefused as e:
        return _rollback(vault, stored, version, f'the device refused the current password ({e})')
    except Exception as e:  # noqa: BLE001 -- no rotate step has run: the old one stands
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
