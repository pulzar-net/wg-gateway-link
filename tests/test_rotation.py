"""Rotating a device's password, against a small device served on 127.0.0.1
and OpenBao stood in for (openbao_live.py has the real one's check-and-set):

  - the new password is stored first, set on the device, and proved by a
    fresh sign-in; it is in no answer, log line or audit event;
  - a stale version is refused before the device is touched;
  - a device that refuses the change keeps the old password, and so does
    OpenBao (written back);
  - a device that changes it but answers badly is still proved and kept;
  - a current password the device refuses changes nothing;
  - without a rotation grant, rotate steps or a check, nothing happens;
  - a gateway unreachable before the write changes nothing;
  - an unexpected error after the write still ends on the password that works;
  - a device that takes any password is not "proved": the result says so;
  - credential.rotate.start names both versions before the device is touched;
  - a write whose answer is lost, or a start event that can't be written,
    leaves the old password current;
  - an error in the first sign-in rolls back even with the device then gone;
  - a device that stops answering is said to be unreachable, not refusing;
  - and so is one that answers the old password with a 5xx.

    python tests/test_rotation.py
"""

import json
import logging
import os
import secrets
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

os.environ['OPENBAO_ADDR'] = 'http://openbao.invalid:8200'
os.environ['GRANT_AUDIENCE'] = 'wg-gateway-link'
os.environ['GRANT_ISSUERS'] = 'https://product.example'

import jwt  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from wg_gateway_link import app as gwlink  # noqa: E402
from wg_gateway_link import audit, device_http, openbao, recipes  # noqa: E402
from wg_gateway_link.auth import caller  # noqa: E402

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
DEVICE = {'password': 'old-pass-1234', 'mode': 'ok', 'sessions': set(), 'logouts': 0}
KV = {}
# What the next writes do: 'lost' stores and raises, 'away' raises unstored.
FAULTS = []


class Device(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status, body=b'', headers=()):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _sid(self):
        for part in (self.headers.get('Cookie') or '').split(';'):
            name, _, value = part.strip().partition('=')
            if name == 'SID' and value in DEVICE['sessions']:
                return value
        return None

    def do_GET(self):
        if self.path == '/whoami':
            return self._send(200 if self._sid() else 401)
        return self._send(404)

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get('Content-Length') or 0)).decode())
        if self.path == '/login':
            if (DEVICE['mode'] == 'old-breaks' and form.get('pass') == ['old-pass-1234']
                    and DEVICE['password'] != 'old-pass-1234'):
                return self._send(503, b'busy')
            if form.get('user') == ['admin'] and (DEVICE['mode'] == 'any'
                                                  or form.get('pass') == [DEVICE['password']]):
                sid = secrets.token_hex(8)
                DEVICE['sessions'].add(sid)
                return self._send(302, headers=[('Location', '/'), ('Set-Cookie', f'SID={sid}; Path=/')])
            return self._send(200, b'Wrong password')
        if self.path == '/admin/password' and self._sid():
            if DEVICE['mode'] == 'refuse':
                return self._send(500, b'cannot')
            DEVICE['password'] = form['new'][0]
            return self._send(500 if DEVICE['mode'] == 'changed-badly' else 200, b'ok')
        if self.path == '/logout' and self._sid():
            DEVICE['sessions'].discard(self._sid())
            DEVICE['logouts'] += 1
            return self._send(204)
        return self._send(404)


server = ThreadingHTTPServer(('127.0.0.1', 0), Device)
threading.Thread(target=server.serve_forever, daemon=True).start()
PORT = server.server_address[1]

FORM = {'content-type': 'application/x-www-form-urlencoded'}
RECIPE = {'id': 'web', 'credentials': ['username', 'password'],
          'form': {'steps': [{'method': 'POST', 'path': '/login', 'headers': FORM,
                              'body': 'user={{urlenc:credential.username}}&pass={{urlenc:credential.password}}',
                              'expect': {'status': [302], 'cookie': 'SID'}}]},
          'check': {'path': '/whoami', 'status': [200]},
          'logout': {'method': 'POST', 'path': '/logout'},
          'rotate': {'steps': [{'method': 'POST', 'path': '/admin/password', 'headers': FORM,
                                'body': 'new={{urlenc:credential.new_password}}',
                                'expect': {'status': [200]}}],
                     'password': {'length': 20}}}


class Vault(openbao.Redeemed):
    """A KV v2 path's versions, with check-and-set."""

    def write(self, data, cas):
        versions = KV[self.path]
        fault = FAULTS.pop(0) if FAULTS else None
        if fault == 'away':
            raise ConnectionError('OpenBao away')
        if cas != len(versions):
            raise openbao.StaleVersion('check-and-set: not the current version')
        versions.append(dict(data))
        if fault == 'lost':
            raise TimeoutError('the answer was lost')
        return len(versions)

    def done(self):
        self._token = None


def fake_redeem(grant, claims, keep_for_writes=False):
    path = f"{claims['tenant']}/{claims['credential']}"
    versions = KV[path]
    return Vault(dict(versions[-1]), len(versions), path, token='t' if keep_for_writes else None)


openbao.redeem = fake_redeem
gwlink.app.dependency_overrides[caller] = lambda: 'test-caller'
gwlink.check_reachable = lambda host: host
client = TestClient(gwlink.app, raise_server_exceptions=False)
audit.sink = []
lines = []


class Lines(logging.Handler):
    def emit(self, record):
        lines.append(record.getMessage() + json.dumps(record.__dict__, default=str))


logging.getLogger().addHandler(Lines(logging.DEBUG))


def grant(**overrides):
    now = int(time.time())
    claims = {'iss': 'https://product.example', 'aud': 'wg-gateway-link', 'sub': 'person-7',
              'iat': now, 'exp': now + 90, 'jti': uuid.uuid4().hex, 'tenant': 'org-17',
              'credential': 'hub-admin', 'device': 'g1', 'sid': 's-1', 'use': 'rotate', **overrides}
    return jwt.encode(claims, KEY, algorithm='RS256')


def rotate(recipe=RECIPE, **block):
    credential = {'kind': 'form', 'grant': grant(), 'recipeDocument': recipe, **block}
    return client.post('/gateways/g1/credentials/rotate',
                       json={'mgmtHost': '127.0.0.1', 'mgmtUiPort': PORT, 'mgmtUiScheme': 'http',
                             'model': 'openwrt', 'credential': credential,
                             'audit': {'ticket': 'T-9'}})


def reset(mode='ok'):
    DEVICE.update(password='old-pass-1234', mode=mode, sessions=set(), logouts=0)
    KV['org-17/hub-admin'] = [{'kind': 'form', 'secret': 'old-pass-1234', 'username': 'admin'}]


def check(name, ok, detail=''):
    if not ok:
        raise AssertionError(f'{name}: {detail}')
    print(f'  ok    {name}')


def refused_recipe(recipe, message, declared=('username', 'password')):
    try:
        recipes.check(recipe, set(declared) if declared is not None else None)
    except recipes.RecipeError as e:
        assert message in str(e), (message, str(e))
        return
    raise AssertionError(f'accepted: {message}')


def check_validation():
    step = lambda **extra: {'method': 'POST', 'path': '/admin/password', 'headers': FORM,  # noqa: E731
                            'body': 'new={{urlenc:credential.new_password}}', **extra}
    refused_recipe({**RECIPE, 'rotate': {'steps': [step(body='t={{var.nope}}')]}},
                   'rotate: step 0: body uses var nope, which no step before it captures')
    refused_recipe({**RECIPE, 'rotate': {'steps': [step(path='/{{var.later}}'),
                                                   step(capture={'later': {'from': 'header', 'name': 'x'}})]}},
                   'rotate: step 0: path uses var later, which no step before it captures')
    recipes.check({**RECIPE, 'rotate': {'steps': [step(capture={'t': {'from': 'header', 'name': 'x'}}),
                                                  step(headers={'x-t': '{{var.t}}'})]}},
                  {'username', 'password'})
    refused_recipe({**RECIPE, 'logout': {'method': 'POST', 'path': '/logout', 'headers': {'x': '{{var.nope}}'}}},
                   'logout: a header uses var nope, which no form step captures')
    wasm = {'id': 'mod', 'credentials': ['username', 'password'], 'wasm': {},
            'logout': {'method': 'POST', 'path': '/{{var.sid}}'}}
    refused_recipe(wasm, 'logout: path uses var sid, which no form step captures')
    refused_recipe({**RECIPE, 'credentials': ['username', 'password', 'new_password']},
                   "new_password is the platform's to make", declared=None)
    try:
        recipes.check_manifest({'schema': 1, 'id': 'x', 'version': '1', 'name': 'x', 'vendor': 'x',
                                'runs': {}, 'login': [RECIPE], 'credentials': {
                                    'type': 'object', 'properties': {'username': {}, 'password': {},
                                                                     'new_password': {}}}})
        raise AssertionError('a manifest declared new_password')
    except recipes.RecipeError as e:
        assert str(e) == "credentials declares new_password, which is the platform's to make", str(e)
    print('  ok    rotate and logout use only captured vars; new_password is never declared')


def main():
    print('rotation')
    check_validation()
    reset()
    answer = rotate()
    versions = KV['org-17/hub-admin']
    check('a rotation is stored, set and proved', answer.status_code == 200 and answer.json()['rotated'],
          answer.text)
    new = versions[-1]['secret']
    check('...the next version holds the new password', len(versions) == 2 and new == DEVICE['password']
          and new != 'old-pass-1234' and len(new) == 20, versions)
    check('...and both sign-ins were signed out', DEVICE['logouts'] == 2 and not DEVICE['sessions'],
          DEVICE)
    said = answer.text + json.dumps(audit.sink) + '\n'.join(lines)
    check('...the new password is in no answer, event or log line', new not in said)
    events = [e for e in audit.sink if e['event'] == 'credential.rotate']
    check('...and the rotation is audited with its person and version',
          events and events[-1]['person'] == 'person-7' and events[-1]['version'] == 2
          and events[-1]['context'] == {'ticket': 'T-9'}, events)

    reset()
    KV['org-17/hub-admin'].append(dict(KV['org-17/hub-admin'][0]))

    def racing(grant_, claims, keep_for_writes=False):
        made = fake_redeem(grant_, claims, keep_for_writes)
        made.version -= 1      # read before another rotation wrote
        return made

    openbao.redeem = racing
    answer = rotate()
    openbao.redeem = fake_redeem
    check('a stale version is refused before the device', answer.status_code == 422
          and DEVICE['password'] == 'old-pass-1234' and not DEVICE['sessions'], answer.text)

    reset('refuse')
    answer = rotate()
    versions = KV['org-17/hub-admin']
    check('a device that refuses keeps the old password', answer.status_code == 409
          and DEVICE['password'] == 'old-pass-1234', answer.text)
    check('...and so does OpenBao, written back', versions[-1]['secret'] == 'old-pass-1234'
          and len(versions) == 3, versions)

    reset('changed-badly')
    answer = rotate()
    check('a device that changes it but answers badly is proved and kept',
          answer.status_code == 200 and KV['org-17/hub-admin'][-1]['secret'] == DEVICE['password']
          != 'old-pass-1234', answer.text)

    reset()
    DEVICE['password'] = 'something-else'
    answer = rotate()
    check('a current password the device refuses changes nothing', answer.status_code == 409
          and KV['org-17/hub-admin'][-1]['secret'] == 'old-pass-1234'
          and DEVICE['password'] == 'something-else', answer.text)

    reset()
    plain = {k: v for k, v in RECIPE.items() if k != 'rotate'}
    check('no rotate steps: nothing happens', rotate(plain).status_code == 422
          and len(KV['org-17/hub-admin']) == 1)
    inline = client.post('/gateways/g1/credentials/rotate', json={
        'mgmtHost': '127.0.0.1', 'mgmtUiPort': PORT, 'mgmtUiScheme': 'http', 'model': 'openwrt',
        'credential': {'kind': 'form', 'username': 'admin', 'secret': 'old-pass-1234',
                       'recipeDocument': RECIPE}})
    check('...nor without a rotation grant', inline.status_code == 422
          and DEVICE['password'] == 'old-pass-1234', inline.text)
    web = client.post('/gateways/g1/credentials/rotate', json={
        'mgmtHost': '127.0.0.1', 'mgmtUiPort': PORT, 'mgmtUiScheme': 'http', 'model': 'openwrt',
        'credential': {'kind': 'form', 'grant': grant(use='web'), 'recipeDocument': RECIPE}})
    check('...nor with a sign-in grant', web.status_code in (400, 422), web.text)

    reset()
    unchecked = {k: v for k, v in RECIPE.items() if k != 'check'}
    check('a recipe that rotates needs a check', rotate(unchecked).status_code == 422
          and len(KV['org-17/hub-admin']) == 1)

    reset()
    real_device = recipes.Device

    def no_ca(*args, **kwargs):
        raise device_http.NoConsoleCA('no console CA')

    recipes.Device = no_ca
    try:
        answer = rotate()
    finally:
        recipes.Device = real_device
    check('a gateway unreachable before the write changes nothing', answer.status_code == 409
          and len(KV['org-17/hub-admin']) == 1 and DEVICE['password'] == 'old-pass-1234',
          answer.text)

    reset()
    before = len(audit.sink)
    real_steps = recipes._run_steps

    def broken(steps, *args, **kwargs):
        if 'rotate: step' in args:
            raise RuntimeError('boom')
        return real_steps(steps, *args, **kwargs)

    recipes._run_steps = broken
    try:
        answer = rotate()
    finally:
        recipes._run_steps = real_steps
    versions = KV['org-17/hub-admin']
    check('an unexpected error after the write rolls back to the password that works',
          answer.status_code == 409 and versions[-1]['secret'] == 'old-pass-1234'
          and DEVICE['password'] == 'old-pass-1234', (answer.text, versions))
    events = [e['event'] for e in audit.sink[before:]]
    start = [e for e in audit.sink[before:] if e['event'] == 'credential.rotate.start']
    check('...and credential.rotate.start named both versions first', start
          and start[0]['oldVersion'] == 1 and start[0]['newVersion'] == 2
          and events.index('credential.rotate.start') < events.index('credential.rotate'), events)

    reset('any')
    answer = rotate()
    check('a device that takes any password is not proved', answer.status_code == 502
          and answer.json()['result'] == 'error' and 'both passwords sign in' in answer.json()['detail']
          and KV['org-17/hub-admin'][-1]['secret'] == DEVICE['password'], answer.text)

    reset('old-breaks')
    answer = rotate()
    check('a 503 to the old password is no proof it is refused', answer.status_code == 502
          and answer.json()['result'] == 'error' and 'stopped answering' in answer.json()['detail']
          and KV['org-17/hub-admin'][-1]['secret'] == DEVICE['password'], answer.text)

    reset()
    FAULTS[:] = ['lost']
    answer = rotate()
    versions = KV['org-17/hub-admin']
    check('a write stored with its answer lost is written back', answer.status_code == 422
          and versions[-1]['secret'] == 'old-pass-1234' and len(versions) == 3
          and DEVICE['password'] == 'old-pass-1234', (answer.text, versions))
    reset()
    FAULTS[:] = ['away']
    answer = rotate()
    check('...and one that never landed is left alone', answer.status_code == 422
          and len(KV['org-17/hub-admin']) == 1, answer.text)
    reset()
    FAULTS[:] = ['lost', 'away']
    answer = rotate()
    FAULTS.clear()
    check('...and when the write-back fails too, it says so', answer.status_code == 502
          and 'may hold a password the device never got' in answer.json()['detail'], answer.text)

    reset()
    real_emit = audit.emit

    def no_start(event, **fields):
        if event == 'credential.rotate.start':
            raise OSError('audit sink full')
        return real_emit(event, **fields)

    audit.emit = no_start
    try:
        answer = rotate()
    finally:
        audit.emit = real_emit
    check('a start event that cannot be written undoes the write', answer.status_code == 409
          and KV['org-17/hub-admin'][-1]['secret'] == 'old-pass-1234'
          and DEVICE['password'] == 'old-pass-1234', answer.text)

    reset()
    import requests
    from wg_gateway_link import rotation
    real_signs_in, real_device = rotation._signs_in, recipes.Device
    made = []

    def first_breaks(*args, **kwargs):
        raise RuntimeError('boom')

    def once_only(*args, **kwargs):
        made.append(1)
        if len(made) > 1:
            raise requests.ConnectionError('gone')
        return real_device(*args, **kwargs)

    rotation._signs_in, recipes.Device = first_breaks, once_only
    try:
        answer = rotate()
    finally:
        rotation._signs_in, recipes.Device = real_signs_in, real_device
    check('an error in the first sign-in rolls back, the device then gone', answer.status_code == 409
          and KV['org-17/hub-admin'][-1]['secret'] == 'old-pass-1234', answer.text)

    reset()
    real_steps = recipes._run_steps

    def then_gone(steps, *args, **kwargs):
        if 'rotate: step' in args:
            recipes.Device = lambda *a, **k: (_ for _ in ()).throw(requests.ConnectionError('gone'))
            raise requests.ConnectionError('gone')
        return real_steps(steps, *args, **kwargs)

    recipes._run_steps = then_gone
    try:
        answer = rotate()
    finally:
        recipes._run_steps, recipes.Device = real_steps, real_device
    check('a device that stops answering is unreachable, not refusing', answer.status_code == 502
          and 'could not be reached' in answer.json()['detail'], answer.text)
    print('rotation: ok')


if __name__ == '__main__':
    main()
