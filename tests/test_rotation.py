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
  - credential.rotate.start names both versions before the device is touched.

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
        if cas != len(versions):
            raise openbao.GrantError('check-and-set: not the current version')
        versions.append(dict(data))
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
              'iat': now, 'exp': now + 90, 'jti': uuid.uuid4().hex, 'tenant': 'dealer-17',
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
    KV['dealer-17/hub-admin'] = [{'kind': 'form', 'secret': 'old-pass-1234', 'username': 'admin'}]


def check(name, ok, detail=''):
    if not ok:
        raise AssertionError(f'{name}: {detail}')
    print(f'  ok    {name}')


def main():
    print('rotation')
    reset()
    answer = rotate()
    versions = KV['dealer-17/hub-admin']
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
    KV['dealer-17/hub-admin'].append(dict(KV['dealer-17/hub-admin'][0]))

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
    versions = KV['dealer-17/hub-admin']
    check('a device that refuses keeps the old password', answer.status_code == 409
          and DEVICE['password'] == 'old-pass-1234', answer.text)
    check('...and so does OpenBao, written back', versions[-1]['secret'] == 'old-pass-1234'
          and len(versions) == 3, versions)

    reset('changed-badly')
    answer = rotate()
    check('a device that changes it but answers badly is proved and kept',
          answer.status_code == 200 and KV['dealer-17/hub-admin'][-1]['secret'] == DEVICE['password']
          != 'old-pass-1234', answer.text)

    reset()
    DEVICE['password'] = 'something-else'
    answer = rotate()
    check('a current password the device refuses changes nothing', answer.status_code == 409
          and KV['dealer-17/hub-admin'][-1]['secret'] == 'old-pass-1234'
          and DEVICE['password'] == 'something-else', answer.text)

    reset()
    plain = {k: v for k, v in RECIPE.items() if k != 'rotate'}
    check('no rotate steps: nothing happens', rotate(plain).status_code == 422
          and len(KV['dealer-17/hub-admin']) == 1)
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
          and len(KV['dealer-17/hub-admin']) == 1)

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
          and len(KV['dealer-17/hub-admin']) == 1 and DEVICE['password'] == 'old-pass-1234',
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
    versions = KV['dealer-17/hub-admin']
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
          and KV['dealer-17/hub-admin'][-1]['secret'] == DEVICE['password'], answer.text)
    print('rotation: ok')


if __name__ == '__main__':
    main()
