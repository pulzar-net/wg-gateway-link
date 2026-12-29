"""Signing in to a device's web UI and keeping the sign-in here.

Pinned, against a small device served on 127.0.0.1:

  - basic, digest, plain form and a form recipe in pulzr-package-sdk's
    format (a CSRF token, then the post) sign in, and a wrong password is
    refused, not stored;
  - a recipe's check proves the session, and an answer its `expired` rule
    matches ends the session here;
  - an installed integration's recipe is chosen by its match, or by #id;
  - templates: the functions, and what a secret may not reach;
  - the browser gets gateway-link's session id and nothing else: the
    device's Set-Cookie never reaches it, and its cookies ride along from the
    jar on every proxied request;
  - gateway-link's own cookie never reaches the device;
  - a session is good for its own device only, and gone once closed;
  - closing signs out where the recipe knows how;
  - every use of a credential is an audit event, and the secret is in no
    log line, no event and no answer;
  - the shared pool keeps no device's cookies for the next person.

    python tests/test_device_sessions.py
"""

import base64
import hashlib
import json
import logging
import re
import time
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from wg_gateway_link import app as gwlink
from wg_gateway_link import audit, credentials, device_http, jar, recipes
from wg_gateway_link.auth import caller

SECRET = 'correct horse battery staple'
SEEN = {'logout': 0, 'requests': []}


class Device(BaseHTTPRequestHandler):
    """A device with a form login (CSRF and a pre-login cookie), a basic
    page, a digest page and a logout."""

    def log_message(self, *args):
        pass

    def _send(self, status, body=b'', headers=()):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _cookies(self):
        out = {}
        for part in (self.headers.get('Cookie') or '').split(';'):
            name, _, value = part.strip().partition('=')
            if name:
                out[name] = value
        return out

    def _digest_ok(self):
        header = self.headers.get('Authorization') or ''
        if not header.startswith('Digest '):
            return False
        fields = dict(re.findall(r'(\w+)="?([^",]*)"?', header[7:]))
        md5 = lambda text: hashlib.md5(text.encode()).hexdigest()  # noqa: E731,S324
        ha1 = md5(f"{fields.get('username')}:dev:{SECRET}")
        ha2 = md5(f'{self.command}:{fields.get("uri")}')
        expected = md5(f"{ha1}:{fields.get('nonce')}:{fields.get('nc')}:{fields.get('cnonce')}:auth:{ha2}")
        return fields.get('username') == 'admin' and fields.get('response') == expected

    def do_GET(self):
        SEEN['requests'].append((self.path, dict(self.headers)))
        cookies = self._cookies()
        if self.path == '/login':
            return self._send(200, b'<input name="csrf" value="tok123">',
                              [('Set-Cookie', 'pre=1; Path=/')])
        if self.path == '/':
            auth = self.headers.get('Authorization') or ''
            if auth.startswith('Basic '):
                good = 'Basic ' + base64.b64encode(f'admin:{SECRET}'.encode()).decode()
                return self._send(200 if auth == good else 401)
            if self._digest_ok():
                return self._send(200, b'ok')
            return self._send(401, headers=[(
                'WWW-Authenticate', 'Digest realm="dev", nonce="n0nce", qop="auth", algorithm=MD5')])
        if self.path == '/whoami':
            return self._send(200 if cookies.get('SID') == 'abc' else 401)
        if self.path == '/kicked':
            return self._send(302, headers=[('Location', '/login?expired=1')])
        if self.path == '/page':
            return self._send(200, b'<p>hello</p>', [('Content-Type', 'text/html')])
        if self.path == '/events':
            return self._send(200, b'data: 1\n\n', [('Content-Type', 'text/event-stream')])
        if self.path == '/basic':
            good = 'Basic ' + base64.b64encode(f'admin:{SECRET}'.encode()).decode()
            return self._send(200 if self.headers.get('Authorization') == good else 401)
        if self.path in ('/digest', '/digest/page'):
            if self._digest_ok():
                return self._send(200, b'ok')
            return self._send(401, headers=[(
                'WWW-Authenticate', 'Digest realm="dev", nonce="n0nce", qop="auth", algorithm=MD5')])
        if self.path == '/broken':
            # Promises more than it sends, then hangs up mid-body.
            self.send_response(200)
            self.send_header('Content-Length', '100000')
            self.end_headers()
            self.wfile.write(b'<html>half')
            self.wfile.flush()
            self.close_connection = True
            return None
        if self.path.startswith('/api/status'):
            if cookies.get('SID') != 'abc':
                return self._send(401)
            return self._send(200, b'{"ok":true}', [('Set-Cookie', 'refresh=2; Path=/'),
                                                     ('Content-Type', 'application/json')])
        return self._send(404)

    def do_POST(self):
        length = int(self.headers.get('Content-Length') or 0)
        form = parse_qs(self.rfile.read(length).decode())
        cookies = self._cookies()
        if self.path == '/login':
            ok = (form.get('user') == ['admin'] and form.get('pass') == [SECRET]
                  and form.get('csrf', ['tok123']) == ['tok123'] and cookies.get('pre') == '1')
            if ok:
                return self._send(302, headers=[('Location', '/'),
                                                ('Set-Cookie', 'SID=abc; Path=/; HttpOnly')])
            return self._send(200, b'invalid login')
        if self.path == '/logout' and cookies.get('SID') == 'abc':
            SEEN['logout'] += 1
            return self._send(204)
        return self._send(404)


server = ThreadingHTTPServer(('127.0.0.1', 0), Device)
threading.Thread(target=server.serve_forever, daemon=True).start()
PORT = server.server_address[1]

gwlink.app.dependency_overrides[caller] = lambda: 'test-caller'
gwlink.check_reachable = lambda host: host
client = TestClient(gwlink.app, raise_server_exceptions=False)

TARGET = {'mgmtHost': '127.0.0.1', 'mgmtUiPort': PORT, 'mgmtUiScheme': 'http',
          'model': 'openwrt'}
HEADERS = {'X-Gateway-Host': '127.0.0.1', 'X-Gateway-Ui-Port': str(PORT),
           'X-Gateway-Ui-Scheme': 'http', 'X-Gateway-Model': 'openwrt'}
FORM = {'content-type': 'application/x-www-form-urlencoded'}
RECIPE = {'id': 'web', 'credentials': ['username', 'password'],
          'form': {'steps': [
              {'method': 'GET', 'path': '/login',
               'capture': {'csrf': {'from': 'body', 'after': 'name="csrf" value="', 'before': '"'}}},
              {'method': 'POST', 'path': '/login', 'headers': FORM,
               'body': 'user={{urlenc:credential.username}}&pass={{urlenc:credential.password}}'
                       '&csrf={{urlenc:var.csrf}}',
               'expect': {'status': [302], 'cookie': 'SID'}}]},
          'check': {'path': '/whoami', 'status': [200]},
          'expired': {'status': [401], 'location': '/login'},
          'logout': {'method': 'POST', 'path': '/logout'}}


class Lines(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage() + json.dumps(record.__dict__, default=str))


lines = Lines()
logging.getLogger().addHandler(lines)
audit.sink = []


def open_session(credential, **extra):
    return client.post('/gateways/g1/ui-sessions',
                       json={**TARGET, 'credential': credential,
                             'audit': {'actor': 'tech-7'}, **extra})


def test_recipe_sign_in_keeps_cookies_here():
    opened = open_session({'kind': 'form', 'username': 'admin', 'secret': SECRET,
                           'recipeDocument': RECIPE})
    assert opened.status_code == 200, opened.text
    body = opened.json()
    session_id = body['sessionId']
    assert set(body) == {'sessionId', 'cookie', 'setCookie', 'idleSeconds', 'expiresAt'}
    assert body['setCookie'].startswith(f'{jar.COOKIE}={session_id}; ') and 'HttpOnly' in body['setCookie']

    answer = client.get('/gateways/g1/ui/api/status',
                        headers={**HEADERS, 'Cookie': f'{jar.COOKIE}={session_id}; theme=dark'})
    assert answer.status_code == 200 and answer.json() == {'ok': True}
    assert 'set-cookie' not in answer.headers, "the device's cookie reached the browser"
    path, sent = SEEN['requests'][-1]
    cookie = sent.get('Cookie', '')
    assert 'SID=abc' in cookie and 'theme=dark' in cookie, cookie
    assert jar.COOKIE not in cookie, "gateway-link's own cookie reached the device"

    # The device's refreshed cookie went into the jar and rides along next time.
    client.get('/gateways/g1/ui/api/status', headers={**HEADERS, 'X-Gateway-Session': session_id})
    assert 'refresh=2' in SEEN['requests'][-1][1].get('Cookie', '')

    # Another gateway's session is refused, without reaching the device.
    other = client.get('/gateways/g2/ui/api/status', headers={**HEADERS, 'X-Gateway-Session': session_id})
    assert other.status_code == 403

    # Another device behind the same gateway (same address, another port) is refused,
    # over HTTP and over a socket alike.
    elsewhere = {**HEADERS, 'X-Gateway-Ui-Port': str(PORT + 1), 'X-Gateway-Session': session_id}
    assert client.get('/gateways/g1/ui/api/status', headers=elsewhere).status_code == 403
    real_authorized = gwlink.authorized
    gwlink.authorized = lambda headers: {'sub': 'svc'}
    try:
        with client.websocket_connect('/gateways/g1/ui-ws/', headers=elsewhere) as ws:
            ws.receive_text()
        raise AssertionError('the socket was accepted')
    except WebSocketDisconnect as e:
        assert e.code == 1008 and 'another device' in (e.reason or ''), (e.code, e.reason)
    finally:
        gwlink.authorized = real_authorized

    # Another gateway's route cannot end it.
    assert client.delete(f'/gateways/g2/ui-sessions/{session_id}').status_code == 404
    closed = client.delete(f'/gateways/g1/ui-sessions/{session_id}')
    assert closed.json() == {'closed': True, 'signedOut': True} and SEEN['logout'] == 1
    gone = client.get('/gateways/g1/ui/api/status', headers={**HEADERS, 'X-Gateway-Session': session_id})
    assert gone.status_code == 410
    assert client.delete(f'/gateways/g1/ui-sessions/{session_id}').status_code == 404


def test_wrong_password_is_refused_and_kept_nowhere():
    refused = open_session({'kind': 'form', 'username': 'admin', 'secret': 'wrong-pass',
                            'recipeDocument': RECIPE})
    assert refused.status_code == 403
    events = [e for e in audit.sink if e['event'] == 'credential.use']
    assert events[-1]['result'] == 'refused' and events[-1]['kind'] == 'form'
    assert events[-1]['context'] == {'actor': 'tech-7'}


def test_plain_form_basic_and_digest():
    form = open_session({'kind': 'form', 'username': 'admin', 'secret': SECRET,
                         'form': {'path': '/login', 'usernameField': 'user', 'passwordField': 'pass'}})
    assert form.status_code == 200, form.text

    basic = open_session({'kind': 'basic', 'username': 'admin', 'secret': SECRET})
    assert basic.status_code == 200, basic.text
    page = client.get('/gateways/g1/ui/basic',
                      headers={**HEADERS, 'X-Gateway-Session': basic.json()['sessionId'],
                               'X-Gateway-Authorization': 'Basic bm9wZTpub3Bl'})
    assert page.status_code == 200, 'the jar\'s Authorization did not replace the browser\'s'
    longest = open_session({'kind': 'basic', 'username': 'admin', 'secret': SECRET},
                           idleSeconds=1800, ttlSeconds=43200)
    assert longest.status_code == 200, longest.text
    left = longest.json()['expiresAt'] - time.time()
    assert longest.json()['idleSeconds'] <= 900 and left <= 901, ('a sealed basic session '
                                                                 'outlives 15 minutes', longest.json())
    assert open_session({'kind': 'basic', 'username': 'admin', 'secret': 'nope'}).status_code == 403
    assert open_session({'kind': 'basic', 'username': 'admin', 'secret': SECRET,
                         'recipeDocument': RECIPE}).status_code == 422, 'basic took a recipe'
    # A post that sets no session cookie did not sign in.
    assert open_session({'kind': 'form', 'username': 'admin', 'secret': 'nope',
                         'form': {'path': '/login', 'usernameField': 'user',
                                  'passwordField': 'pass'}}).status_code == 403

    digest = open_session({'kind': 'digest', 'username': 'admin', 'secret': SECRET})
    assert digest.status_code == 200, digest.text
    page = client.get('/gateways/g1/ui/digest/page',
                      headers={**HEADERS, 'X-Gateway-Session': digest.json()['sessionId']})
    assert page.status_code == 200, page.status_code


def test_a_device_breaking_off_mid_body_is_dropped_and_audited():
    """urllib3 raises its own errors from a body read, not requests': a
    sign-in that broke mid-answer was a 500 with no audit event."""
    before = len(audit.sink)
    broken = {'id': 'broken', 'form': {'steps': [{'method': 'GET', 'path': '/broken'}]}}
    answer = open_session({'kind': 'form', 'username': 'admin', 'secret': SECRET,
                           'recipeDocument': broken})
    assert answer.status_code == 502, (answer.status_code, answer.text)
    uses = [e for e in audit.sink[before:] if e['event'] == 'credential.use']
    assert [e['result'] for e in uses] == ['error'], uses


def test_the_secret_is_nowhere():
    text = '\n'.join(lines.lines) + json.dumps(audit.sink)
    assert SECRET not in text, 'the secret reached a log line or an audit event'
    assert base64.b64encode(f'admin:{SECRET}'.encode()).decode() not in text
    uses = [e for e in audit.sink if e['event'] == 'credential.use']
    assert {e['kind'] for e in uses} >= {'form', 'basic', 'digest'}
    assert all('session' not in e or len(e['session']) == 12 for e in uses)


def test_recipes_keep_the_secret_where_it_belongs():
    step = RECIPE['form']['steps'][1]
    for bad in (
        # The secret never in a path, a check, a logout or a session header.
        {**RECIPE, 'form': {'steps': [{'path': '/x?p={{credential.password}}'}]}},
        {**RECIPE, 'form': {'steps': [{'path': '/x?p={{urlenc:credential.password}}'}]}},
        {**RECIPE, 'form': {'steps': [step], 'session': {'headers': {'x': '{{credential.password}}'}}}},
        {**RECIPE, 'form': {'steps': [step], 'session': {'headers': {'x': '{{basic:username:password}}'}}}},
        {**RECIPE, 'check': {'path': '/{{credential.username}}'}},
        {**RECIPE, 'logout': {'method': 'POST', 'path': '/logout', 'body': '{{credential.username}}'}},
        # A credential the recipe does not name.
        {**RECIPE, 'credentials': ['username']},
        # Not a placeholder, not a path, not this format.
        {**RECIPE, 'form': {'steps': [{**step, 'body': '{{credential.password'}]}},
        {**RECIPE, 'form': {'steps': [{**step, 'body': '{{shell:rm}}'}]}},
        {**RECIPE, 'form': {'steps': [{'path': 'http://elsewhere/'}]}},
        {**RECIPE, 'form': {'steps': [{'path': '//elsewhere/'}]}},
        {**RECIPE, 'form': {'steps': [{'path': '/', 'headers': {'Host': 'x'}}]}},
        {**RECIPE, 'form': {'steps': [{'path': '/', 'capture': {'x': {'from': 'body', 'regex': '(.*)'}}}]}},
        {**RECIPE, 'form': {'steps': [{'path': '/', 'expect': {'bodyHas': 'x'}}]}},
        {**RECIPE, 'form': {'steps': [{'path': '/'}] * 17}},
        {**RECIPE, 'telnet': {'user': '', 'password': ''}},
        {'recipe': 1, 'kind': 'form', 'steps': [{'method': 'GET', 'path': '/'}]},
    ):
        try:
            recipes.check(bad)
        except recipes.RecipeError:
            continue
        raise AssertionError(f'accepted {bad}')
    recipes.check(RECIPE)
    made = credentials.parse({'kind': 'form', 'username': 'u', 'secret': 's'})
    assert 's' not in repr(made).replace('secret=<hidden>', '').replace('username', '')
    for bad in ({'kind': 'ftp', 'username': 'u', 'secret': 's'}, {'kind': 'basic', 'username': 'a:b', 'secret': 's'},
                {'kind': 'basic', 'username': 'u', 'secret': ''}, {'kind': 'form', 'username': 'u', 'secret': 's',
                                                                  'recipe': '../etc/passwd'}):
        try:
            credentials.parse(bad)
        except credentials.CredentialError as e:
            assert 's3' not in str(e)
            continue
        raise AssertionError(f'accepted {bad}')


def test_the_jar_is_sealed_and_expires():
    store = jar.Jar(url='', key=b'k' * 32)
    session_id, record = store.create({'gatewayId': 'g', 'cookies': []}, idle=30, ttl=60)
    assert jar.valid_id(session_id) and store.get(session_id)['gatewayId'] == 'g'
    (name, (blob, _)), = store._store._data.items()
    assert session_id not in name and b'gatewayId' not in blob, 'stored in the clear'
    assert jar.Jar(url='', key=b'x' * 32).get(session_id) is None, 'opened with another key'
    record = store._open(name, blob)
    record['idleUntil'] = 0
    store._store.set(name, store._seal(name, record), ex=60)
    store._store.idle_at(name, 0)
    assert store.get(session_id) is None, 'past its idle deadline'
    assert [n for n, _ in store.idle_expired()] == [name] and store.get(session_id) is None


def _aged(store, session_id, seconds_left):
    """Set a record's idle deadline as though its last touch was a while ago."""
    name = store._name(session_id)
    record = store._open(name, store._store.get(name))
    record['idleUntil'] = jar.time.time() + seconds_left
    store._store.set(name, store._seal(name, record), ex=120)
    store._store.idle_at(name, record['idleUntil'])
    return name


def _after_first_read(store, action):
    """The store's next read runs `action` once it has read: what another
    request did between a touch's read and its write."""
    real = store._store.get
    state = {'done': False}

    def get(key):
        value = real(key)
        if not state['done']:
            state['done'] = True
            action()
        return value
    store._store.get = get
    return real


def test_the_jar_loses_no_update_and_raises_no_dead():
    store = jar.Jar(url='', key=b'k' * 32)

    # A close between a touch's read and its write: the touch does not put it back.
    session_id, _ = store.create({'gatewayId': 'g', 'cookies': []}, idle=60, ttl=600)
    _aged(store, session_id, 10)
    real = _after_first_read(store, lambda: store.delete(session_id))
    assert store.get(session_id) is None
    store._store.get = real
    assert store.get(session_id) is None and not store._store._data, 'a closed session came back'

    # A cookie stored between a touch's read and its write is kept.
    session_id, _ = store.create({'gatewayId': 'g', 'cookies': []}, idle=60, ttl=600)
    _aged(store, session_id, 10)
    real = _after_first_read(store, lambda: store.update(
        session_id, lambda r: jar.absorb(r['cookies'], ['SID=rotated; Path=/'])))
    store.get(session_id)
    store._store.get = real
    assert jar.cookie_header(store.get(session_id, False)['cookies']) == 'SID=rotated', \
        'a touch overwrote the cookie just stored'

    # An update after a close stores nothing.
    store.delete(session_id)
    assert store.update(session_id, lambda r: r.update(x=1)) is None and not store._store._data

    # The sweeper leaves a session touched since it was listed.
    session_id, _ = store.create({'gatewayId': 'g', 'cookies': []}, idle=60, ttl=600)
    name = store._name(session_id)
    store._store.idle_at(name, 0)
    assert store.idle_expired() == [] and store.get(session_id, False) is not None

    # Names and seals use different keys.
    assert store._name_key != b'k' * 32


def test_cookie_jar_rules():
    cookies = jar.absorb([], ['A=1; Path=/', 'B=2; Path=/api', 'C=3; Max-Age=0'], '/x')
    assert {c['name'] for c in cookies} == {'A', 'B'}
    assert jar.cookie_header(cookies, '/api/v1') == 'B=2; A=1'
    assert jar.cookie_header(cookies, '/other') == 'A=1'
    jar.absorb(cookies, ['A=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/'])
    assert jar.cookie_header(cookies, '/') is None
    many = jar.absorb([], [f'C{i}=v; Path=/' for i in range(jar.MAX_COOKIES + 10)])
    assert len(many) == jar.MAX_COOKIES and many[-1]['name'] == f'C{jar.MAX_COOKIES + 9}'
    assert jar.absorb([], ['BIG=' + 'x' * jar.MAX_COOKIE_BYTES]) == []


def test_the_shared_pool_keeps_no_cookies():
    """A pooled requests.Session stores Set-Cookie and sends it on the next
    request to that host that has no Cookie of its own: one person's device
    session, handed to the next."""
    session = device_http.shared
    session.get(f'http://127.0.0.1:{PORT}/login', timeout=5).close()
    assert len(session.cookies) == 0, 'the shared pool kept a device cookie'
    session.get(f'http://127.0.0.1:{PORT}/api/status', timeout=5).close()
    assert 'Cookie' not in SEEN['requests'][-1][1]


def test_an_answer_the_recipe_calls_expired_ends_the_session():
    opened = open_session({'kind': 'form', 'username': 'admin', 'secret': SECRET,
                           'recipeDocument': RECIPE})
    assert opened.status_code == 200, opened.text
    session_id = opened.json()['sessionId']
    before = len(audit.sink)
    kicked = client.get('/gateways/g1/ui/kicked', headers={**HEADERS, 'X-Gateway-Session': session_id})
    assert kicked.status_code == 410, kicked.status_code
    closes = [e for e in audit.sink[before:] if e['event'] == 'session.close']
    assert closes and closes[-1]['reason'] == 'expired', closes
    again = client.get('/gateways/g1/ui/api/status', headers={**HEADERS, 'X-Gateway-Session': session_id})
    assert again.status_code == 410


def test_an_event_stream_is_never_peeked():
    recipe = {**RECIPE, 'expired': {'status': [401], 'body': 'Session expired'}}
    session_id = open_session({'kind': 'form', 'username': 'admin', 'secret': SECRET,
                               'recipeDocument': recipe}).json()['sessionId']
    peeks = []
    real = recipes.peek_body
    recipes.peek_body = lambda *a: peeks.append(a) or real(*a)
    try:
        page = client.get('/gateways/g1/ui/page', headers={**HEADERS, 'X-Gateway-Session': session_id})
        events = client.get('/gateways/g1/ui/events', headers={**HEADERS, 'X-Gateway-Session': session_id})
    finally:
        recipes.peek_body = real
    assert page.status_code == 200 and page.content == b'<p>hello</p>' and len(peeks) == 1, \
        'a page is peeked for the body rule'
    assert events.status_code == 200 and events.content == b'data: 1\n\n', events.status_code
    assert len(peeks) == 1, 'an event stream, which never ends, was peeked'
    for kind in ('text/event-stream', 'text/event-stream; charset=utf-8', 'multipart/x-mixed-replace'):
        assert not gwlink._textual(kind), kind
    assert gwlink._textual('text/html; charset=utf-8') and gwlink._textual('application/json')


def test_a_check_that_fails_refuses_the_sign_in():
    recipe = {**RECIPE, 'check': {'path': '/whoami', 'status': [204]}}
    answer = open_session({'kind': 'form', 'username': 'admin', 'secret': SECRET,
                           'recipeDocument': recipe})
    assert answer.status_code == 403, answer.status_code


def test_an_installed_integration_is_chosen_by_match_or_id():
    import tempfile
    tmp = Path(tempfile.mkdtemp())
    (tmp / 'acme').mkdir()
    other = {**RECIPE, 'id': 'admin', 'match': {'scheme': 'https', 'port': 8443},
             'form': {'steps': [{'path': '/nowhere', 'expect': {'status': [200]}}]}}
    manifest = {'schema': 1, 'id': 'acme-hub', 'version': '1.0.0', 'name': 'Acme hub',
                'vendor': 'Acme', 'runs': 'site',
                'credentials': {'type': 'object', 'properties': {
                    'username': {'type': 'string'}, 'password': {'type': 'string', 'writeOnly': True}}},
                'login': [other, {**RECIPE, 'match': {'scheme': 'http'}}]}
    (tmp / 'acme' / 'hub@1.json').write_text(json.dumps(manifest))
    recipes.RECIPE_DIR = str(tmp)
    try:
        chosen = open_session({'kind': 'form', 'username': 'admin', 'secret': SECRET,
                               'recipe': 'acme/hub@1'})
        assert chosen.status_code == 200, chosen.text
        named = open_session({'kind': 'form', 'username': 'admin', 'secret': SECRET,
                              'recipe': 'acme/hub@1#admin'})
        assert named.status_code == 403, 'the recipe named by #id was not the one run'
        missing = open_session({'kind': 'form', 'username': 'admin', 'secret': SECRET,
                                'recipe': 'acme/hub@1#nope'})
        assert missing.status_code == 422
    finally:
        recipes.RECIPE_DIR = ''


def test_templates():
    creds = {'username': 'admin', 'password': 'pa ss&w'}
    secrets = recipes.Secrets(creds, {'username'})
    var = {'realm': 'dev'}
    render = lambda t: recipes.render(t, creds, var, secrets)  # noqa: E731
    md5 = hashlib.md5(b'admin:dev:pa ss&w').hexdigest()  # noqa: S324
    assert render("{{md5hex:credential.username ':' var.realm ':' credential.password}}") == md5
    assert render('{{urlenc:credential.password}}') == 'pa%20ss%26w'
    assert render('{{b64:credential.username}}') == base64.b64encode(b'admin').decode()
    assert render('{{basic:username:password}}') == base64.b64encode(b'admin:pa ss&w').decode()
    assert render("x={{sha256hex:'a' 'b'}}") == 'x=' + hashlib.sha256(b'ab').hexdigest()
    creds['password'] = 'q"u\\ote\n'
    assert json.loads('"' + render('{{json:credential.password}}') + '"') == creds['password']
    assert secrets.holds(json.dumps(creds['password'])[1:-1])
    creds['password'] = 'pa ss&w'
    # What reads a secret back is a secret too; a digest is not.
    assert secrets.holds('pa%20ss%26w') and secrets.holds(base64.b64encode(b'admin:pa ss&w').decode())
    assert not secrets.holds(md5)
    assert secrets.scrub('echo pa ss&w') == 'echo [credential]'
    for bad in ('{{credential.nope}}', '{{var.nope}}', "{{'open}}", '{{}}', '{{x.y}}'):
        try:
            render(bad)
        except recipes.RecipeError:
            continue
        raise AssertionError(f'rendered {bad}')


def test_module_answers_as_the_platform_refuses_them():
    table = json.loads((Path(__file__).parent / 'data' / 'login_answers.json').read_text())
    for case in table['cases']:
        assert recipes.check_answer(case['answer']) == case['refused'], case


def test_a_product_session_ending_ends_its_device_sessions():
    real = credentials.parse

    def with_claims(sid):
        def parse(*args, **kwargs):
            made = real(*args, **kwargs)
            if made is not None:
                made.grant_claims = {'iss': 'https://console.example', 'sid': sid, 'sub': 'p-7',
                                     'tenant': 't-1'}
            return made
        return parse

    try:
        gwlink.credentials.parse = with_claims('s-1')
        ours = [open_session({'kind': 'form', 'username': 'admin', 'secret': SECRET,
                              'recipeDocument': RECIPE}).json()['sessionId'] for _ in range(2)]
        gwlink.credentials.parse = with_claims('s-2')
        theirs = open_session({'kind': 'form', 'username': 'admin', 'secret': SECRET,
                               'recipeDocument': RECIPE}).json()['sessionId']
    finally:
        gwlink.credentials.parse = real
    logouts = SEEN['logout']
    before = len(audit.sink)
    assert client.post('/product-sessions/s-1/end', json={}).status_code == 400, 'issuer is optional'
    wrong = client.post('/product-sessions/s-1/end', json={'issuer': 'https://other.example'})
    assert wrong.json() == {'ended': 0, 'signedOut': 0}, 'another issuer ended them'
    ended = client.post('/product-sessions/s-1/end', json={'issuer': 'https://console.example'})
    assert ended.json() == {'ended': 2, 'signedOut': 2}, ended.text
    assert SEEN['logout'] == logouts + 2
    closes = [e for e in audit.sink[before:] if e['event'] == 'session.close']
    assert [e['reason'] for e in closes] == ['ended', 'ended'] and closes[0]['person'] == 'p-7'
    for session_id in ours:
        gone = client.get('/gateways/g1/ui/api/status', headers={**HEADERS, 'X-Gateway-Session': session_id})
        assert gone.status_code == 410
    kept = client.get('/gateways/g1/ui/api/status', headers={**HEADERS, 'X-Gateway-Session': theirs})
    assert kept.status_code == 200, 'another product session was ended'
    assert client.post('/product-sessions/s-1/end', json={'issuer': 'https://console.example'}
                       ).json()['ended'] == 0
    # A sign-in under way when the product session ended is signed out again.
    logouts = SEEN['logout']
    try:
        gwlink.credentials.parse = with_claims('s-1')
        late = open_session({'kind': 'form', 'username': 'admin', 'secret': SECRET,
                             'recipeDocument': RECIPE})
    finally:
        gwlink.credentials.parse = real
    assert late.status_code == 409, late.text
    assert SEEN['logout'] == logouts + 1, 'the late session was not signed out'


def test_the_memory_store_drops_ended_tags():
    store = jar._Memory()
    store.tag('a', 'x', -1)
    store.tag('b', 'y', 60)
    assert 'a' not in store._tags and store.tagged('b') == ['y']
    store.mark('m', 60)
    assert store.marked('m') and not store.marked('n')


if __name__ == '__main__':
    for name, fn in list(globals().items()):
        if name.startswith('test_') and callable(fn):
            fn()
            print(f'ok  {name}')
