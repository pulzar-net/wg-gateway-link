"""Device logins a form cannot say: http and inject recipes, the web kind,
signing in on a 401, and the template functions they need.

Pinned:

  - pulzr-package-sdk's shared table (data/login_recipes.json): what the
    checker refuses, what a template renders to, what an inject recipe's
    rules do to a request and an answer, and the Authorization that answers
    a challenge, word for word as the SDK and pulzr-codec have them;
  - a Digest answer is the one requests builds, cnonce aside;
  - each login type against a stand-in device (data/login_transcripts.json):
    the requests the device is sent, one by one, are the ones it was sent
    before gateway-link signed in for it;
  - requests sent at once each take their own Digest nonce count;
  - a session that keeps the login is sealed and short.

    python tests/test_device_logins.py
"""

import base64
import hashlib
import json
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from fastapi.testclient import TestClient
from requests.auth import HTTPDigestAuth

from wg_gateway_link import app as gwlink
from wg_gateway_link import jar, recipes
from wg_gateway_link.auth import caller

DATA = Path(__file__).parent / 'data'
TABLE = json.loads((DATA / 'login_recipes.json').read_text())
TRANSCRIPTS = json.loads((DATA / 'login_transcripts.json').read_text())
PASSWORD = TRANSCRIPTS['password']
NONCES = ('dcd98b7102dd2f0e8b11d0f600bfb0c093', '6c0a4f1b9e2d3c5a7b8e9f0a1b2c3d4e5f')


def md5(text):
    return hashlib.md5(text.encode('latin-1')).hexdigest()  # noqa: S324


def des_hex(text):
    return recipes.render('{{hex:des-ecb:WebLogin:latin1:credential.password}}',
                          {'password': text}, {}, recipes.Secrets({}, set()))


def soap(user, password):
    return (f'<soap:Envelope><soap:Header>\t<userid>{user}</userid>\t<passwd>{password}</passwd>'
            '</soap:Header><soap:Body></soap:Body></soap:Envelope>')


ACCOUNTS = ('<Accounts><Account Username="%s" Group="Administrator"/>'
            '<Account Username="viewer" Group="User"/></Accounts>')


class Device(BaseHTTPRequestHandler):
    """One of the stand-ins, by the server's `kind`: a JSON session login, a
    Digest camera (whose nonce may go stale), a Basic device, and a camera
    whose page sends the login in every request."""

    def log_message(self, *args):
        pass

    def _send(self, status, body=b'', headers=()):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _seen(self, body):
        out = {'method': self.command, 'path': self.path}
        auth = self.headers.get('Authorization') or ''
        if auth.startswith('Basic '):
            out['auth'] = 'basic'
        elif auth.startswith('Digest '):
            out['auth'] = 'digest ' + dict(re.findall(r'(\w+)="?([^",]*)"?', auth[7:])).get('nc', '')
        for key, header in (('cookie', 'Cookie'), ('contentType', 'Content-Type'),
                            ('assertion', 'X-Device-Assertion')):
            # A login's Content-Type is the recipe's; a page's is the browser's own.
            if self.headers.get(header) and (key != 'contentType' or self.server.kind == 'session'):
                out[key] = self.headers[header]
        if body:
            out['body'] = body.decode()
        self.server.seen.append(out)

    def _digest_ok(self):
        auth = self.headers.get('Authorization') or ''
        f = dict(re.findall(r'(\w+)="?([^",]*)"?', auth[7:])) if auth.startswith('Digest ') else {}
        ha1 = md5(f"admin:cam:{PASSWORD}")
        ha2 = md5(f'{self.command}:{f.get("uri")}')
        good = f.get('response') == md5(f"{ha1}:{f.get('nonce')}:{f.get('nc')}:{f.get('cnonce')}:auth:{ha2}")
        return good and f.get('uri') == self.path, f.get('nonce')

    def _handle(self):
        length = int(self.headers.get('Content-Length') or 0)
        body = self.rfile.read(length) if length else b''
        self._seen(body)
        kind = self.server.kind
        if kind == 'session':
            if self.path == '/api/v1/session':
                sent = json.loads(body or b'{}')
                if sent == {'password': PASSWORD}:
                    return self._send(200, headers=[('Set-Cookie', 'ardu_session=tok1; HttpOnly')])
                return self._send(503 if sent == {'password': 'device-breaks'} else 401)
            if 'ardu_session=tok1' in (self.headers.get('Cookie') or '') \
                    or self.headers.get('X-Device-Assertion') == 'good':
                return self._send(200, b'{"ok": true}')
            return self._send(401)
        if kind == 'digest-int':
            return self._send(401, headers=[(
                'WWW-Authenticate', f'Digest realm="cam", nonce="{NONCES[0]}", qop="auth-int"')])
        if kind == 'digest-replay':
            # A camera that refuses a nonce count it has seen: a replay.
            good, nonce = self._digest_ok()
            count = re.search(r'nc=(\w+)', self.headers.get('Authorization') or '')
            with self.server.lock:
                fresh = count is not None and count[1] not in self.server.counts
                if fresh:
                    self.server.counts.add(count[1])
            if good and fresh:
                return self._send(200, b'live view')
            return self._send(401, headers=[(
                'WWW-Authenticate', f'Digest realm="cam", nonce="{NONCES[0]}", qop="auth"')])
        if kind in ('digest', 'digest-stale'):
            good, nonce = self._digest_ok()
            current = NONCES[self.server.rotated]
            if good and nonce == current:
                if kind == 'digest-stale':
                    self.server.rotated = 1
                return self._send(200, b'live view')
            stale = ', stale=true' if good and nonce != current else ''
            return self._send(401, headers=[(
                'WWW-Authenticate', f'Digest realm="cam", nonce="{current}", qop="auth"{stale}')])
        if kind == 'basic':
            good = 'Basic ' + base64.b64encode(f'admin:{PASSWORD}'.encode()).decode()
            if self.headers.get('Authorization') == good:
                return self._send(200, b'ok')
            return self._send(401, headers=[('WWW-Authenticate', 'Basic realm="router"')])
        # inject
        if self.path.startswith('/cgi-bin/getuid'):
            return self._send(200, b'<uid>1</uid>', [('Content-Type', 'text/xml')])
        if self.command == 'GET':
            return self._send(200, b'<html>camera</html>', [('Content-Type', 'text/html')])
        if body.decode() == soap(des_hex('admin'), des_hex(PASSWORD)):
            if self.path == '/getUserConfigPwdEntrypt':
                return self._send(200, (ACCOUNTS % 'admin').encode(), [('Content-Type', 'text/xml')])
            return self._send(200, b'<Accounts/>', [('Content-Type', 'text/xml')])
        return self._send(200, b'passwordError', [('Content-Type', 'text/xml')])

    do_GET = do_POST = _handle


DEVICES = {}
for name in ('session', 'digest', 'digest-stale', 'digest-int', 'digest-replay', 'basic', 'inject'):
    server = ThreadingHTTPServer(('127.0.0.1', 0), Device)
    server.kind, server.seen, server.rotated = name, [], 0
    server.lock, server.counts = threading.Lock(), set()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    DEVICES[name] = server

gwlink.app.dependency_overrides[caller] = lambda: 'test-caller'
gwlink.check_reachable = lambda host: host
client = TestClient(gwlink.app, raise_server_exceptions=False)


def where(device):
    port = device.server_address[1]
    return ({'mgmtHost': '127.0.0.1', 'mgmtUiPort': port, 'mgmtUiScheme': 'http', 'model': 'openwrt'},
            {'X-Gateway-Host': '127.0.0.1', 'X-Gateway-Ui-Port': str(port),
             'X-Gateway-Ui-Scheme': 'http', 'X-Gateway-Model': 'openwrt'})


# -- the shared table ------------------------------------------------------------

def test_recipes_as_the_shared_table_has_them():
    for case in TABLE['recipes']:
        try:
            recipes.check(case['recipe'])
            refused = None
        except recipes.RecipeError as e:
            refused = str(e)
        assert refused == case['refused'], (case['about'], refused)


def test_templates_as_the_shared_table_has_them():
    for case in TABLE['templates']:
        creds = case['credentials']
        got = recipes.render(case['template'], creds, {}, recipes.Secrets(creds, set()))
        assert got == case['rendered'], (case['about'], got)


def test_inject_rules_as_the_shared_table_has_them():
    rules = TABLE['rules']
    for case in TABLE['inject']:
        creds = case['credentials']
        if 'body' in case:
            got = recipes.inject_body(case['body']['in'].encode(), rules, creds).decode()
            want = case['body']['out']
        elif 'query' in case:
            q = case['query']
            got = [list(p) for p in recipes.inject_query(q['path'], [tuple(p) for p in q['in']], rules, creds)]
            want = q['out']
        elif 'cookie' in case:
            got, want = recipes.inject_cookie(case['cookie']['in'], rules, creds), case['cookie']['out']
        elif 'answer' in case:
            a = case['answer']
            got = recipes.inject_answer(a['path'], a['in'].encode(), rules, creds).decode()
            want = a['out']
        else:
            got = recipes.inject_refused(rules, case['refused']['in'].encode())
            want = case['refused']['is']
        assert got == want, (case['about'], got)


def test_challenges_as_the_shared_table_has_them():
    for case in TABLE['challenges']:
        state = recipes.challenge(case['challenge'])
        c = case['credentials']
        got = state and recipes.challenge_answer(state, case['method'], case['uri'], c['username'],
                                                 c['password'], case['nc'], case['cnonce'])
        assert got == case['authorization'], (case['about'], got)
    for case in TABLE['stale']:
        assert recipes.stale(case['challenge']) == case['stale'], case['challenge']


def test_a_digest_answer_is_the_one_requests_builds():
    for case in TABLE['challenges']:
        if not (case['authorization'] or '').startswith('Digest') or case['nc'] != 1:
            continue
        auth = HTTPDigestAuth(case['credentials']['username'], case['credentials']['password'])
        auth.init_per_thread_state()
        header = case['challenge']
        auth._thread_local.chal = recipes.challenge(header)['chal']
        built = auth.build_digest_header(case['method'], 'http://device' + case['uri'])
        cnonce = re.search(r'cnonce="([^"]+)"', built)
        mine = recipes.challenge_answer(recipes.challenge(header), case['method'], case['uri'],
                                        case['credentials']['username'], case['credentials']['password'],
                                        1, cnonce[1] if cnonce else case['cnonce'])
        assert built == mine, (case['about'], built, mine)


# -- each login type against a stand-in --------------------------------------------

def run(scenario):
    device = DEVICES[scenario['device']]
    device.seen.clear()
    device.rotated = 0
    target, headers = where(device)
    credential = {'secret': PASSWORD, **scenario['credential']}
    extra = {'lazy': True} if scenario.get('lazy') else {}
    opened = client.post('/gateways/g1/ui-sessions', json={**target, 'credential': credential, **extra})
    assert opened.status_code == scenario.get('opened', 200), (scenario['name'], opened.text)
    session_id = opened.json().get('sessionId')
    for step in scenario['browser']:
        sent = {**headers, 'X-Gateway-Session': session_id}
        if 'cookie' in step:
            sent['Cookie'] = step['cookie']
        if 'assertion' in step:
            sent['X-Device-Assertion'] = step['assertion']
        if 'body' in step:
            sent['Content-Type'] = 'text/xml'
        answer = client.request(step['method'], '/gateways/g1/ui' + step['path'],
                                content=step.get('body'), headers=sent)
        assert answer.status_code == step['status'], (scenario['name'], step['path'], answer.status_code,
                                                      answer.text[:200])
        if 'answer' in step:
            assert answer.text == step['answer'], (scenario['name'], answer.text)
    assert device.seen == scenario['sent'], (scenario['name'], device.seen)
    return session_id


def test_each_login_type_sends_the_device_what_it_was_sent_before():
    for scenario in TRANSCRIPTS['scenarios']:
        run(scenario)


def test_requests_sent_at_once_never_share_a_nonce_count():
    device = DEVICES['digest-replay']
    target, headers = where(device)
    opened = client.post('/gateways/g1/ui-sessions', json={
        **target, 'credential': {'kind': 'web', 'username': 'admin', 'secret': PASSWORD}})
    assert opened.status_code == 200, opened.text
    sent = {**headers, 'X-Gateway-Session': opened.json()['sessionId']}
    assert client.get('/gateways/g1/ui/first', headers=sent).status_code == 200
    with ThreadPoolExecutor(6) as pool:
        answers = list(pool.map(lambda i: client.get(f'/gateways/g1/ui/live/{i}', headers=sent),
                                range(6)))
    assert [a.status_code for a in answers] == [200] * 6, [a.status_code for a in answers]
    counts = [s['auth'] for s in device.seen if s.get('auth')]
    assert len(counts) == 7 and len(set(counts)) == 7, counts


def test_a_session_that_keeps_the_login_is_sealed_and_short():
    target, _ = where(DEVICES['digest'])
    for credential in ({'kind': 'web', 'username': 'admin'},
                       {'kind': 'web', 'username': 'admin', 'recipeDocument': TRANSCRIPTS['scenarios'][7]
                        ['credential']['recipeDocument']}):
        opened = client.post('/gateways/g1/ui-sessions', json={
            **target, 'credential': {'secret': PASSWORD, **credential}, 'ttlSeconds': 7200})
        assert opened.status_code == 200, opened.text
        assert opened.json()['expiresAt'] - __import__('time').time() <= jar.SEALED_TTL + 5


def test_a_web_login_takes_any_web_recipe_and_a_form_one_only_steps():
    target, _ = where(DEVICES['digest'])
    http = {'id': 'cam', 'credentials': ['username', 'password'], 'http': {}}
    refused = client.post('/gateways/g1/ui-sessions', json={
        **target, 'credential': {'kind': 'form', 'username': 'admin', 'secret': PASSWORD,
                                 'recipeDocument': http}})
    assert refused.status_code == 422 and 'does not use this recipe' in refused.text, refused.text
    lazy_http = client.post('/gateways/g1/ui-sessions', json={
        **target, 'credential': {'kind': 'web', 'username': 'admin', 'secret': PASSWORD,
                                 'recipeDocument': http}, 'lazy': 'yes'})
    assert lazy_http.status_code == 400


if __name__ == '__main__':
    for name, fn in list(globals().items()):
        if name.startswith('test_') and callable(fn):
            fn()
            print(f'ok  {name}')
