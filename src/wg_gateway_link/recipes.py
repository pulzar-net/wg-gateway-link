"""Signing in to a device's web UI: basic, digest, form, and login recipes.

gateway-link carries no vendor code. How a particular device signs in is a
login recipe, a capability of that device type's package: a declarative JSON
document, or a sandboxed WebAssembly module. Both are planners. Given what
the device last answered, a planner says which request to make next, or that
the sign-in is done, or that the device refused it. gateway-link makes the
requests, through the tunnel and its own guard; a planner never touches the
network and never holds the secret.

    credential block       recipe used
    ---------------------  ----------------------------------------------
    recipeDocument {...}   that document (declarative only)
    recipe "vendor/x@1"    RECIPE_DIR/vendor/x@1.json: a declarative
                           document, or a manifest with "runtime": "wasm"
    kind form, neither     plain form login: POST form.path with
                           form.usernameField and form.passwordField
    kind basic or digest   a probe of `/` with the credential

A declarative recipe (docs/recipes.md has the full reference):

    {"recipe": 1, "kind": "form",
     "steps": [
       {"method": "GET", "path": "/login",
        "extract": {"csrf": {"from": "body", "regex": "name=\\"csrf\\" value=\\"([^\\"]+)\\""}}},
       {"method": "POST", "path": "/login",
        "form": {"user": "{{credential.username}}", "pass": "{{credential.secret}}",
                 "csrf": "{{var.csrf}}"},
        "expect": {"status": [302], "cookie": "SID"}}],
     "inject": {"headers": {"X-CSRF-Token": "{{var.csrf}}"}},
     "logout": {"method": "POST", "path": "/logout", "form": {"csrf": "{{var.csrf}}"}},
     "idleSeconds": 120}

`{{credential.secret}}` may appear only in a step's headers and body, never
in a path or query (those are logged by somebody) and never in `inject` or
`logout`. A response is handed to a planner with the secret replaced by
`[credential]`.
"""

import base64
import functools
import json
import logging
import os
import re
import time
from pathlib import Path

import re2
import requests
import urllib3
from requests.auth import HTTPDigestAuth

from . import device_http, jar

log = logging.getLogger(__name__)

RECIPE_DIR = os.getenv('RECIPE_DIR', '').strip()
MAX_STEPS = 8
MAX_BODY = 1024 * 1024
LOGIN_SECONDS = 60
_METHODS = ('GET', 'POST', 'PUT', 'PATCH', 'DELETE')
_PLACE = re.compile(r'\{\{\s*(credential|var)\.([A-Za-z0-9_]{1,64})\s*\}\}')
_HEADER = re.compile(r'^[A-Za-z0-9-]{1,64}$')
_FORBIDDEN_HEADERS = {'host', 'content-length', 'transfer-encoding', 'connection', 'cookie'}


class RecipeError(ValueError):
    """The recipe cannot be used: the caller's or the package's to fix."""


class LoginRefused(Exception):
    """The device did not take the credential."""


# ── templates ────────────────────────────────────────────────────────────────

def render(value, context, secret_ok):
    if isinstance(value, str):
        def place(match):
            space, name = match.groups()
            if space == 'credential':
                if name == 'secret' and not secret_ok:
                    raise RecipeError('{{credential.secret}} is allowed only in a step\'s headers '
                                      'and body.')
                if name not in ('username', 'secret'):
                    raise RecipeError(f'No such credential field: {name}')
                return context['credential'][name]
            if name not in context['var']:
                raise RecipeError(f'No such variable: {name}')
            return str(context['var'][name])
        return _PLACE.sub(place, value)
    if isinstance(value, dict):
        return {k: render(v, context, secret_ok) for k, v in value.items()}
    if isinstance(value, list):
        return [render(v, context, secret_ok) for v in value]
    return value


_MENTION = re.compile(r'\{\{\s*credential\s*\.\s*([A-Za-z0-9_]*)')


def _mentions(value, field=None):
    """Whether any text in value names the credential (or that field of it),
    however the template is spaced."""
    if isinstance(value, str):
        return any(field is None or m.group(1) == field for m in _MENTION.finditer(value))
    if isinstance(value, dict):
        return any(_mentions(k, field) or _mentions(v, field) for k, v in value.items())
    if isinstance(value, list):
        return any(_mentions(v, field) for v in value)
    return False


@functools.lru_cache(maxsize=256)
def _compiled(pattern):
    # RE2: linear in the text, whatever the pattern, so a recipe cannot stall
    # the service on a page the device controls. No backreferences or lookaround.
    return re2.compile(pattern)


def _search(pattern, text):
    return _compiled(pattern).search(text)


def redact(text, secret):
    return text.replace(secret, '[credential]') if secret and text else text


# ── checking a recipe document ───────────────────────────────────────────────

def _request_shape(step, where):
    if not isinstance(step, dict):
        raise RecipeError(f'{where} is not an object.')
    method = step.get('method', 'GET')
    if method not in _METHODS:
        raise RecipeError(f'{where}.method is one of {", ".join(_METHODS)}.')
    path = step.get('path')
    if not isinstance(path, str) or not path.startswith('/') or '://' in path or '\\' in path:
        raise RecipeError(f'{where}.path is a path on the device.')
    headers = step.get('headers', {})
    if not isinstance(headers, dict) or not all(
            isinstance(k, str) and _HEADER.match(k) and k.lower() not in _FORBIDDEN_HEADERS
            and isinstance(v, str) for k, v in headers.items()):
        raise RecipeError(f'{where}.headers are header names and text values.')
    bodies = [k for k in ('form', 'json', 'body') if k in step]
    if len(bodies) > 1:
        raise RecipeError(f'{where} sends one of form, json or body.')
    if 'form' in step and not (isinstance(step['form'], dict) and all(
            isinstance(v, str) for v in step['form'].values())):
        raise RecipeError(f'{where}.form is an object of text values.')
    if 'body' in step and not isinstance(step['body'], str):
        raise RecipeError(f'{where}.body is text.')
    query = step.get('query', {})
    if not isinstance(query, dict):
        raise RecipeError(f'{where}.query is an object.')
    if _mentions(path, 'secret') or _mentions(query, 'secret'):
        raise RecipeError(f'{where}: the secret never goes in a path or query.')
    return step


def _pattern(value, where):
    if not isinstance(value, str) or len(value) > 512:
        raise RecipeError(f'{where} is a pattern of at most 512 characters.')
    try:
        _compiled(value)
    except re2.error as e:
        raise RecipeError(f'{where} is not a pattern RE2 takes: {e}') from None


def _finish_shape(inject, logout):
    """What a finished sign-in keeps: headers to inject and a logout, both
    without the credential, since neither is made while it is held."""
    inject = inject or {}
    if not isinstance(inject, dict) or set(inject) - {'headers'} or not isinstance(
            inject.get('headers', {}), dict) or not all(
            isinstance(k, str) and _HEADER.match(k) and k.lower() not in _FORBIDDEN_HEADERS
            and isinstance(v, str) for k, v in inject.get('headers', {}).items()):
        raise RecipeError('inject is {"headers": {...}} of text values.')
    if _mentions(inject):
        raise RecipeError('The credential is never injected; extract a token instead.')
    if logout is not None:
        _request_shape(logout, 'logout')
        if _mentions(logout):
            raise RecipeError('logout cannot use the credential.')


def check(document):
    """A declarative recipe, checked, or RecipeError."""
    if not isinstance(document, dict) or document.get('recipe') != 1:
        raise RecipeError('A recipe document has "recipe": 1.')
    kind = document.get('kind', 'form')
    if kind not in ('form', 'basic', 'digest', 'telnet'):
        raise RecipeError('A recipe is for form, basic, digest or telnet.')
    steps = document.get('steps', [])
    if not isinstance(steps, list) or len(steps) > MAX_STEPS or (kind == 'form' and not steps):
        raise RecipeError(f'A form recipe has 1 to {MAX_STEPS} steps.')
    for i, step in enumerate(steps):
        _request_shape(step, f'steps[{i}]')
        for name, rule in (step.get('extract') or {}).items():
            if not re.fullmatch(r'[A-Za-z0-9_]{1,64}', name) or not isinstance(rule, dict) or \
                    rule.get('from') not in ('body', 'json', 'header', 'cookie'):
                raise RecipeError(f'steps[{i}].extract.{name} reads from body, json, header or cookie.')
            if rule['from'] == 'body':
                _pattern(rule.get('regex'), f'steps[{i}].extract.{name}.regex')
        expect = step.get('expect')
        if expect is not None:
            if not isinstance(expect, dict):
                raise RecipeError(f'steps[{i}].expect is an object.')
            for key in ('bodyHas', 'bodyNot', 'locationNot'):
                if key in expect:
                    _pattern(expect[key], f'steps[{i}].expect.{key}')
            statuses = expect.get('status')
            if statuses is not None and not (isinstance(statuses, list) and all(
                    isinstance(c, int) and 100 <= c <= 599 for c in statuses)):
                raise RecipeError(f'steps[{i}].expect.status is a list of status codes.')
    _finish_shape(document.get('inject'), document.get('logout'))
    probe = document.get('probe', '/')
    if not isinstance(probe, str) or not probe.startswith('/') or '://' in probe:
        raise RecipeError('probe is a path on the device.')
    idle = document.get('idleSeconds')
    if idle is not None and (not isinstance(idle, int) or not jar.MIN_IDLE <= idle <= jar.MAX_IDLE):
        raise RecipeError(f'idleSeconds is {jar.MIN_IDLE} to {jar.MAX_IDLE}.')
    telnet = document.get('telnet')
    if telnet is not None:
        if not isinstance(telnet, dict):
            raise RecipeError('telnet is an object of prompts.')
        # Literal text the prompt line ends with, never a pattern: a pattern
        # would run against whatever the device prints.
        for key in ('usernamePrompt', 'passwordPrompt'):
            text = telnet.get(key)
            if key in telnet and (not isinstance(text, str) or not 0 < len(text.strip()) <= 64):
                raise RecipeError(f'telnet.{key} is the text the prompt ends with.')
    return document


def plain_form(form):
    """The plain form login: the page first, for its cookies, then the post."""
    path = form.get('path', '/login')
    return check({'recipe': 1, 'kind': 'form', 'steps': [
        {'method': 'GET', 'path': path},
        {'method': 'POST', 'path': path,
         'form': {form.get('usernameField', 'username'): '{{credential.username}}',
                  form.get('passwordField', 'password'): '{{credential.secret}}'},
         'expect': {'status': [200, 201, 204, 301, 302, 303, 307, 308], 'newCookie': True}}]})


def load(ref):
    """The recipe a package installed as `ref`: a declarative document, or
    a WasmPlanner for a manifest naming a module."""
    if not RECIPE_DIR:
        raise RecipeError('No recipes are installed here (RECIPE_DIR).')
    base = Path(RECIPE_DIR).resolve()
    path = (base / f'{ref}.json').resolve()
    if base not in path.parents or not path.is_file():
        raise RecipeError(f'No recipe {ref} is installed.')
    try:
        document = json.loads(path.read_text())
    except (OSError, ValueError):
        raise RecipeError(f'Recipe {ref} is not a JSON document.') from None
    if not isinstance(document, dict):
        raise RecipeError(f'Recipe {ref} is not a JSON object.')
    if document.get('runtime') == 'wasm':
        return WasmPlanner(document, path.parent, ref)
    return check(document)


def resolve(credential):
    """The planner for this credential, or None for a bare basic or digest."""
    loaded = None
    if credential.recipe_document is not None:
        loaded = check(credential.recipe_document)
    elif credential.recipe:
        loaded = load(credential.recipe)
        if isinstance(loaded, WasmPlanner):
            if credential.kind != 'form':
                raise RecipeError('A WebAssembly recipe signs in to a form.')
            return loaded
    if loaded is not None:
        if loaded.get('kind', 'form') != credential.kind:
            raise RecipeError(f"This recipe is for a {loaded.get('kind', 'form')} credential.")
        return DeclarativePlanner(loaded)
    if credential.kind == 'form':
        return DeclarativePlanner(plain_form(credential.form))
    return None


def telnet_prompts(credential):
    """(username prompt, password prompt) regexes for a telnet sign-in."""
    prompts = {}
    if credential.recipe_document is not None or credential.recipe:
        document = (check(credential.recipe_document) if credential.recipe_document is not None
                    else load(credential.recipe))
        if isinstance(document, dict):
            prompts = document.get('telnet') or {}

    def ending(text):
        return re.compile(re.escape(text.strip()) + r'\s*$', re.IGNORECASE)

    return (ending(prompts['usernamePrompt']) if 'usernamePrompt' in prompts
            else re.compile(r'(?i)(login|user ?name)\s*:\s*$'),
            ending(prompts['passwordPrompt']) if 'passwordPrompt' in prompts
            else re.compile(r'(?i)password\s*:\s*$'))


# ── planners ─────────────────────────────────────────────────────────────────

class DeclarativePlanner:
    """A declarative recipe, answering as a WebAssembly planner would."""

    def __init__(self, document):
        self.document = document

    @property
    def idle(self):
        return self.document.get('idleSeconds')

    def _extract(self, rules, response, var):
        for name, rule in (rules or {}).items():
            source = rule['from']
            value = None
            if source == 'body':
                match = _search(rule['regex'], response['body'])
                value = match.group(1) if match and match.groups() else None
            elif source == 'json':
                try:
                    value = json.loads(response['body'])
                    for part in rule.get('pointer', '').split('/')[1:]:
                        part = part.replace('~1', '/').replace('~0', '~')
                        value = value[int(part)] if isinstance(value, list) else value[part]
                except (ValueError, KeyError, IndexError, TypeError):
                    value = None
                value = None if isinstance(value, (dict, list)) else value
            elif source == 'header':
                value = response['headers'].get(rule.get('name', '').lower())
            elif source == 'cookie':
                value = response['cookies'].get(rule.get('name', ''))
            if value is None and not rule.get('optional'):
                raise LoginRefused(f'The device did not answer with {name}.')
            if value is not None:
                var[name] = str(value)

    def _expected(self, rule, response):
        rule = rule or {}
        statuses = rule.get('status')
        if statuses and response['status'] not in statuses:
            return False
        if not statuses and not 200 <= response['status'] < 400:
            return False
        if rule.get('cookie') and rule['cookie'] not in response['cookies']:
            return False
        if rule.get('newCookie') and not response['newCookies']:
            return False
        if rule.get('bodyHas') and not _search(rule['bodyHas'], response['body']):
            return False
        if rule.get('bodyNot') and _search(rule['bodyNot'], response['body']):
            return False
        location = response['headers'].get('location', '')
        if rule.get('locationNot') and _search(rule['locationNot'], location):
            return False
        return True

    def answer(self, event):
        steps = self.document.get('steps', [])
        step, var = event['step'], dict(event.get('vars') or {})
        if step > 0:
            previous = steps[step - 1]
            self._extract(previous.get('extract'), event['response'], var)
            if not self._expected(previous.get('expect'), event['response']):
                return {'refused': 'The device did not accept the sign-in.'}
        if step < len(steps):
            return {'request': steps[step], 'vars': var}
        return {'done': {'inject': self.document.get('inject') or {},
                         'logout': self.document.get('logout'), 'vars': var}}


class WasmPlanner:
    """A login recipe as a WebAssembly module (pulzr-package-sdk's ABI): the
    module answers the same events a DeclarativePlanner does. Needs the
    `wasm` extra. The module may import `log` and `now`, nothing else: it
    plans requests, gateway-link makes them."""

    _modules = {}

    def __init__(self, manifest, directory, ref):
        self.ref = ref
        self.manifest = manifest
        self.directory = directory
        self.idle = manifest.get('idleSeconds')
        imports = set(manifest.get('imports') or [])
        if imports - {'log', 'now'}:
            raise RecipeError('A login recipe module imports log and now only.')

    def _instance(self):
        try:
            import hashlib

            from pulzr_host import Host, MemoryState
        except ImportError:
            raise RecipeError('WebAssembly recipes need the wasm extra (pulzr-pkg).') from None
        module = self._modules.get(self.ref)
        if module is None:
            wasm = (self.directory / self.manifest['module']).resolve()
            if self.directory.resolve() not in wasm.parents:
                raise RecipeError('The recipe module is outside its directory.')
            data = wasm.read_bytes()
            if hashlib.sha256(data).hexdigest() != self.manifest.get('sha256'):
                raise RecipeError('The recipe module does not match its sha256.')
            host = Host(max_fuel=int(self.manifest.get('limits', {}).get('fuel', 50_000_000)))
            module = host.load(data, self.manifest, name=self.ref)
            self._modules[self.ref] = module
        return module.instance(f'login/{self.ref}', state=MemoryState(), cache=None)

    def answer(self, event):
        answer = self._instance().call(event)
        if not isinstance(answer, dict):
            raise RecipeError('The recipe module answered with something that is not an object.')
        if 'request' in answer:
            _request_shape(answer['request'], 'request')
        return answer


# ── the device side ──────────────────────────────────────────────────────────

class Device:
    """One device's web UI, for signing in and out: its own cookie list,
    never a shared pool's."""

    def __init__(self, base_url, verify_name=None, cookies=None):
        self.base = base_url.rstrip('/')
        session, verify = device_http.session_for(verify_name, pooled=device_http.single())
        self.http = session
        self.verify = verify
        self.cookies = list(cookies or [])
        # When the whole exchange must be over (a sign-in sets it); unset, each
        # request has its own.
        self.deadline = None

    def request(self, method, path, *, headers=None, auth=None, timeout=20, **kwargs):
        deadline = self.deadline or time.monotonic() + 3 * timeout
        left = deadline - time.monotonic()
        if left <= 0:
            raise RecipeError('The device answered too slowly.')
        headers = dict(headers or {})
        cookie = jar.cookie_header(self.cookies, path.split('?')[0])
        if cookie:
            headers['Cookie'] = cookie
        response = self.http.request(method, self.base + path, headers=headers, auth=auth,
                                     allow_redirects=False, verify=self.verify,
                                     timeout=min(timeout, left), stream=True, **kwargs)
        try:
            # In chunks against the deadline: a device that trickles its answer
            # does not hold a worker for longer than the exchange may take.
            chunks, size = [], 0
            for chunk in response.raw.stream(16384, decode_content=True):
                chunks.append(chunk)
                size += len(chunk)
                if size >= MAX_BODY:
                    break
                if time.monotonic() > deadline:
                    raise RecipeError('The device answered too slowly.')
            body = b''.join(chunks)[:MAX_BODY]
        except urllib3.exceptions.ReadTimeoutError:
            # urllib3's own, from the body: as requests' kind, which callers handle.
            raise requests.ReadTimeout('The device stopped answering mid-body.') from None
        except urllib3.exceptions.HTTPError as e:
            raise requests.ConnectionError(f'The device broke off its answer ({type(e).__name__}).') from None
        finally:
            response.close()
        set_cookies = response.raw.headers.getlist('Set-Cookie') if hasattr(
            response.raw.headers, 'getlist') else []
        before = {c['name'] for c in self.cookies}
        jar.absorb(self.cookies, set_cookies, path.split('?')[0])
        new = {c['name'] for c in self.cookies} - before if set_cookies else set()
        return response, body.decode('utf-8', 'replace'), new


def _send(device, request, context):
    method = request.get('method', 'GET')
    path = render(request['path'], context, False)
    query = render(request.get('query') or {}, context, False)
    headers = render(request.get('headers') or {}, context, True)
    kwargs = {}
    if 'form' in request:
        kwargs['data'] = render(request['form'], context, True)
    elif 'json' in request:
        kwargs['json'] = render(request['json'], context, True)
    elif 'body' in request:
        kwargs['data'] = render(request['body'], context, True).encode()
        if request.get('contentType'):
            headers['Content-Type'] = request['contentType']
    return device.request(method, path, headers=headers, params=query or None, **kwargs)


class SignIn:
    """What a sign-in leaves for the session jar. No secret, except what a
    basic or digest device needs on every request (see `auth`)."""

    def __init__(self, cookies, auth=None, inject=None, logout=None, var=None, idle=None):
        self.cookies = cookies
        self.auth = auth
        self.inject = inject or {}
        self.logout = logout
        self.var = var or {}
        self.idle = idle


class Digest(HTTPDigestAuth):
    """requests' digest auth, primed from the jar so a request does not pay a
    401 first, and never resending a body it has already streamed. requests
    keeps digest state per thread; the latest is kept in `latest` too, since
    the request runs on a worker thread and the jar is updated from another."""

    def __init__(self, state):
        super().__init__(state['username'], state['password'])
        self.latest = {'type': 'digest', 'username': state['username'],
                       'password': state['password'], 'chal': dict(state.get('chal') or {}),
                       'nonce': state.get('nonce', ''), 'nc': state.get('nc', 0)}

    def init_per_thread_state(self):
        if not hasattr(self._thread_local, 'init'):
            super().init_per_thread_state()
            if self.latest['chal']:
                self._thread_local.chal = dict(self.latest['chal'])
                self._thread_local.last_nonce = self.latest['nonce']
                self._thread_local.nonce_count = self.latest['nc']

    def _remember(self):
        local = self._thread_local
        self.latest = {**self.latest, 'chal': dict(getattr(local, 'chal', None) or {}),
                       'nonce': getattr(local, 'last_nonce', ''),
                       'nc': getattr(local, 'nonce_count', 0)}

    def __call__(self, r):
        r = super().__call__(r)
        self._remember()
        return r

    def handle_401(self, r, **kwargs):
        if r.request.body is not None and self._thread_local.pos is None:
            return r
        answer = super().handle_401(r, **kwargs)
        self._remember()
        return answer

    def state(self):
        return dict(self.latest)


def basic_header(username, secret):
    return 'Basic ' + base64.b64encode(f'{username}:{secret}'.encode()).decode()


def sign_in(credential, device):
    """Sign in to the device; a SignIn, or LoginRefused. The credential's
    secret is dropped before this returns, whatever happens."""
    try:
        planner = resolve(credential)
        secret = credential.secret
        if credential.kind == 'basic':
            header = basic_header(credential.username, secret)
            probe = (planner.document.get('probe', '/') if planner else '/')
            response, _, _ = device.request('GET', probe, headers={'Authorization': header})
            if response.status_code in (401, 403):
                raise LoginRefused('The device refused the username and password.')
            return SignIn(device.cookies, auth={'type': 'basic', 'header': header},
                          idle=planner.idle if planner else None)
        if credential.kind == 'digest':
            digest = Digest({'username': credential.username, 'password': secret})
            probe = (planner.document.get('probe', '/') if planner else '/')
            response, _, _ = device.request('GET', probe, auth=digest)
            if response.status_code in (401, 403):
                raise LoginRefused('The device refused the username and password.')
            return SignIn(device.cookies, auth=digest.state(),
                          idle=planner.idle if planner else None)
        if credential.kind != 'form' or planner is None:
            raise RecipeError(f'A {credential.kind} credential does not sign in to a web UI.')

        context = {'credential': {'username': credential.username, 'secret': secret}, 'var': {}}
        event = {'event': 'login', 'step': 0, 'username': credential.username,
                 'response': None, 'vars': {}}
        deadline = time.monotonic() + LOGIN_SECONDS
        device.deadline = deadline
        for step in range(MAX_STEPS + 1):
            answer = planner.answer(event)
            if 'refused' in answer:
                raise LoginRefused(str(answer['refused'])[:200])
            if 'error' in answer:
                raise RecipeError(str(answer['error'])[:200])
            if 'done' in answer:
                done = answer['done'] or {}
                var = {k: str(v) for k, v in (done.get('vars') or event['vars']).items()}
                for value in var.values():
                    if secret in value:
                        raise RecipeError('A recipe variable holds the secret.')
                _finish_shape(done.get('inject'), done.get('logout'))
                return SignIn(device.cookies, inject=done.get('inject') or {},
                              logout=done.get('logout'), var=var, idle=planner.idle)
            if 'request' not in answer or time.monotonic() > deadline:
                raise RecipeError('The recipe did not finish.')
            context['var'] = {k: str(v) for k, v in (answer.get('vars') or {}).items()}
            response, body, new = _send(device, answer['request'], context)
            event = {'event': 'login', 'step': step + 1, 'username': credential.username,
                     'vars': context['var'],
                     'response': {'status': response.status_code,
                                  'headers': {k.lower(): redact(v, secret)
                                              for k, v in response.headers.items()},
                                  'body': redact(body, secret),
                                  # Some devices keep the password in a cookie.
                                  'cookies': {c['name']: redact(c['value'], secret)
                                              for c in device.cookies},
                                  'newCookies': sorted(new)}}
        raise RecipeError('The recipe took too many steps.')
    finally:
        credential.drop()


def session_headers(record, path):
    """What a jar record adds to a request: its cookies and its injected
    headers (Authorization for a basic device). Digest is an auth object,
    see digest_for."""
    headers = {}
    cookie = jar.cookie_header(record.get('cookies') or [], path)
    if cookie:
        headers['Cookie'] = cookie
    auth = record.get('auth') or {}
    if auth.get('type') == 'basic':
        headers['Authorization'] = auth['header']
    context = {'credential': {}, 'var': record.get('var') or {}}
    for name, value in ((record.get('inject') or {}).get('headers') or {}).items():
        try:
            headers[name] = render(value, context, False)
        except RecipeError:
            continue
    return headers


def digest_for(record):
    auth = record.get('auth') or {}
    return Digest(auth) if auth.get('type') == 'digest' else None


def sign_out(record, device):
    """The recipe's logout, when it has one. True when one was sent."""
    plan = record.get('logout')
    if not plan:
        return False
    context = {'credential': {}, 'var': record.get('var') or {}}
    request = dict(plan)
    headers = render(request.get('headers') or {}, context, False)
    headers.update({k: v for k, v in session_headers(record, plan['path']).items()
                    if k != 'Cookie'})
    request['headers'] = headers
    try:
        _send(device, request, context)
    except (requests.RequestException, RecipeError) as e:
        log.info('sign-out failed: %s', type(e).__name__)
        return False
    return True
