"""Signing in to a device's web UI: basic, digest, and login recipes.

gateway-link carries no vendor code. How a device signs in is a login recipe
in pulzr-package-sdk's integration format (docs/recipes.md): a manifest's
`login` entry, a `form` of declared HTTP steps, a `wasm` one the package's
module answers step by step, or a `telnet` console's prompts. gateway-link
makes every request, through the tunnel and its own guard; a module never
touches the network and never holds a credential.

    credential block       recipe used
    ---------------------  ----------------------------------------------
    recipeDocument {...}   that recipe (form or telnet; no module inline)
    recipe "vendor/x@1"    RECIPE_DIR/vendor/x@1.json, an integration
      "vendor/x@1#id"      manifest: the recipe named, or the first whose
                           `match` fits the target
    kind form, neither     plain form login: POST form.path with
                           form.usernameField and form.passwordField
    kind basic or digest   a probe of `/` with the credential (no recipe)

A recipe names the credentials it uses: gateway-link has `username` and
`password` (the stored secret). The manifest's `credentials` schema says
which are secret (`writeOnly` or `format: password`; marking none makes all
secret); an inline recipe's `username` is not. A secret never goes in a
path, a session, a logout or what a module reads, nor does what a template
made of it reads back (basic:, b64:, urlenc:, json:). This executor follows
pulzr-codec's login.rs, the platform's own, step for step.
"""

import base64
import hashlib
import json
import logging
import os
import re
import time
import zlib
from pathlib import Path
from urllib.parse import quote

import requests
import urllib3
from requests.auth import HTTPDigestAuth

from . import device_http, jar

log = logging.getLogger(__name__)

RECIPE_DIR = os.getenv('RECIPE_DIR', '').strip()
MAX_STEPS = 16
MAX_REQUESTS = 8
MAX_BODY = 1024 * 1024
MAX_PROMPT = 64
LOGIN_SECONDS = 60
METHODS = ('GET', 'POST', 'PUT', 'PATCH', 'DELETE')
LOGIN_PROMPTS = ('login:', 'user name:')
PASSWORD_PROMPTS = ('password:',)
# What gateway-link can give a recipe: the stored credential's two fields.
FIELDS = ('username', 'password')
_FUNCS = (('md5hex:', 'md5'), ('sha1hex:', 'sha1'), ('sha256hex:', 'sha256'), ('b64:', 'b64'),
          ('urlenc:', 'urlenc'), ('json:', 'json'))
_IDENT = re.compile(r'[a-z_][a-z0-9_]{0,63}')
_RECIPE_ID = re.compile(r'[a-z_][a-z0-9_-]{0,63}')
_HEADER = re.compile(r'^[A-Za-z0-9-]{1,64}$')
_FORBIDDEN_HEADERS = {'host', 'content-length', 'transfer-encoding', 'connection'}
_REDIRECTS = range(300, 400)


class RecipeError(ValueError):
    """The recipe cannot be used: the caller's or the package's to fix."""


class LoginRefused(Exception):
    """The device did not take the credential."""


# ── templates (login.rs: parse_expr, eval, render) ───────────────────────────

def _ident(s):
    return isinstance(s, str) and _IDENT.fullmatch(s) is not None


def is_path(p):
    return (isinstance(p, str) and p.startswith('/') and not p.startswith('//')
            and not any(c in p for c in '\r\n\\'))


def _expr(s):
    """A placeholder's inside, parsed: ('basic', user, password),
    ('apply', func, expr) or ('terms', [(kind, value), ...])."""
    s = s.strip()
    if s.startswith('basic:'):
        u, sep, p = s[len('basic:'):].partition(':')
        if sep and _ident(u) and _ident(p):
            return ('basic', u, p)
    for prefix, func in _FUNCS:
        if s.startswith(prefix):
            return ('apply', func, _expr(s[len(prefix):]))
    terms, rest = [], s
    while rest:
        if rest.startswith("'"):
            end = rest.find("'", 1)
            if end < 0:
                raise RecipeError("a literal without its closing '")
            terms.append(('literal', rest[1:end]))
            rest = rest[end + 1:].lstrip()
            continue
        word, _, rest = rest.partition(' ')
        rest = rest.lstrip()
        if word.startswith('credential.') and _ident(word[len('credential.'):]):
            terms.append(('credential', word[len('credential.'):]))
        elif word.startswith('var.') and _ident(word[len('var.'):]):
            terms.append(('var', word[len('var.'):]))
        else:
            raise RecipeError(f'{{{{{s}}}}} is not a placeholder')
    if not terms:
        raise RecipeError('an empty placeholder')
    return ('terms', terms)


def _template(t):
    if not isinstance(t, str):
        raise RecipeError('a template is text')
    out, rest = [], t
    while '{{' in rest:
        i = rest.index('{{')
        if i:
            out.append(rest[:i])
        after = rest[i + 2:]
        if '}}' not in after:
            raise RecipeError('a placeholder without its }}')
        out.append(_expr(after[:after.index('}}')]))
        rest = after[after.index('}}') + 2:]
    if rest:
        out.append(rest)
    return out


def _named(e, out):
    if e[0] == 'terms':
        out.extend(v for k, v in e[1] if k == 'credential')
    elif e[0] == 'basic':
        out.extend(e[1:])
    else:
        _named(e[2], out)


def vars_in(t):
    """The captured values a template uses, in order."""
    out = []

    def walk(e):
        if e[0] == 'terms':
            out.extend(v for k, v in e[1] if k == 'var')
        elif e[0] != 'basic':
            walk(e[2])

    for piece in _template(t):
        if not isinstance(piece, str):
            walk(piece)
    return out


def _uses_known(r, at, known, missing):
    """Every {{var.x}} in a request's path, headers and body is in `known`."""
    parts = [('path', r.get('path'))] + [('a header', v) for v in (r.get('headers') or {}).values()]
    if r.get('body') is not None:
        parts.append(('body', r['body']))
    for what, t in parts:
        for v in vars_in(t) if isinstance(t, str) else ():
            if v not in known:
                raise RecipeError(f'{at}: {what} uses var {v}, which {missing}')


def _captured(steps):
    return {name for s in steps for name in (s.get('capture') or {})}


def credentials_in(t):
    out = []
    for piece in _template(t):
        if not isinstance(piece, str):
            _named(piece, out)
    return out


def urlenc(data):
    return ''.join(chr(c) if chr(c).isascii() and (chr(c).isalnum() or chr(c) in '-._~')
                   else f'%{c:02X}' for c in data)


class Secrets:
    """What a login keeps out of what it hands on: the secret credentials'
    values of four characters or more, and what a template made of them
    reads back."""

    def __init__(self, creds, public):
        self.names = {k for k in creds if k not in public}
        self.values = []
        for k, v in creds.items():
            if k in self.names:
                self.add(v)

    def add(self, value):
        if value and len(value) >= 4 and value not in self.values:
            self.values.append(value)
            self.values.sort(key=len, reverse=True)

    def scrub(self, text):
        for value in self.values:
            text = text.replace(value, '[credential]')
        return text

    def holds(self, text):
        return any(value in text for value in self.values)


def _eval(e, creds, var, secrets):
    """An expression's bytes, and whether they hold a secret."""
    if e[0] == 'terms':
        out, held = b'', False
        for kind, value in e[1]:
            if kind == 'credential':
                if value not in creds:
                    raise RecipeError(f'no credential {value}')
                held |= value in secrets.names
                out += creds[value].encode()
            elif kind == 'var':
                if value not in var:
                    raise RecipeError(f'nothing captured as {value}')
                out += var[value].encode()
            else:
                out += value.encode()
        return out, held
    if e[0] == 'basic':
        for name in e[1:]:
            if name not in creds:
                raise RecipeError(f'no credential {name}')
        out = base64.b64encode(f'{creds[e[1]]}:{creds[e[2]]}'.encode()).decode()
        held = e[1] in secrets.names or e[2] in secrets.names
        if held:
            secrets.add(out)
        return out.encode(), held
    inner, held = _eval(e[2], creds, var, secrets)
    func = e[1]
    if func in ('md5', 'sha1', 'sha256'):
        # A digest does not give the secret back.
        return hashlib.new(func, inner).hexdigest().encode(), False
    if func == 'b64':
        out = base64.b64encode(inner).decode()
    elif func == 'json':
        # A JSON string's inside, without its quotes: "{{json:credential.password}}".
        try:
            out = json.dumps(inner.decode(), ensure_ascii=False)[1:-1]
        except UnicodeDecodeError:
            raise RecipeError('json: takes text') from None
    else:
        out = urlenc(inner)
    if held:
        secrets.add(out)
    return out.encode(), held


def render(t, creds, var, secrets):
    out = b''
    for piece in _template(t):
        out += piece.encode() if isinstance(piece, str) else _eval(piece, creds, var, secrets)[0]
    return out.decode('utf-8', 'replace')


# ── checking a recipe (login.rs: Recipe::validate, beyond the schema) ────────

def _strings(value, what):
    if value is None:
        return {}
    if not isinstance(value, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in value.items()):
        raise RecipeError(f'{what} are an object of text')
    return value


def _headers(value, what):
    value = _strings(value, what)
    for name in value:
        if not _HEADER.match(name) or name.lower() in _FORBIDDEN_HEADERS:
            raise RecipeError(f'{what}: {name} is not a header a recipe sets')
    return value


def _statuses(value, what):
    if value is not None and not (isinstance(value, list) and all(
            isinstance(c, int) and not isinstance(c, bool) and 100 <= c <= 599 for c in value)):
        raise RecipeError(f'{what} is a list of status codes')


def _only(value, keys, what):
    if not isinstance(value, dict):
        raise RecipeError(f'{what} is an object')
    extra = set(value) - set(keys)
    if extra:
        raise RecipeError(f'{what} has no {", ".join(sorted(extra))}')
    return value


def _request(r, at, named):
    method = r.get('method', 'GET')
    if method not in METHODS:
        raise RecipeError(f'{at}: {method} is not a method a recipe uses')
    if not is_path(r.get('path')):
        raise RecipeError(f'{at}: path is a path on the device, starting with /')
    if credentials_in(r['path']):
        raise RecipeError(f'{at}: path may not hold a credential')
    for v in _headers(r.get('headers'), f'{at}: headers').values():
        named(v, f'{at}: a header')
    if r.get('body') is not None:
        if not isinstance(r['body'], str):
            raise RecipeError(f'{at}: body is text')
        named(r['body'], f'{at}: body')


def _check_steps(steps, where, named):
    """Form steps (a form's, a rotation's), beyond their shape's type."""
    for i, s in enumerate(steps):
        at = f'{where} {i}'
        _only(s, ('method', 'path', 'headers', 'body', 'capture', 'expect'), at)
        _request(s, at, named)
        capture = s.get('capture') or {}
        if not isinstance(capture, dict):
            raise RecipeError(f'{at}: capture is an object')
        for name, c in capture.items():
            if not _ident(name):
                raise RecipeError(f"{at}: {name!r} is not a capture's name")
            _only(c, ('from', 'after', 'before', 'pointer', 'name'), f'{at}: capture {name}')
            frm = c.get('from')
            ok = {'body': 'after' in c and 'before' in c, 'json': 'pointer' in c,
                  'header': 'name' in c, 'cookie': 'name' in c,
                  'location': ('after' in c) == ('before' in c)}.get(frm, False)
            if not ok or not all(isinstance(v, str) and v for k, v in c.items()
                                 if k in ('after', 'before', 'name')) or (
                    'pointer' in c and not (isinstance(c['pointer'], str)
                                            and (c['pointer'] == '' or c['pointer'].startswith('/')))):
                raise RecipeError(f'{at}: capture {name}: body takes after and before, json a '
                                  'pointer, header and cookie a name, location after and before '
                                  'or neither')
        expect = _only(s.get('expect') or {}, ('status', 'cookie', 'body', 'not_body'),
                       f'{at}: expect')
        _statuses(expect.get('status'), f'{at}: expect.status')
        for key in ('cookie', 'body', 'not_body'):
            if key in expect and not isinstance(expect[key], str):
                raise RecipeError(f'{at}: expect.{key} is text')


def check(r, declared=None):
    """One recipe, checked, or RecipeError. `declared` is the manifest's
    credential fields, when there is a manifest."""
    _only(r, ('id', 'title', 'match', 'credentials', 'form', 'wasm', 'telnet', 'check', 'expired',
              'logout', 'rotate'), 'a recipe')
    if not isinstance(r.get('id'), str) or not _RECIPE_ID.fullmatch(r['id']):
        raise RecipeError(f'{r.get("id")!r} is not a recipe id')
    if sum(k in r for k in ('form', 'wasm', 'telnet')) != 1:
        raise RecipeError('a recipe is a form, a wasm or a telnet one, exactly one')
    names = r.get('credentials') or []
    if not isinstance(names, list) or not all(_ident(n) for n in names) or len(set(names)) < len(names):
        raise RecipeError('credentials is a list of field names')
    for name in names:
        if declared is not None and name not in declared:
            raise RecipeError(f'names credential {name}, which credentials does not declare')

    def named(t, what):
        for c in credentials_in(t):
            if c not in names:
                raise RecipeError(f'{what} uses credential {c}, which the recipe does not name')

    def none(t, what):
        if credentials_in(t):
            raise RecipeError(f'{what} may not hold a credential')

    match = _only(r.get('match') or {}, ('scheme', 'port', 'path'), 'match')
    if match.get('scheme') not in (None, 'http', 'https', 'telnet') or (
            'port' in match and not (isinstance(match['port'], int) and 0 < match['port'] < 65536)) or (
            'path' in match and not is_path(match['path'])):
        raise RecipeError('match is a scheme (http, https, telnet), a port and a path')
    telnet = r.get('telnet')
    if telnet is not None:
        _only(telnet, ('user', 'password', 'login_prompt', 'password_prompt', 'success', 'failure'),
              'telnet')
        for what in ('user', 'password'):
            if not isinstance(telnet.get(what), str):
                raise RecipeError(f'telnet: {what} is a template')
            named(telnet[what], f'telnet: {what}')
        for what in ('login_prompt', 'password_prompt', 'success', 'failure'):
            p = telnet.get(what)
            if p is not None and (not isinstance(p, str) or not p.strip() or len(p) > MAX_PROMPT):
                raise RecipeError(f'telnet: {what} is 1 to {MAX_PROMPT} characters')
        if 'check' in r or 'expired' in r or 'logout' in r or 'rotate' in r:
            raise RecipeError("a telnet recipe has no check, expired, logout or rotate: those are HTTP's")
    if r.get('wasm') is not None and r['wasm'] != {}:
        raise RecipeError('wasm is {} for now')
    form = r.get('form')
    if form is not None:
        _only(form, ('steps', 'session'), 'form')
        steps = form.get('steps')
        if not isinstance(steps, list) or not 1 <= len(steps) <= MAX_STEPS:
            raise RecipeError(f'a form has 1 to {MAX_STEPS} steps')
        _check_steps(steps, 'step', named)
        session = _only(form.get('session') or {}, ('cookies', 'headers'), 'session')
        if 'cookies' in session and not isinstance(session['cookies'], bool):
            raise RecipeError('session.cookies is true or false')
        for v in _headers(session.get('headers'), 'session.headers').values():
            none(v, 'a session header')
    probe = r.get('check')
    if probe is not None:
        _only(probe, ('method', 'path', 'status'), 'check')
        if probe.get('method', 'GET') not in METHODS:
            raise RecipeError(f'check: {probe.get("method")} is not a method a recipe uses')
        if not is_path(probe.get('path')):
            raise RecipeError('check: path is a path on the device, starting with /')
        none(probe['path'], 'check: path')
        _statuses(probe.get('status'), 'check.status')
    expired = r.get('expired')
    if expired is not None:
        _only(expired, ('status', 'location', 'body'), 'expired')
        _statuses(expired.get('status'), 'expired.status')
        for key in ('location', 'body'):
            if key in expired and not isinstance(expired[key], str):
                raise RecipeError(f'expired.{key} is text')
    # gateway-link's own, until the format has one: steps run on a signed-in
    # session that set the device's new password, which their templates name
    # as {{credential.new_password}}; then a sign-in with it proves it.
    rotate = r.get('rotate')
    if rotate is not None:
        if 'form' not in r:
            raise RecipeError('rotate is for form recipes only')
        if 'check' not in r:
            raise RecipeError('rotate needs a check: it proves the new password')
        if 'new_password' in names:
            raise RecipeError("new_password is the platform's to make, not a credential a recipe names")
        _only(rotate, ('steps', 'password'), 'rotate')
        steps = rotate.get('steps')
        if not isinstance(steps, list) or not 1 <= len(steps) <= MAX_STEPS:
            raise RecipeError(f'rotate has 1 to {MAX_STEPS} steps')

        def named_or_new(t, what):
            for c in credentials_in(t):
                if c not in names and c != 'new_password':
                    raise RecipeError(f'{what} uses credential {c}, which the recipe does not name')

        _check_steps(steps, 'rotate: step', named_or_new)
        known = _captured(r['form']['steps'])
        for i, step in enumerate(steps):
            _uses_known(step, f'rotate: step {i}', known, 'no step before it captures')
            known |= _captured([step])
        policy = _only(rotate.get('password') or {}, ('length', 'symbols'), 'rotate.password')
        length = policy.get('length', 24)
        if not isinstance(length, int) or isinstance(length, bool) or not 12 <= length <= 64:
            raise RecipeError('rotate: password.length is 12 to 64')
        if not isinstance(policy.get('symbols', False), bool):
            raise RecipeError('rotate: password.symbols is true or false')
    # gateway-link's own, until the format has one: run on close, with what
    # the steps captured, never a credential.
    logout = r.get('logout')
    if logout is not None:
        _only(logout, ('method', 'path', 'headers', 'body'), 'logout')
        _request(logout, 'logout', none)
        # A wasm sign-in captures nothing, so its logout may use no var.
        steps = r['form']['steps'] if 'form' in r else []
        _uses_known(logout, 'logout', _captured(steps), 'no form step captures')
    return r


def public_credentials(manifest):
    """The credentials a manifest describes and does not mark secret. A
    manifest that marks none has every one secret."""
    props = ((manifest or {}).get('credentials') or {}).get('properties')
    if not isinstance(props, dict):
        return set()

    def marked(p):
        return isinstance(p, dict) and (p.get('writeOnly') is True or p.get('format') == 'password')

    if not any(marked(p) for p in props.values()):
        return set()
    return {k for k, p in props.items() if not marked(p)}


def check_manifest(manifest):
    """An integration manifest's login recipes, checked, or RecipeError."""
    if not isinstance(manifest, dict) or manifest.get('schema') != 1:
        raise RecipeError('An integration manifest has "schema": 1.')
    login = manifest.get('login')
    if not isinstance(login, list) or not 1 <= len(login) <= 8:
        raise RecipeError('An integration manifest has 1 to 8 login recipes.')
    props = ((manifest.get('credentials') or {}).get('properties'))
    declared = set(props) if isinstance(props, dict) else set()
    if 'new_password' in declared:
        raise RecipeError("credentials declares new_password, which is the platform's to make")
    seen = set()
    for i, r in enumerate(login):
        try:
            check(r, declared)
        except RecipeError as e:
            raise RecipeError(f'login/{i}: {e}') from None
        if r['id'] in seen:
            raise RecipeError(f'login/{i}: a second recipe {r["id"]}')
        seen.add(r['id'])
        if 'wasm' in r and not isinstance(manifest.get('module'), dict):
            raise RecipeError(f'login/{i}: a wasm recipe needs the module')
    return manifest


def check_answer(answer):
    """What gateway-link refuses in a module's answer to a login step, or
    None (pulzr_pkg.login.check_answer, word for word)."""
    login = answer.get('login') if isinstance(answer, dict) else None
    if not isinstance(login, dict):
        return 'a login answer is {"login": {...}}'
    if sum(k in login for k in ('requests', 'session', 'error')) != 1:
        return 'login has exactly one of requests, session and error'
    if 'error' in login:
        return None
    if 'requests' in login:
        reqs = login['requests']
        if not isinstance(reqs, list) or not 1 <= len(reqs) <= MAX_REQUESTS:
            return f'login.requests is 1 to {MAX_REQUESTS} requests'
        for r in reqs:
            if not isinstance(r, dict):
                return 'a login request is an object'
            method = r.get('method', 'GET')
            if not isinstance(method, str):
                return "a login request's method is text"
            if method not in METHODS:
                return f'{method} is not a request a login makes'
            if not is_path(r.get('path')):
                return 'a login request is a path on the device, starting with /'
            if r.get('body') is not None and not isinstance(r['body'], str):
                return "a login request's body is text"
            headers = r.get('headers')
            if headers is not None:
                if not isinstance(headers, dict):
                    return "a login request's headers are an object"
                if not all(isinstance(x, str) for x in headers.values()):
                    return "a login request's headers are text"
        return None
    session = login['session']
    if not isinstance(session, dict):
        return 'login.session is an object'
    cookies = session.get('cookies')
    if cookies is not None and not isinstance(cookies, bool) and not (
            isinstance(cookies, list) and all(
                isinstance(c, dict) and isinstance(c.get('name'), str) and isinstance(c.get('value'), str)
                and isinstance(c.get('path'), (str, type(None))) for c in cookies)):
        return 'session.cookies is true or [{name, value, path?}]'
    headers = session.get('headers')
    if headers is not None:
        if not isinstance(headers, dict):
            return 'session.headers are an object'
        if not all(isinstance(x, str) for x in headers.values()):
            return 'session.headers are text'
    return None


# ── finding the recipe ───────────────────────────────────────────────────────

class Chosen:
    """A recipe ready to run: the recipe, which credentials are public, and
    for a wasm one the manifest and where its module lies."""

    def __init__(self, recipe, public, manifest=None, directory=None, ref=None, plain=False):
        self.recipe = recipe
        self.plain = plain
        self.public = public
        self.manifest = manifest
        self.directory = directory
        self.ref = ref or f'inline/{recipe["id"]}'


def plain_form(form):
    """The plain form login: the page first, for its cookies, then the post.
    A post that sets no new cookie did not sign in."""
    path = form.get('path', '/login')
    user = quote(form.get('usernameField', 'username'), safe='')
    password = quote(form.get('passwordField', 'password'), safe='')
    return check({'id': 'form', 'credentials': ['username', 'password'], 'form': {'steps': [
        {'method': 'GET', 'path': path},
        {'method': 'POST', 'path': path,
         'headers': {'Content-Type': 'application/x-www-form-urlencoded'},
         'body': f'{user}={{{{urlenc:credential.username}}}}&{password}={{{{urlenc:credential.password}}}}',
         'expect': {'status': [200, 201, 204, 301, 302, 303, 307, 308]}}]}})


def load(ref):
    """The integration manifest a package installed as `ref` (vendor/x@1),
    checked, and the directory its module lies in."""
    if not RECIPE_DIR:
        raise RecipeError('No recipes are installed here (RECIPE_DIR).')
    base = Path(RECIPE_DIR).resolve()
    path = (base / f'{ref}.json').resolve()
    if base not in path.parents or not path.is_file():
        raise RecipeError(f'No recipe {ref} is installed.')
    try:
        manifest = json.loads(path.read_text())
    except (OSError, ValueError):
        raise RecipeError(f'Recipe {ref} is not a JSON document.') from None
    try:
        return check_manifest(manifest), path.parent
    except RecipeError as e:
        raise RecipeError(f'Recipe {ref}: {e}') from None


def _fits(r, scheme, port):
    m = r.get('match') or {}
    return m.get('scheme', scheme) == scheme and m.get('port', port) == port


def choose(credential, scheme, port):
    """The recipe for this credential on scheme://…:port, or None for a bare
    basic, digest or telnet sign-in."""
    telnet = scheme == 'telnet'
    if credential.kind in ('basic', 'digest'):
        if credential.recipe_document is not None or credential.recipe:
            raise RecipeError('Basic and digest sign in by themselves: they take no recipe.')
        return None
    if credential.recipe_document is not None:
        r = check(credential.recipe_document)
        if 'wasm' in r:
            raise RecipeError('A wasm recipe runs its package\'s module: name it, do not send it.')
        chosen = Chosen(r, {'username'})
    elif credential.recipe:
        ref, _, want = credential.recipe.partition('#')
        manifest, directory = load(ref)
        found = [r for r in manifest['login'] if (r['id'] == want if want else _fits(r, scheme, port))
                 and ('telnet' in r) == telnet]
        if not found:
            raise RecipeError(f'Recipe {credential.recipe} has no {"telnet" if telnet else "web"} '
                              f'login for {scheme} port {port}.')
        chosen = Chosen(found[0], public_credentials(manifest), manifest, directory, ref)
    elif credential.kind == 'form':
        return Chosen(plain_form(credential.form), {'username'}, plain=True)
    else:
        return None
    if ('telnet' in chosen.recipe) != telnet:
        raise RecipeError(f'This recipe is for {"telnet" if "telnet" in chosen.recipe else "a web UI"}.')
    if credential.kind not in ('telnet' if telnet else 'form',):
        raise RecipeError(f'A {credential.kind} credential does not use this recipe.')
    missing = set(chosen.recipe.get('credentials') or []) - set(FIELDS)
    if missing:
        raise RecipeError(f'gateway-link gives a recipe {" and ".join(FIELDS)}, not '
                          f'{", ".join(sorted(missing))}.')
    return chosen


def _creds(chosen, credential):
    """The credentials the recipe names, and only those, with their secrets."""
    have = {'username': credential.username or '', 'password': credential.secret}
    creds = {k: have[k] for k in chosen.recipe.get('credentials') or [] if k in have}
    return creds, Secrets(creds, chosen.public)


# ── running one (login.rs: run_form, run_wasm, run) ──────────────────────────

def _response(response, body):
    """A response as a module reads it: headers lower-cased, repeats joined."""
    headers = {}
    for k, v in (response.raw.headers.items() if hasattr(response.raw, 'headers') else
                 response.headers.items()):
        k = k.lower()
        headers[k] = f'{headers[k]}, {v}' if k in headers else v
    return {'status': response.status_code, 'headers': headers, 'body': body}


def _pointer(value, pointer):
    if pointer == '':
        return value
    for part in pointer.split('/')[1:]:
        part = part.replace('~1', '/').replace('~0', '~')
        if isinstance(value, list):
            if not part.isdigit() or int(part) >= len(value):
                return None
            value = value[int(part)]
        elif isinstance(value, dict) and part in value:
            value = value[part]
        else:
            return None
    return value


def _between(text, after, before):
    start = text.find(after)
    if start < 0:
        return None
    start += len(after)
    end = text.find(before, start)
    return None if end < 0 else text[start:end]


def _capture(c, response, body, cookies):
    frm = c['from']
    if frm == 'body':
        return _between(body, c['after'], c['before'])
    if frm == 'json':
        try:
            value = _pointer(json.loads(body), c['pointer'])
        except ValueError:
            return None
        if value is None:
            return None
        return value if isinstance(value, str) else json.dumps(value, separators=(',', ':'))
    if frm == 'header':
        return response.headers.get(c['name'])
    if frm == 'cookie':
        return next((k['value'] for k in cookies if k['name'] == c['name']), None)
    location = response.headers.get('location')
    if location is None:
        return None
    return _between(location, c['after'], c['before']) if 'after' in c else location


def _status_ok(want, got):
    return got in want if want else 200 <= got < 400


def _send(device, method, path, headers, body):
    return device.request(method, path, headers=headers,
                          data=body.encode() if body is not None else None)


def _run_form(chosen, device, creds, secrets, plain=False):
    form = chosen.recipe['form']
    var = _run_steps(form['steps'], device, creds, secrets, {}, 'step', plain)
    session = form.get('session') or {}
    headers = {k: render(v, creds, var, secrets) for k, v in (session.get('headers') or {}).items()}
    cookies = list(device.cookies) if session.get('cookies', True) else []
    return cookies, headers, var


def _run_steps(steps, device, creds, secrets, var, where='step', plain=False):
    """Form steps on the device, in order: what they captured, or
    LoginRefused at the first that failed its expect."""
    var = dict(var)
    for i, s in enumerate(steps):
        at = f'{where} {i}'
        path = render(s['path'], creds, var, secrets)
        # A capture can make `/{{var.x}}` another origin, or echo a secret.
        if not is_path(path):
            raise RecipeError(f'{at}: the path is not one on the device')
        if secrets.holds(path):
            raise RecipeError(f'{at}: a path may not hold a credential')
        headers = {k: render(v, creds, var, secrets) for k, v in (s.get('headers') or {}).items()}
        body = render(s['body'], creds, var, secrets) if s.get('body') is not None else None
        response, text, new = _send(device, s.get('method', 'GET'), path, headers, body)
        expect = s.get('expect') or {}
        if not _status_ok(expect.get('status'), response.status_code):
            raise LoginRefused(f'{at}: status {response.status_code}')
        if expect.get('cookie') and not any(c['name'] == expect['cookie'] for c in device.cookies):
            raise LoginRefused(f'{at}: no cookie {expect["cookie"]}')
        change = where.startswith('rotate')
        if expect.get('body') and expect['body'] not in text:
            raise LoginRefused(f'{at}: the page is not the one a '
                               f'{"password change" if change else "sign-in"} leads to')
        if expect.get('not_body') and expect['not_body'] in text:
            raise LoginRefused(f'{at}: the device refused the '
                               f'{"password change" if change else "sign-in"}')
        if plain and i == len(steps) - 1 and not new:
            raise LoginRefused(f'{at}: the device set no session cookie')
        for name, c in (s.get('capture') or {}).items():
            got = _capture(c, response, text, device.cookies)
            if got is None:
                raise LoginRefused(f'{at}: nothing to capture as {name}')
            var[name] = got
    return var


class _Module:
    """A package's login module, loaded once per recipe ref (pulzr_host:
    the `wasm` extra)."""

    _loaded = {}

    @classmethod
    def get(cls, chosen):
        try:
            from pulzr_host import Host
        except ImportError:
            raise RecipeError('WebAssembly recipes need the wasm extra (pulzr-pkg).') from None
        spec = chosen.manifest['module']
        key = (chosen.ref, spec.get('sha256'))
        module = cls._loaded.get(key)
        if module is None:
            name = spec.get('module')
            if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9._-]+\.wasm', name):
                raise RecipeError('The recipe module is named like name.wasm.')
            wasm = (chosen.directory / name).resolve()
            if chosen.directory.resolve() not in wasm.parents or not wasm.is_file():
                raise RecipeError('The recipe module is not installed beside its manifest.')
            data = wasm.read_bytes()
            if hashlib.sha256(data).hexdigest() != spec.get('sha256'):
                raise RecipeError('The recipe module does not match its sha256.')
            host = Host(max_fuel=int((spec.get('limits') or {}).get('fuel') or 50_000_000))
            try:
                module = host.load(data, spec, name=chosen.ref)
            except Exception as e:      # noqa: BLE001 -- pulzr_host's LoadError, wasmtime's
                raise RecipeError(f'The recipe module does not load: {type(e).__name__}') from None
            cls._loaded[key] = module
        return module

    @classmethod
    def sealed(cls, chosen):
        """An instance made for one login and dropped after it: its state
        is its own and empty, and its pz.http reaches nothing."""
        from pulzr_host import MemoryState
        from pulzr_host.http import Http
        instance = cls.get(chosen).instance(f'login/{chosen.ref}', state=MemoryState())
        if instance._http is not None:
            instance._http = Http([])
        return instance


def _run_wasm(chosen, device, creds, secrets, origin):
    instance = _Module.sealed(chosen)
    responses = []
    names = list(creds)
    for step in range(MAX_STEPS):
        event = {'event': 'login', 'recipe': chosen.recipe['id'], 'origin': origin,
                 'credentials': names, 'step': step, 'responses': responses}
        try:
            answer = instance.call(event)
        except Exception as e:          # noqa: BLE001 -- a trap, fuel, a bad answer
            raise RecipeError(f'step {step}: the module failed: {type(e).__name__}') from None
        refused = check_answer(answer)
        if refused:
            raise RecipeError(f'step {step}: {refused}')
        login = answer['login']
        if 'error' in login:
            raise LoginRefused(f'step {step}: {login["error"]}'[:200])
        if 'session' in login:
            session = login['session']
            cookies = session.get('cookies')
            if cookies is True:
                cookies = list(device.cookies)
            elif isinstance(cookies, list):
                cookies = [{'name': c['name'], 'value': c['value'], 'path': c.get('path') or '/'}
                           for c in cookies]
            else:
                cookies = []
            return cookies, dict(session.get('headers') or {}), {}
        responses = []
        for r in login['requests']:
            if credentials_in(r['path']):
                raise RecipeError(f'step {step}: a path may not hold a credential')
            headers = {k: render(v, creds, {}, secrets) for k, v in (r.get('headers') or {}).items()}
            for name in headers:
                if not _HEADER.match(name) or name.lower() in _FORBIDDEN_HEADERS:
                    raise RecipeError(f'step {step}: {name} is not a header a login sets')
            body = render(r['body'], creds, {}, secrets) if r.get('body') is not None else None
            response, text, _ = _send(device, r.get('method', 'GET'), r['path'], headers, body)
            seen = _response(response, text)
            responses.append({'status': seen['status'],
                              'headers': {k: secrets.scrub(v) for k, v in seen['headers'].items()},
                              'body': secrets.scrub(seen['body'])})
    raise RecipeError(f'no session after {MAX_STEPS} steps')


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
        if cookie and not any(k.lower() == 'cookie' for k in headers):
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


class SignIn:
    """What a sign-in leaves for the session jar. No secret, except what a
    basic or digest device needs on every request (see `auth`)."""

    def __init__(self, cookies, auth=None, headers=None, logout=None, var=None, expired=None):
        self.cookies = cookies
        self.auth = auth
        self.headers = headers or {}
        self.logout = logout
        self.var = var or {}
        self.expired = expired


def basic_header(username, secret):
    return 'Basic ' + base64.b64encode(f'{username}:{secret}'.encode()).decode()


def sign_in(credential, device, scheme, port):
    """Sign in to the device; a SignIn, or LoginRefused. The credential's
    secret is dropped before this returns, whatever happens. Errors are
    worded with every credential value replaced."""
    creds, secrets = {}, Secrets({}, set())
    try:
        chosen = choose(credential, scheme, port)
        if credential.kind == 'basic':
            header = basic_header(credential.username, credential.secret)
            response, _, _ = device.request('GET', '/', headers={'Authorization': header})
            if response.status_code in (401, 403):
                raise LoginRefused('The device refused the username and password.')
            return SignIn(device.cookies, auth={'type': 'basic', 'header': header})
        if credential.kind == 'digest':
            digest = Digest({'username': credential.username, 'password': credential.secret})
            response, _, _ = device.request('GET', '/', auth=digest)
            if response.status_code in (401, 403):
                raise LoginRefused('The device refused the username and password.')
            return SignIn(device.cookies, auth=digest.state())
        if chosen is None or 'form' not in chosen.recipe and 'wasm' not in chosen.recipe:
            raise RecipeError(f'A {credential.kind} credential does not sign in to a web UI.')
        creds, secrets = _creds(chosen, credential)
        device.deadline = time.monotonic() + LOGIN_SECONDS
        if 'form' in chosen.recipe:
            cookies, headers, var = _run_form(chosen, device, creds, secrets, plain=chosen.plain)
        else:
            cookies, headers, var = _run_wasm(chosen, device, creds, secrets, device.base)
        if any(secrets.holds(c['value']) for c in cookies) or any(
                secrets.holds(v) for v in headers.values()) or any(
                secrets.holds(v) for v in var.values()):
            raise RecipeError('the session holds a credential; refused')
        for name in headers:
            if not _HEADER.match(name) or name.lower() in _FORBIDDEN_HEADERS | {'cookie'}:
                raise RecipeError(f'the session sets {name}, which a session may not')
        probe = chosen.recipe.get('check')
        if probe is not None:
            record = {'cookies': cookies, 'headers': headers}
            sent = session_headers(record, probe['path'])
            saved, device.cookies = device.cookies, []
            try:
                response, _, _ = device.request(probe.get('method', 'GET'), probe['path'], headers=sent)
            finally:
                device.cookies = saved
            if not _status_ok(probe.get('status'), response.status_code):
                raise LoginRefused(f'check: status {response.status_code}: the session does not work')
        logout = chosen.recipe.get('logout')
        return SignIn(cookies, headers=headers, logout=logout, var=var if logout else {},
                      expired=chosen.recipe.get('expired') or {'status': [401]})
    except (LoginRefused, RecipeError) as e:
        text = secrets.scrub(str(e))
        for value in sorted((v for v in creds.values() if len(v) >= 4), key=len, reverse=True):
            text = text.replace(value, '[credential]')
        raise type(e)(text) from None
    finally:
        credential.drop()


def session_headers(record, path):
    """What a jar record adds to a request: its cookies, its session headers,
    and Authorization for a basic device. Digest is an auth object, see
    digest_for."""
    headers = {}
    cookie = jar.cookie_header(record.get('cookies') or [], path)
    if cookie:
        headers['Cookie'] = cookie
    auth = record.get('auth') or {}
    if auth.get('type') == 'basic':
        headers['Authorization'] = auth['header']
    headers.update(record.get('headers') or {})
    return headers


def digest_for(record):
    auth = record.get('auth') or {}
    return Digest(auth) if auth.get('type') == 'digest' else None


def expired(record, status, location, body):
    """Whether a proxied answer means the device ended the session. Without
    the recipe's `expired`, a 401; never for basic or digest, whose sign-in
    is on every request."""
    rule = record.get('expired')
    if not rule:
        return False
    if status in (rule.get('status') or []):
        return True
    if rule.get('location') and status in _REDIRECTS and rule['location'] in (location or ''):
        return True
    return bool(rule.get('body') and body is not None and rule['body'] in body)


def peek_body(raw, content_encoding):
    """Up to MAX_BODY of a response, raw, and the same as text for an
    `expired.body` test (gzip and deflate undone)."""
    data = raw.read(MAX_BODY, decode_content=False) or b''
    text = data
    encoding = (content_encoding or '').lower().strip()
    try:
        if encoding == 'gzip':
            text = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(data, MAX_BODY)
        elif encoding == 'deflate':
            text = zlib.decompressobj().decompress(data, MAX_BODY)
        elif encoding not in ('', 'identity'):
            return data, None
    except zlib.error:
        return data, None
    return data, text.decode('utf-8', 'replace')


def sign_out(record, device):
    """The recipe's logout, when it has one. True when it was answered."""
    plan = record.get('logout')
    if not plan:
        return False
    var = record.get('var') or {}
    none = Secrets({}, set())
    try:
        path = render(plan['path'], {}, var, none)
        if not is_path(path):
            return False
        headers = {k: render(v, {}, var, none) for k, v in (plan.get('headers') or {}).items()}
        headers.update({k: v for k, v in session_headers(record, path).items() if k != 'Cookie'})
        body = render(plan['body'], {}, var, none) if plan.get('body') is not None else None
        _send(device, plan.get('method', 'GET'), path, headers, body)
    except (requests.RequestException, RecipeError) as e:
        log.info('sign-out failed: %s', type(e).__name__)
        return False
    return True


# ── telnet (login.rs: telnet_plan) ───────────────────────────────────────────

class TelnetPlan:
    """A telnet sign-in: the prompts to wait for, literal text matched at
    the end of what the device sent, and the user and password to type,
    filled in only when their prompt comes."""

    def __init__(self, credential, chosen):
        self.credential = credential
        self.chosen = chosen
        t = chosen.recipe['telnet'] if chosen else {}
        self.login_prompts = [t['login_prompt']] if t.get('login_prompt') else list(LOGIN_PROMPTS)
        self.password_prompts = ([t['password_prompt']] if t.get('password_prompt')
                                 else list(PASSWORD_PROMPTS))
        self.success = t.get('success')
        self.failure = t.get('failure')
        # Without a recipe and without a user, there is no login prompt to answer.
        self.asks_user = bool(chosen) or bool(credential.username)

    def _render(self, which):
        if not self.chosen:
            return self.credential.username if which == 'user' else self.credential.secret
        creds, secrets = _creds(self.chosen, self.credential)
        return render(self.chosen.recipe['telnet'][which], creds, {}, secrets)

    def user(self):
        return self._render('user')

    def password(self):
        return self._render('password')


def ends_with_prompt(received, prompts):
    tail = received.rstrip().lower()
    return any(tail.endswith(p.rstrip().lower()) for p in prompts)


def holds(received, text):
    return text.lower() in received.lower()


def telnet_plan(credential, port=23):
    return TelnetPlan(credential, choose(credential, 'telnet', port))
