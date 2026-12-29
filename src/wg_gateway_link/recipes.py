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
from fnmatch import fnmatchcase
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
_FUNCS = (('md5hex:', 'md5hex'), ('sha1hex:', 'sha1hex'), ('sha256hex:', 'sha256hex'), ('b64:', 'b64'),
          ('urlenc:', 'urlenc'), ('json:', 'json'), ('latin1:', 'latin1'), ('utf8:', 'utf8'),
          ('md5:', 'md5'), ('hex:', 'hex'), ('alnum:', 'alnum'))
KINDS = ('form', 'wasm', 'telnet', 'http', 'inject')
# Sessions that keep the device's login, sealed, for their life.
SEALED = ('http', 'inject', 'lazy')
MAX_RULES = 16
# A des-ecb key: 8 printable ASCII characters, none of them : { or }.
# A cookie name, with * and ? as wildcards.
_COOKIE_GLOB = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z?-]{1,128}")
_IDENT = re.compile(r'[a-z_][a-z0-9_]{0,63}')
_RECIPE_ID = re.compile(r'[a-z_][a-z0-9_-]{0,63}')
_HEADER = re.compile(r'^[A-Za-z0-9-]{1,64}$')
_FORBIDDEN_HEADERS = {'host', 'content-length', 'transfer-encoding', 'connection'}
_REDIRECTS = range(300, 400)


class RecipeError(ValueError):
    """The recipe cannot be used: the caller's or the package's to fix."""


class LoginRefused(Exception):
    """The device did not take the credential."""


class DeviceFailed(LoginRefused):
    """The device broke (a 5xx) while signing in: not the login's fault, so
    the login is kept. A LoginRefused for any caller that does not tell the
    two apart (a rotation still rolls back)."""


def des_key(k):
    """A des-ecb key: 8 printable ASCII characters, none of them : { or }."""
    return len(k) == 8 and all('!' <= c <= '~' and c not in ':{}' for c in k)


def _not_taken(at, status):
    """A status a step or check did not expect: the device broken, or the login refused."""
    if status >= 500:
        return DeviceFailed(f'{at}: status {status}: the device failed')
    return LoginRefused(f'{at}: status {status}')


# ── templates (login.rs: parse_expr, eval, render) ───────────────────────────

def _ident(s):
    return isinstance(s, str) and _IDENT.fullmatch(s) is not None


def is_path(p):
    return (isinstance(p, str) and p.startswith('/') and not p.startswith('//')
            and not any(c in p for c in '\r\n\\'))


def _expr(s):
    """A placeholder's inside, parsed: ('basic', user, password),
    ('apply', func, expr), ('des', key, expr) or ('terms', [(kind, value), ...])."""
    s = s.strip()
    if s.startswith('basic:'):
        u, sep, p = s[len('basic:'):].partition(':')
        if sep and _ident(u) and _ident(p):
            return ('basic', u, p)
    if s.startswith('des-ecb:'):
        rest = s[len('des-ecb:'):]
        if not des_key(rest[:8]) or rest[8:9] != ':':
            raise RecipeError('des-ecb takes an 8-character key: des-ecb:<key>:')
        return ('des', rest[:8], _expr(rest[9:]))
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
    else:  # apply, des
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


def _bytes(value):
    """Text as UTF-8; bytes as they are."""
    return value if isinstance(value, bytes) else value.encode()


def _text(value):
    """Bytes read as Latin-1; text as it is."""
    return value.decode('latin-1') if isinstance(value, bytes) else value


def des_ecb(data, key):
    """DES-ECB, zero padded to whole blocks, nothing for nothing: as some
    devices' pages send a password. It protects nothing. cryptography has
    DES only as triple DES, which with the key three times is DES."""
    try:
        from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
    except ImportError:  # cryptography before 43
        from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES
    from cryptography.hazmat.primitives.ciphers import Cipher, modes

    if not data:
        return b''
    data += b'\0' * (-len(data) % 8)
    cipher = Cipher(TripleDES(key * 3), modes.ECB()).encryptor()
    return cipher.update(data) + cipher.finalize()


def _eval(e, creds, var, secrets):
    """An expression's value, text or bytes, and whether it holds a secret."""
    if e[0] == 'terms':
        out, held = '', False
        for kind, value in e[1]:
            if kind == 'credential':
                if value not in creds:
                    raise RecipeError(f'no credential {value}')
                held |= value in secrets.names
                out += creds[value]
            elif kind == 'var':
                if value not in var:
                    raise RecipeError(f'nothing captured as {value}')
                out += var[value]
            else:
                out += value
        return out, held
    if e[0] == 'basic':
        for name in e[1:]:
            if name not in creds:
                raise RecipeError(f'no credential {name}')
        out = base64.b64encode(f'{creds[e[1]]}:{creds[e[2]]}'.encode()).decode()
        held = e[1] in secrets.names or e[2] in secrets.names
        if held:
            secrets.add(out)
        return out, held
    inner, held = _eval(e[2], creds, var, secrets)
    if e[0] == 'des':
        out = des_ecb(_bytes(inner), e[1].encode('latin-1'))
    else:
        func = e[1]
        if func in ('md5hex', 'sha1hex', 'sha256hex'):
            # A digest does not give the secret back.
            return hashlib.new(func[:-3], _bytes(inner)).hexdigest(), False
        if func == 'md5':
            return hashlib.md5(_bytes(inner)).digest(), False  # noqa: S324 -- the device's choice
        if func == 'b64':
            out = base64.b64encode(_bytes(inner)).decode()
        elif func == 'json':
            # A JSON string's inside, without its quotes: "{{json:credential.password}}".
            out = json.dumps(_text(inner), ensure_ascii=False)[1:-1]
        elif func == 'urlenc':
            out = urlenc(_bytes(inner))
        elif func == 'latin1':
            out = inner.encode('latin-1', 'replace') if isinstance(inner, str) else inner
        elif func == 'utf8':
            out = _bytes(inner)
        elif func == 'hex':
            out = _bytes(inner).hex()
        else:  # alnum
            out = re.sub(r'[^A-Za-z0-9]', '', _text(inner))
    if held:
        secrets.add(_text(out))
    return out, held


def render(t, creds, var, secrets):
    out = ''
    for piece in _template(t):
        out += piece if isinstance(piece, str) else _text(_eval(piece, creds, var, secrets)[0])
    return out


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


def _text_of(value, what, low=1, high=128):
    if not isinstance(value, str) or not low <= len(value) <= high:
        raise RecipeError(f'{what} is {low} to {high} characters')
    return value


def _rules(rules, key, keys):
    value = rules.get(key) or []
    if not isinstance(value, list) or len(value) > MAX_RULES:
        raise RecipeError(f'inject: {key} is a list of at most {MAX_RULES}')
    for i, rule in enumerate(value):
        _only(rule, keys, f'inject: {key} {i}')
    return value


def _markers(value, what):
    if not isinstance(value, list) or len(value) != 2:
        raise RecipeError(f'{what} is [start, end]')
    for v in value:
        _text_of(v, f'{what}: a marker')


def _template_of(value, what):
    if not isinstance(value, str):
        raise RecipeError(f'{what} is a template')
    return value


def _check_inject(rules, named, none, has_username):
    """An inject recipe's rules (pulzr-package-sdk's check_inject)."""
    _only(rules, ('autofill', 'body', 'query', 'cookies', 'answers', 'refused'), 'inject')
    autofill = rules.get('autofill')
    if autofill is not None:
        _only(autofill, ('fields', 'submit'), 'inject: autofill')
        fields = _strings(autofill.get('fields'), 'inject: autofill.fields')
        _text_of(autofill.get('submit'), 'inject: autofill.submit', high=256)
        if len(fields) > MAX_RULES or not all(len(v) <= 128 for v in fields.values()):
            raise RecipeError(f'inject: autofill.fields is at most {MAX_RULES} of 128 characters')
        for v in [*fields.values(), autofill['submit']]:
            if '{{' in v:
                raise RecipeError('inject: autofill fills in stand-ins, never a credential')
    for i, rule in enumerate(_rules(rules, 'body', ('between', 'value'))):
        _markers(rule.get('between'), f'inject: body {i}: between')
        named(_template_of(rule.get('value'), f'inject: body {i}: value'), f'inject: body {i}: value')
    for i, rule in enumerate(_rules(rules, 'query', ('path', 'params'))):
        if not is_path(rule.get('path')):
            raise RecipeError(f'inject: query {i}: path is a path on the device, starting with /')
        none(rule['path'], f'inject: query {i}: path')
        params = _strings(rule.get('params'), f'inject: query {i}: params')
        if not 1 <= len(params) <= MAX_RULES:
            raise RecipeError(f'inject: query {i}: params has 1 to {MAX_RULES}')
        for name, value in params.items():
            named(value, f'inject: query {i}: {name}')
    for i, rule in enumerate(_rules(rules, 'cookies', ('name', 'value'))):
        if not isinstance(rule.get('name'), str) or not _COOKIE_GLOB.fullmatch(rule['name']):
            raise RecipeError(f'inject: cookies {i}: name is a cookie name, with * and ? as wildcards')
        named(_template_of(rule.get('value'), f'inject: cookies {i}: value'), f'inject: cookies {i}: value')
    for i, rule in enumerate(_rules(rules, 'answers', ('path', 'between', 'username'))):
        if not is_path(rule.get('path')):
            raise RecipeError(f'inject: answers {i}: path is a path on the device, starting with /')
        _markers(rule.get('between'), f'inject: answers {i}: between')
        if '{{' in _text_of(rule.get('username'), f'inject: answers {i}: username', high=64):
            raise RecipeError(f'inject: answers {i}: username is a stand-in, never a credential')
    if rules.get('answers') and not has_username:
        raise RecipeError('inject: answers need the recipe to name username')
    refused = rules.get('refused') or []
    if not isinstance(refused, list) or len(refused) > MAX_RULES:
        raise RecipeError(f'inject: refused is a list of at most {MAX_RULES}')
    for v in refused:
        _text_of(v, 'inject: a refused answer', high=64)
    if not any(rules.get(k) for k in ('body', 'query', 'cookies')):
        raise RecipeError('inject needs a body, query or cookies rule, or nothing carries the login')


def check(r, declared=None):
    """One recipe, checked, or RecipeError. `declared` is the manifest's
    credential fields, when there is a manifest."""
    _only(r, ('id', 'title', 'match', 'credentials', *KINDS, 'check', 'expired',
              'logout', 'rotate'), 'a recipe')
    if not isinstance(r.get('id'), str) or not _RECIPE_ID.fullmatch(r['id']):
        raise RecipeError(f'{r.get("id")!r} is not a recipe id')
    if sum(k in r for k in KINDS) != 1:
        raise RecipeError('a recipe is a form, a wasm, a telnet, an http or an inject one, exactly one')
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
    if 'http' in r:
        if r['http'] != {}:
            raise RecipeError('http is {} for now')
        if 'password' not in names or set(names) - {'username', 'password'}:
            raise RecipeError('an http recipe names password, and username if the device asks for one')
        if any(k in r for k in ('expired', 'logout', 'rotate')):
            raise RecipeError('an http recipe answers each challenge: it has no expired, logout or rotate')
    if 'inject' in r:
        if any(k in r for k in ('check', 'expired', 'logout', 'rotate')):
            raise RecipeError('an inject recipe carries the login in each request: '
                              'it has no check, expired, logout or rotate')
        _check_inject(r['inject'], named, none, 'username' in names)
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


HTTP_RECIPE = {'id': 'http', 'credentials': ['username', 'password'], 'http': {}}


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
    elif credential.kind == 'web' and not telnet:
        # A web login with no recipe answers whichever challenge the device sends.
        chosen = Chosen(HTTP_RECIPE, {'username'})
    else:
        return None
    if ('telnet' in chosen.recipe) != telnet:
        raise RecipeError(f'This recipe is for {"telnet" if "telnet" in chosen.recipe else "a web UI"}.')
    # A stored web login is used as the recipe says; a form one only by form
    # or wasm steps, as before there was a web kind.
    if not (credential.kind == 'telnet' if telnet else credential.kind == 'web' or (
            credential.kind == 'form' and ('form' in chosen.recipe or 'wasm' in chosen.recipe))):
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
            raise _not_taken(at, response.status_code)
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


def sign_in(credential, device, scheme, port, lazy=False):
    """Sign in to the device; a SignIn, or LoginRefused. The credential's
    secret is dropped before this returns, whatever happens. Errors are
    worded with every credential value replaced.

    An http or inject recipe sends nothing now (but an http recipe's check):
    its session keeps the login, sealed, and uses it on each request. So
    does a form recipe's when `lazy`, for a device that takes the caller's
    own header and asks for its login only by answering 401."""
    creds, secrets = {}, Secrets({}, set())
    try:
        chosen = choose(credential, scheme, port)
        if chosen is not None and ('http' in chosen.recipe or 'inject' in chosen.recipe):
            creds, secrets = _creds(chosen, credential)
            if 'inject' in chosen.recipe:
                return SignIn([], auth={'type': 'inject', 'creds': creds,
                                        'rules': chosen.recipe['inject']})
            auth = {'type': 'http', 'username': creds.get('username', ''),
                    'password': creds['password'], 'state': None, 'nonce': None, 'nc': 0}
            probe = chosen.recipe.get('check')
            if probe is not None:
                device.deadline = time.monotonic() + LOGIN_SECONDS
                response = http_request(device, auth, probe.get('method', 'GET'), probe['path'])
                if response.status_code >= 500:
                    raise _not_taken('check', response.status_code)
                if response.status_code in (401, 403) or not _status_ok(probe.get('status'),
                                                                        response.status_code):
                    raise LoginRefused(f'check: status {response.status_code}: the login does not work')
            return SignIn(device.cookies, auth=auth)
        if lazy and chosen is not None and 'form' in chosen.recipe:
            creds, secrets = _creds(chosen, credential)
            return SignIn([], auth={'type': 'lazy', 'creds': creds, 'recipe': chosen.recipe,
                                    'public': sorted(chosen.public), 'plain': chosen.plain},
                          logout=chosen.recipe.get('logout'))
        if lazy:
            raise RecipeError('Signing in on a 401 is for form recipes.')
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
        return _session(chosen, device, creds, secrets)
    except (LoginRefused, RecipeError) as e:
        text = secrets.scrub(str(e))
        for value in sorted((v for v in creds.values() if len(v) >= 4), key=len, reverse=True):
            text = text.replace(value, '[credential]')
        raise type(e)(text) from None
    finally:
        credential.drop()


def sign_in_late(auth, device):
    """A lazy session's sign-in, now that the device has answered 401: its
    cookies and headers, or LoginRefused. Errors are worded without the login."""
    creds = auth['creds']
    chosen = Chosen(auth['recipe'], set(auth['public']), plain=auth['plain'])
    secrets = Secrets(creds, chosen.public)
    try:
        signed = _session(chosen, device, creds, secrets)
        return signed.cookies, signed.headers, signed.var
    except (LoginRefused, RecipeError) as e:
        text = secrets.scrub(str(e))
        for value in sorted((v for v in creds.values() if len(v) >= 4), key=len, reverse=True):
            text = text.replace(value, '[credential]')
        raise type(e)(text) from None


def _session(chosen, device, creds, secrets):
    """Run a form or wasm recipe, then its check; the SignIn."""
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
        if response.status_code >= 500:
            raise _not_taken('check', response.status_code)
        if not _status_ok(probe.get('status'), response.status_code):
            raise LoginRefused(f'check: status {response.status_code}: the session does not work')
    logout = chosen.recipe.get('logout')
    return SignIn(cookies, headers=headers, logout=logout, var=var if logout else {},
                  expired=chosen.recipe.get('expired') or {'status': [401]})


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


# ── inject: the login put into each request (login.rs: inject_*) ────────────
#
# `creds` is the recipe's credentials and nothing else; what a rule makes is
# rendered with no captured values. Each takes and gives what the forwarder
# has: bytes for a body, [(name, value)] for a query, text for Cookie.

def _same_path(a, b):
    return a.strip('/') == b.strip('/')


def _value(template, creds):
    return render(template, creds, {}, Secrets(creds, set()))


def inject_body(body, rules, creds):
    """A request body with each rule's value between each pair of its markers."""
    for rule in rules.get('body') or []:
        if not body:
            return body
        start, end = (m.encode() for m in rule['between'])
        value, out, at = _value(rule['value'], creds).encode(), [], 0
        while (i := body.find(start, at)) >= 0 and (j := body.find(end, i + len(start))) >= 0:
            out += [body[at:i + len(start)], value]
            at = j
        body = b''.join([*out, body[at:]])
    return body


def inject_query(path, pairs, rules, creds):
    """The query, with the parameters a rule for this path names set: the first
    of each takes the value and later ones go; one it lacks goes at the end."""
    pairs = [list(p) for p in pairs]
    for rule in rules.get('query') or []:
        if not _same_path(rule['path'], path):
            continue
        for name, template in rule['params'].items():
            value = _value(template, creds)
            at = [i for i, p in enumerate(pairs) if p[0] == name]
            if at:
                pairs[at[0]][1] = value
                pairs = [p for i, p in enumerate(pairs) if i not in at[1:]]
            else:
                pairs.append([name, value])
    return [tuple(p) for p in pairs]


def inject_cookie(header, rules, creds):
    """The Cookie header, each cookie a rule's name matches with the rule's
    value, percent-encoded. None is added."""
    found = rules.get('cookies') or []
    if not header or not found:
        return header
    out = []
    for pair in header.split(';'):
        name, eq, _ = pair.strip().partition('=')
        rule = next((r for r in found if eq and fnmatchcase(name, r['name'])), None)
        out.append(f"{name}={quote(_value(rule['value'], creds))}" if rule else pair.strip())
    return '; '.join(p for p in out if p)


def inject_answer(path, body, rules, creds):
    """A device's answer on a path an answers rule names, with the stored
    username between its markers shown as the rule's stand-in."""
    kept = (creds.get('username') or '').encode()
    for rule in rules.get('answers') or []:
        if kept and _same_path(rule['path'], path):
            start, end = (m.encode() for m in rule['between'])
            body = body.replace(start + kept + end, start + rule['username'].encode() + end)
    return body


def answers_on(path, rules):
    return any(_same_path(r['path'], path) for r in rules.get('answers') or [])


def inject_refused(rules, body):
    """Whether an answer's whole body is one the recipe says is the login refused."""
    return body.strip(b' \t\r\n').decode('latin-1') in (rules.get('refused') or [])


# ── http: the device's own challenge (login.rs: challenge_answer) ───────────
#
# As requests' HTTPDigestAuth builds its answer, so a device sees what it saw
# from net clients before; the nonce count and cnonce are the caller's.

def _http_list(text):
    """urllib's parse_http_list: comma-separated, quotes kept, \\ escaping."""
    out, part, escape, quoted = [], '', False, False
    for c in text:
        if escape:
            part, escape = part + c, False
        elif quoted:
            if c == '\\':
                escape = True
                continue
            quoted = c != '"'
            part += c
        elif c == ',':
            out.append(part)
            part = ''
        else:
            quoted = c == '"'
            part += c
    if part:
        out.append(part)
    return [p.strip() for p in out]


def _http_dict(text):
    out = {}
    for item in _http_list(text):
        if '=' not in item:
            out[item] = None
            continue
        name, value = item.split('=', 1)
        if value[:1] == value[-1:] == '"':
            value = value[1:-1]
        out[name] = value
    return out


_DIGEST = re.compile(r'(?i)(?:^|[\s,])digest\s')
_BASIC = re.compile(r'(?i)(?:^|,)\s*basic(?:\s|$)')
_HASHES = {'MD5': 'md5', 'MD5-SESS': 'md5', 'SHA': 'sha1', 'SHA-256': 'sha256', 'SHA-512': 'sha512'}


def challenge(header):
    """What a WWW-Authenticate asks for: {'scheme': 'digest', 'chal': {...}},
    {'scheme': 'basic'}, or None. Digest when it is offered, else Basic."""
    found = _DIGEST.search(header or '')
    if found:
        return {'scheme': 'digest', 'chal': _http_dict(header[found.end():])}
    if _BASIC.search(header or ''):
        return {'scheme': 'basic'}
    return None


def stale(header):
    """A Digest challenge that says only the nonce expired."""
    return bool(re.search(r'(?i)\bstale\s*=\s*"?true', header or ''))


def challenge_answer(state, method, uri, username, password, nc, cnonce):
    """The Authorization for a challenge, or None when it cannot be answered."""
    if state['scheme'] == 'basic':
        return basic_header(username, password)
    chal = state['chal']
    realm, nonce = chal.get('realm'), chal.get('nonce')
    qop, algorithm, opaque = chal.get('qop'), chal.get('algorithm'), chal.get('opaque')
    name = _HASHES.get((algorithm or 'MD5').upper())
    if realm is None or nonce is None or name is None:
        return None

    def h(text):
        return hashlib.new(name, text.encode()).hexdigest()

    ha1, ha2, count = h(f'{username}:{realm}:{password}'), h(f'{method}:{uri}'), f'{nc:08x}'
    if (algorithm or '').upper() == 'MD5-SESS':
        ha1 = h(f'{ha1}:{nonce}:{cnonce}')
    if not qop:
        response = h(f'{ha1}:{nonce}:{ha2}')
    elif qop == 'auth' or 'auth' in qop.split(','):
        response = h(f'{ha1}:{nonce}:{count}:{cnonce}:auth:{ha2}')
    else:
        return None
    out = f'username="{username}", realm="{realm}", nonce="{nonce}", uri="{uri}", response="{response}"'
    if opaque:
        out += f', opaque="{opaque}"'
    if algorithm:
        out += f', algorithm="{algorithm}"'
    if qop:
        out += f', qop="auth", nc={count}, cnonce="{cnonce}"'
    return f'Digest {out}'


def answer_ahead(auth, method, uri):
    """For an http session that has learned its device's challenge: the
    Authorization for the next request, with the nonce count moved on in
    `auth`. None before the first challenge."""
    state = auth.get('state')
    if not state:
        return None
    if state['scheme'] == 'digest':
        nonce = state['chal'].get('nonce')
        auth['nc'] = auth.get('nc', 0) + 1 if auth.get('nonce') == nonce else 1
        auth['nonce'] = nonce
    cnonce = hashlib.sha1(os.urandom(16)).hexdigest()[:16]  # noqa: S324 -- as requests makes it
    return challenge_answer(state, method, uri, auth['username'], auth['password'],
                            auth.get('nc', 0), cnonce)


def http_request(device, auth, method, path):
    """A request on an http session's device, for its check: answered ahead
    once the challenge is known, else once the device has asked."""
    def send():
        answer = answer_ahead(auth, method, path)
        return device.request(method, path, headers={'Authorization': answer} if answer else {})[0]

    response = send()
    if response.status_code == 401 and learn(auth, response.headers.get('WWW-Authenticate')):
        response = send()
        again = response.headers.get('WWW-Authenticate')
        if response.status_code == 401 and stale(again) and learn(auth, again):
            response = send()
    return response


def learn(auth, header):
    """Take a device's challenge into an http session's `auth`; whether it is
    one gateway-link can answer (not qop auth-int alone, not an algorithm it
    lacks). answer_ahead starts the nonce count again on a new nonce, and
    goes on counting on one another request learned first."""
    state = challenge(header)
    if state is None or challenge_answer(state, 'GET', '/', auth.get('username', ''),
                                         auth.get('password', ''), 1, '0') is None:
        return False
    auth['state'] = state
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
