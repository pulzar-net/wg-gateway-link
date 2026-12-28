"""FastAPI with this service's answer shapes, rate limits and HTTP manners.

  the bytes     JSON with sorted keys, escaped non-ASCII, compact separators
                and a trailing newline; dates as HTTP dates, UUIDs and
                Decimals as strings. `JSON` renders it.
  the refusal   `{"error": "..."}` with the status that fits, never FastAPI's
                `{"detail": ...}`. An `HTTPException` whose detail is a dict
                is that dict as the body, for refusals that carry more fields.
  the 400       a body that fails its model is a 400 with one message
                ("<field> is required"), not a 422 listing every error. A
                model states its own wording by raising `refused()` from a
                validator.
  limits        every HTTP route is rate limited per client address (`create`'s
                `rate`, per route, in fixed windows), counted in Redis or
                Valkey (RATE_LIMIT_REDIS_URL) so every worker shares one count,
                in this process when none is configured or it does not answer.
                Each counted answer carries RateLimit-Policy and RateLimit
                (draft-ietf-httpapi-ratelimit-headers); a refusal is a 429 with
                Retry-After.
  methods       a 405 names every method the path answers (Allow), and an
                OPTIONS that is not a CORS preflight is a 204 with Allow.
  slashes       a path its route names only with a trailing slash is a 308
                to it; one with a slash its route lacks is a 404.
  500s          an unhandled exception is {"error": "Internal Server Error"},
                answered inside any CORS middleware the service adds.
"""

import dataclasses
import decimal
import html
import inspect
import json
import logging
import math
import os
import time as clock
import uuid
from datetime import date, datetime, time, timezone
from email.utils import format_datetime
from typing import Annotated

from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from limits import RateLimitItem, parse
from limits.storage import MemoryStorage, storage_from_string
from limits.strategies import FixedWindowRateLimiter
from pydantic import BaseModel, Field, ValidationError
from pydantic_core import PydanticCustomError
from starlette.datastructures import URL, MutableHeaders
from starlette.exceptions import HTTPException
from starlette.requests import HTTPConnection
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Match

log = logging.getLogger(__name__)


def http_date(value):
    """werkzeug's http_date: a naive value is UTC, an aware one converted."""
    if not isinstance(value, datetime):
        value = datetime.combine(value, time())
    value = value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    return format_datetime(value, usegmt=True)


def _default(o):
    # Flask's DefaultJSONProvider.default, in its order.
    if isinstance(o, date):
        return http_date(o)
    if isinstance(o, (decimal.Decimal, uuid.UUID)):
        return str(o)
    if dataclasses.is_dataclass(o) and not isinstance(o, type):
        return dataclasses.asdict(o)
    if hasattr(o, '__html__'):
        return str(o.__html__())
    raise TypeError(f'Object of type {type(o).__name__} is not JSON serializable')


def dumps(content):
    return json.dumps(content, default=_default, ensure_ascii=True, sort_keys=True,
                      separators=(',', ':')) + '\n'


class JSON(JSONResponse):
    """What `flask.jsonify` wrote."""

    def render(self, content):
        return dumps(content).encode('utf-8')


def refused(message):
    """Raise from a model validator to answer 400 {"error": message}."""
    return PydanticCustomError('refused', message)


# A field the hand checks read as `if not body.get(name)`: absent, null and
# "" are all "<name> is required".
Text = Annotated[str, Field(min_length=1)]


class Model(BaseModel):
    """A request or response body. Unknown fields are ignored, as the hand
    checks ignored them."""

    model_config = {'extra': 'ignore'}


_WHERE = ('body', 'query', 'path', 'header', 'cookie')


def message(error):
    """One pydantic error as the hand check worded it."""
    if error['type'] == 'refused':
        return error['msg']
    name = '.'.join(str(p) for p in error['loc'] if p not in _WHERE and not isinstance(p, int)) \
        or 'body'
    if error['type'] == 'missing' or error.get('input') in (None, ''):
        return f'{name} is required'
    return f"{name}: {error['msg']}"


def _body_model(request):
    route = request.scope.get('route')
    field = getattr(route, 'body_field', None)
    if field is None:
        return None
    model = getattr(field, 'type_', None) or field.field_info.annotation
    return model if isinstance(model, type) and issubclass(model, BaseModel) else None


def _first_message(request, errors):
    first = errors[0]
    # A model's own words, whichever level of it they came from.
    if first['type'] == 'refused':
        return first['msg']
    # No body, a body that is not JSON, or JSON that is not an object: the
    # Flask services read all three as `{}` (get_json(silent=True) or {}), so
    # the answer is whatever an empty object is refused with.
    if first['type'] == 'json_invalid' or tuple(first['loc']) == ('body',):
        model = _body_model(request)
        if model is not None:
            try:
                model.model_validate({})
            except ValidationError as e:
                return message(e.errors()[0])
        return 'A JSON object body is required'
    return message(first)


# ───── Rate limits ─────────────────────────────────────

# Unset or empty: counted in this process.
REDIS_URL = os.getenv('RATE_LIMIT_REDIS_URL', '').strip()
_RETRY_REDIS = 30   # seconds counted in this process after Redis fails


class Limiter:
    """A fixed-window limiter on Redis when it answers, else in this process:
    a limiter refuses scripts, it must not fail the request it guards."""

    def __init__(self, url, prefix):
        self._url, self._prefix = url, prefix
        self._memory = FixedWindowRateLimiter(MemoryStorage())
        self._shared = None
        self._retry_at = 0.0

    def _redis(self):
        if not self._url.startswith(('redis://', 'rediss://')) or clock.monotonic() < self._retry_at:
            return None
        if self._shared is None:
            try:
                storage = storage_from_string(self._url, key_prefix=self._prefix,
                                              socket_timeout=0.5, socket_connect_timeout=0.5)
                if not storage.check():
                    raise ConnectionError('no answer')
            except Exception as e:  # noqa: BLE001
                self._lost(e)
                return None
            self._shared = FixedWindowRateLimiter(storage)
        return self._shared

    def _lost(self, e):
        self._shared = None
        self._retry_at = clock.monotonic() + _RETRY_REDIS
        log.warning('rate limits counted per process for %ss, Redis unavailable: %s', _RETRY_REDIS, e)

    def hit(self, item, *identifiers):
        """Count one: (allowed, remaining, when the window resets)."""
        shared = self._redis()
        if shared is not None:
            try:
                allowed = shared.hit(item, *identifiers)
                reset, remaining = shared.get_window_stats(item, *identifiers)
                return allowed, remaining, reset
            except Exception as e:  # noqa: BLE001
                self._lost(e)
        allowed = self._memory.hit(item, *identifiers)
        reset, remaining = self._memory.get_window_stats(item, *identifiers)
        return allowed, remaining, reset


def client_address(request):
    """Who is asking: the address the ingress saw, else the peer's."""
    real = request.headers.get('X-Real-IP')
    return real.strip() if real else (request.client.host if request.client else 'unknown')


def limit(limiter, request, item: RateLimitItem, key, policy='default'):
    """Count this request against `item` for `key` on this route; a 429 past it."""
    route = request.scope['route']
    allowed, remaining, reset = limiter.hit(item, route.path, ','.join(sorted(route.methods)), key)
    seconds = max(1, math.ceil(reset - clock.time()))
    headers = {
        'RateLimit-Policy': f'"{policy}";q={item.amount};w={item.get_expiry()}',
        'RateLimit': f'"{policy}";r={remaining};t={seconds}',
    }
    request.state.rate_limit = headers
    if not allowed:
        raise HTTPException(429, detail=f'Too many requests: {item}. Try again in {seconds}s.',
                            headers={**headers, 'Retry-After': str(seconds)})


def limited(rate, policy, key=client_address):
    """A route's own limit (e.g. limited('60/minute', 'update-info')), on top
    of the service's."""
    item = parse(rate)

    def dependency(request: Request):
        limit(request.app.state.limiter, request, item, key(request), policy)
    return Depends(dependency)


# ───── Methods and 500s ────────────────────────────────

_METHODS = ('GET', 'POST', 'PUT', 'PATCH', 'DELETE')


def allowed_methods(request):
    """Every method some route answers at this path, HEAD with GET and
    OPTIONS always. Asked of the router itself, one method at a time: an
    included router is one entry in app.routes, its routes not listed there."""
    methods = {'OPTIONS'}
    for method in _METHODS:
        probe = {**request.scope, 'method': method}
        if any(route.matches(probe)[0] == Match.FULL for route in request.app.router.routes):
            methods.add(method)
    if 'GET' in methods:
        methods.add('HEAD')
    return ', '.join(sorted(methods))


class Head:
    """HEAD answered wherever GET is, as the GET without its body (RFC 9110
    9.3.2): a FastAPI route answers only the methods it names, where Flask
    added HEAD to every GET. The headers, Content-Length included, are the
    GET's."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http' or scope['method'] != 'HEAD':
            return await self.app(scope, receive, send)

        async def send_(message):
            if message['type'] == 'http.response.body':
                message = {**message, 'body': b''}
            await send(message)

        await self.app({**scope, 'method': 'GET'}, receive, send_)


class Slash:
    """A path that names a route only with its trailing slash is a 308 to it,
    with werkzeug's page, as Flask's strict slashes answered: a permanent move
    of the canonical URL that keeps the method and body (RFC 9110 15.4.9).
    FastAPI's own redirect_slashes, a 307 and in both directions, is off in
    `create`; a path with a slash its route lacks is a 404, as it was."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        path = scope.get('path', '')
        if scope['type'] == 'http' and path and not path.endswith('/') and _only_with_slash(scope):
            location = str(URL(scope=scope).replace(path=path + '/'))
            url = html.escape(location)
            page = ('<!doctype html>\n<html lang=en>\n<title>Redirecting...</title>\n<h1>Redirecting...</h1>\n'
                    f'<p>You should be redirected automatically to the target URL: <a href="{url}">{url}</a>. '
                    'If not, click the link.\n')
            return await HTMLResponse(page, 308, headers={'Location': location})(scope, receive, send)
        await self.app(scope, receive, send)


def _only_with_slash(scope) -> bool:
    routes = scope['app'].router.routes

    def matched(path):
        return any(route.matches({**scope, 'path': path})[0] is not Match.NONE for route in routes)

    return not matched(scope['path']) and matched(scope['path'] + '/')


class Finish:
    """The innermost middleware: the RateLimit headers on every response a
    limit counted, and an unhandled exception answered as a 500 here, inside
    any CORS middleware, rather than by Starlette outside it."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)
        started = False

        async def send_(message):
            nonlocal started
            if message['type'] == 'http.response.start':
                started = True
                rate = scope.get('state', {}).get('rate_limit')
                if rate:
                    headers = MutableHeaders(scope=message)
                    for name, value in rate.items():
                        if name not in headers:
                            headers[name] = value
            await send(message)

        try:
            await self.app(scope, receive, send_)
        except Exception as e:
            if started:
                raise
            # The service's own 500 (its error page) where it has one:
            # Starlette would call it outside every middleware, CORS too.
            handlers = getattr(scope.get('app'), 'exception_handlers', {})
            handler = handlers.get(500) or handlers.get(Exception)
            if handler is None:
                log.exception('Unhandled exception on %s %s', scope.get('method'), scope.get('path'))
                response = JSON({'error': 'Internal Server Error'}, status_code=500)
            else:
                response = handler(Request(scope, receive), e)
                if inspect.isawaitable(response):
                    response = await response
            await response(scope, receive, send_)


def http_error(request: Request, e: HTTPException) -> Response:
    """The shared answer to an HTTPException: {"error": ...}, a 405 naming
    every method of the path (and OPTIONS a 204 with them). A service with a
    handler of its own (its error pages) answers the rest with this."""
    headers = getattr(e, 'headers', None)
    if e.status_code == 405:
        headers = {'Allow': allowed_methods(request)}
        if request.method == 'OPTIONS':
            return Response(status_code=204, headers=headers)
    body = e.detail if isinstance(e.detail, dict) else {'error': e.detail}
    return JSON(body, status_code=e.status_code, headers=headers)


def install(app: FastAPI):
    """This module's error shapes, on a FastAPI app."""

    @app.exception_handler(HTTPException)
    async def _http(request: Request, e: HTTPException):
        return http_error(request, e)

    @app.exception_handler(RequestValidationError)
    async def _invalid(request: Request, e: RequestValidationError):
        return JSON({'error': _first_message(request, e.errors())}, status_code=400)

    # Added first, so any CORS a service adds after wraps them.
    app.add_middleware(Finish)
    app.add_middleware(Head)
    app.add_middleware(Slash)
    return app


def create(title, rate='600/minute', **kwargs):
    """A FastAPI app with these bytes and refusals, every route limited to
    `rate` per client address (RATE_LIMIT overrides it).

    No docs pages and no served schema unless asked for (`openapi_url`): the
    routes FastAPI adds sit outside every auth dependency, and a service's
    schema is built from `app.openapi()` where it is wanted.
    """
    item = parse(os.getenv('RATE_LIMIT', rate))

    def rate_limited(conn: HTTPConnection):
        # A WebSocket's handshake is not counted: its routes are long-lived
        # sessions behind auth, and a 429 is not a WebSocket answer.
        if conn.scope['type'] == 'http':
            limit(conn.app.state.limiter, conn, item, client_address(conn))

    kwargs.setdefault('docs_url', None)
    kwargs.setdefault('redoc_url', None)
    kwargs.setdefault('openapi_url', None)
    kwargs.setdefault('redirect_slashes', False)  # Slash answers the missing slash
    kwargs['dependencies'] = [Depends(rate_limited), *kwargs.get('dependencies', [])]
    app = FastAPI(title=title, default_response_class=JSON, **kwargs)
    app.state.limiter = Limiter(REDIS_URL, f'{title}:rate')
    return install(app)
