"""The server-side session jar: a device's sign-in, kept here, not in the browser.

When a caller opens a device session with a credential (POST
/gateways/{id}/ui-sessions), gateway-link signs in to the device and keeps
what the device gave back: its cookies, and the Authorization it needs on
every request. The browser gets only gateway-link's own session id. Every
proxied request carrying that id has the device's sign-in put back on its way
to the device, and every Set-Cookie the device answers with is taken into the
jar instead of reaching the browser.

Each record is sealed (AES-256-GCM) before it is stored, and is stored under
an HMAC of the session id, not the id: a copy of the store opens nothing.

  SESSION_STORE_URL       redis:// or rediss:// (Redis or Valkey). Unset: in
                          this process, which suits the single replica the
                          chart runs.
  SESSION_SEAL_KEY        32 bytes, base64. Or SESSION_SEAL_KEY_FILE, made on
                          first start when missing. Neither: a key made for
                          this process, so sessions end with it.

Two clocks: the idle TTL (short, since a small device has few session slots,
refreshed by every request) and the absolute TTL (the person's own session).
A record past its idle deadline is kept a little longer so the sweeper can
sign out of the device before it is dropped.
"""

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

log = logging.getLogger(__name__)

PREFIX = os.getenv('SESSION_STORE_PREFIX', 'gwl')
# How long past its idle deadline a record waits for the sweeper's sign-out.
GRACE = 120
MIN_IDLE, MAX_IDLE, DEFAULT_IDLE = 30, 1800, int(os.getenv('SESSION_IDLE_SECONDS', '180'))
MAX_TTL, DEFAULT_TTL = 12 * 3600, int(os.getenv('SESSION_TTL_SECONDS', '3600'))
# A basic or digest session holds the device's credential itself: at most this.
SEALED_TTL = int(os.getenv('SESSION_SEALED_TTL_SECONDS', '900'))
COOKIE = os.getenv('SESSION_COOKIE', 'gwl_session')
_ID_BYTES = 32
# A record's cookies: a device that sets more is not one we keep up with.
MAX_COOKIES = 64
MAX_COOKIE_BYTES = 4096
# A touch rewrites the record only when it would move the idle deadline by
# more than this, so a page's parallel requests mostly only read.
TOUCH_SLACK = 5


def _derive(key, purpose):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=f'wg-gateway-link jar {purpose}'.encode()).derive(key)


def _load_key():
    value = os.getenv('SESSION_SEAL_KEY', '').strip()
    if value:
        value = value.replace('+', '-').replace('/', '_').rstrip('=')
        key = base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))
        if len(key) != 32:
            raise ValueError('SESSION_SEAL_KEY is 32 bytes, base64')
        return key
    path = os.getenv('SESSION_SEAL_KEY_FILE', '').strip()
    if path:
        try:
            with open(path, 'rb') as handle:
                key = handle.read()
            if len(key) == 32:
                return key
        except FileNotFoundError:
            pass
        key = AESGCM.generate_key(bit_length=256)
        os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
        fd = os.open(path + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'wb') as handle:
            handle.write(key)
        os.replace(path + '.tmp', path)
        log.info('made a session seal key at %s', path)
        return key
    log.warning('no SESSION_SEAL_KEY: device sessions end when this process does')
    return AESGCM.generate_key(bit_length=256)


def new_id():
    return secrets.token_urlsafe(_ID_BYTES)


def valid_id(value):
    return isinstance(value, str) and 40 <= len(value) <= 64 and all(
        c.isalnum() or c in '-_' for c in value)


class _Memory:
    """The store in this process: dict and lock, with Redis's few verbs."""

    def __init__(self):
        self._data = {}
        self._idle = {}
        self._once = {}
        self._tags = {}
        self._lock = threading.RLock()

    def get(self, key):
        with self._lock:
            item = self._data.get(key)
            if item is None or item[1] < time.time():
                self._data.pop(key, None)
                return None
            return item[0]

    def set(self, key, value, ex):
        with self._lock:
            self._data[key] = (value, time.time() + ex)

    def expire(self, key, ex):
        with self._lock:
            if key in self._data:
                self._data[key] = (self._data[key][0], time.time() + ex)

    def delete(self, key):
        with self._lock:
            self._data.pop(key, None)
            self._idle.pop(key, None)

    def idle_at(self, key, when):
        with self._lock:
            self._idle[key] = when

    def idle_before(self, when):
        with self._lock:
            return [k for k, t in self._idle.items() if t <= when]

    def lock(self, key):
        return self._lock

    def tag(self, key, member, ex):
        with self._lock:
            now = time.time()
            for k in [k for k, (_, until) in self._tags.items() if until < now]:
                del self._tags[k]
            members, until = self._tags.get(key, (set(), 0))
            self._tags[key] = (members | {member}, max(until, now + ex))

    def tagged(self, key):
        with self._lock:
            members, until = self._tags.get(key, (set(), 0))
            if until < time.time():
                self._tags.pop(key, None)
                return []
            return sorted(members)

    def untag(self, key):
        with self._lock:
            self._tags.pop(key, None)

    def mark(self, key, ex):
        with self._lock:
            self._once[key] = time.time() + ex

    def marked(self, key):
        with self._lock:
            return self._once.get(key, 0) >= time.time()

    def once(self, key, ex):
        with self._lock:
            now = time.time()
            for k in [k for k, t in self._once.items() if t < now]:
                del self._once[k]
            if key in self._once:
                return False
            self._once[key] = now + ex
            return True


class _Redis:
    def __init__(self, url):
        import redis
        self._r = redis.Redis.from_url(url, socket_timeout=2, socket_connect_timeout=2)
        self._zset = f'{PREFIX}:idle'

    def get(self, key):
        return self._r.get(key)

    def set(self, key, value, ex):
        self._r.set(key, value, ex=ex)

    def expire(self, key, ex):
        self._r.expire(key, ex)

    def delete(self, key):
        pipe = self._r.pipeline()
        pipe.delete(key)
        pipe.zrem(self._zset, key)
        pipe.execute()

    def idle_at(self, key, when):
        self._r.zadd(self._zset, {key: when})

    def idle_before(self, when):
        return [k.decode() if isinstance(k, bytes) else k
                for k in self._r.zrangebyscore(self._zset, '-inf', when, start=0, num=100)]

    def lock(self, key):
        return self._r.lock(f'{key}:lock', timeout=10, blocking_timeout=5)

    def tag(self, key, member, ex):
        self._r.sadd(key, member)
        # The longest life of any member (no EXPIRE GT before Redis 7).
        if self._r.ttl(key) < ex:
            self._r.expire(key, ex)

    def tagged(self, key):
        return sorted(m.decode() if isinstance(m, bytes) else m for m in self._r.smembers(key))

    def untag(self, key):
        self._r.delete(key)

    def mark(self, key, ex):
        self._r.set(key, b'1', ex=ex)

    def marked(self, key):
        return bool(self._r.exists(key))

    def once(self, key, ex):
        return bool(self._r.set(key, b'1', nx=True, ex=ex))


class Jar:
    def __init__(self, url=None, key=None):
        url = os.getenv('SESSION_STORE_URL', '').strip() if url is None else url
        self._store = _Redis(url) if url else _Memory()
        master = key or _load_key()
        # One key seals, another names: neither use can stand in for the other.
        self._aead = AESGCM(_derive(master, 'seal'))
        self._name_key = _derive(master, 'name')
        self.shared = bool(url)

    # ── names and sealing ──────────────────────────────────────────────────

    def _name(self, session_id):
        digest = hmac.new(self._name_key, session_id.encode(), hashlib.sha256).hexdigest()
        return f'{PREFIX}:s:{digest}'

    def _seal(self, name, record):
        nonce = os.urandom(12)
        plain = json.dumps(record, separators=(',', ':')).encode()
        return nonce + self._aead.encrypt(nonce, plain, name.encode())

    def _open(self, name, blob):
        if blob is None:
            return None
        try:
            plain = self._aead.decrypt(blob[:12], blob[12:], name.encode())
        except Exception:  # noqa: BLE001 -- another key's record, or tampered
            log.warning('a session record did not open; dropped')
            self._store.delete(name)
            return None
        return json.loads(plain)

    def once(self, value, ttl):
        """True the first time `value` is claimed within `ttl` seconds, here
        or, with Redis, on any replica: the grants' replay guard."""
        digest = hmac.new(self._name_key, value.encode(), hashlib.sha256).hexdigest()
        return self._store.once(f'{PREFIX}:once:{digest}', int(ttl))

    # ── the record's life ──────────────────────────────────────────────────

    def _put(self, name, record):
        now = time.time()
        idle_deadline = min(now + record['idle'], record['expires'])
        record['idleUntil'] = idle_deadline
        self._store.set(name, self._seal(name, record), ex=max(1, int(idle_deadline - now) + GRACE))
        self._store.idle_at(name, idle_deadline)

    def _tag_key(self, tag):
        digest = hmac.new(self._name_key, tag.encode(), hashlib.sha256).hexdigest()
        return f'{PREFIX}:t:{digest}'

    def create(self, record, idle=None, ttl=None, tags=()):
        """Store a new session; its id, which only the caller ever holds.
        `tags` (a product session, say) find it again for end_tagged; the
        store keeps them as keyed digests, and the record's name, never the id."""
        idle = min(max(int(idle or DEFAULT_IDLE), MIN_IDLE), MAX_IDLE)
        ttl = min(max(int(ttl or DEFAULT_TTL), idle), MAX_TTL)
        now = time.time()
        record = {**record, 'idle': idle, 'created': now, 'expires': now + ttl}
        session_id = new_id()
        name = self._name(session_id)
        self._put(name, record)
        for tag in tags:
            self._store.tag(self._tag_key(tag), name, ttl + GRACE)
        return session_id, record

    def get(self, session_id, touch=True):
        """The live record, its idle clock restarted; None when it is gone
        or past either deadline.

        Every write of a record happens under its lock, after reading it
        again there: a touch never puts back a record that was just closed,
        or cookies older than the ones just stored.
        """
        if not valid_id(session_id):
            return None
        name = self._name(session_id)
        record = self._open(name, self._store.get(name))
        now = time.time()
        if record is None or record.get('idleUntil', 0) <= now:
            return None
        if not touch:
            return record
        wanted = min(now + record['idle'], record['expires'])
        if wanted - record['idleUntil'] <= TOUCH_SLACK:
            return record
        with self._store.lock(name):
            record = self._open(name, self._store.get(name))
            if record is None or record.get('idleUntil', 0) <= time.time():
                return None
            self._put(name, record)
            return record

    def update(self, session_id, change):
        """Apply change(record) under the session's lock and store the result."""
        if not valid_id(session_id):
            return None
        name = self._name(session_id)
        with self._store.lock(name):
            record = self._open(name, self._store.get(name))
            if record is None or record.get('idleUntil', 0) <= time.time():
                return None
            change(record)
            self._put(name, record)
            return record

    def delete(self, session_id):
        """Remove a session; the record it held, to sign out with."""
        if not valid_id(session_id):
            return None
        name = self._name(session_id)
        with self._store.lock(name):
            record = self._open(name, self._store.get(name))
            self._store.delete(name)
        return record

    def end_tagged(self, tag, mark=0):
        """(name, record) for every live session created with `tag`, each
        taken out of the store. With `mark`, the tag stays ended that many
        seconds: a session created with it meanwhile is `ended` (one whose
        sign-in was under way when the tag ended)."""
        key = self._tag_key(tag)
        if mark:
            self._store.mark(f'{key}:ended', int(mark))
        out = []
        for name in self._store.tagged(key):
            with self._store.lock(name):
                record = self._open(name, self._store.get(name))
                self._store.delete(name)
            if record is not None:
                out.append((name, record))
        self._store.untag(key)
        return out

    def ended(self, tag):
        """Whether `tag` was ended within its mark."""
        return self._store.marked(f'{self._tag_key(tag)}:ended')

    def idle_expired(self):
        """(name, record) for sessions past their idle deadline, taken out of
        the store: the sweeper signs each out of its device. One touched
        since the listing is left alone."""
        out = []
        for name in self._store.idle_before(time.time()):
            with self._store.lock(name):
                record = self._open(name, self._store.get(name))
                if record is not None and record.get('idleUntil', 0) > time.time():
                    continue
                self._store.delete(name)
            if record is not None:
                out.append((name, record))
        return out


# ── cookies ──────────────────────────────────────────────────────────────────

def absorb(cookies, set_cookie_headers, request_path='/'):
    """Take Set-Cookie header values into `cookies` (a list of
    {name, value, path, expires}), the newest of each name and path wins."""
    from http.cookies import CookieError, SimpleCookie
    from email.utils import parsedate_to_datetime

    default_path = request_path.rsplit('/', 1)[0] or '/'
    now = time.time()
    for header in set_cookie_headers:
        parsed = SimpleCookie()
        try:
            parsed.load(header)
        except CookieError:
            continue
        for name, morsel in parsed.items():
            path = morsel['path'] or default_path
            expires = None
            if morsel['max-age']:
                try:
                    expires = now + int(morsel['max-age'])
                except ValueError:
                    pass
            elif morsel['expires']:
                try:
                    expires = parsedate_to_datetime(morsel['expires']).timestamp()
                except (TypeError, ValueError):
                    pass
            cookies[:] = [c for c in cookies if not (c['name'] == name and c['path'] == path)]
            if (expires is None or expires > now) and len(name) + len(morsel.value) <= MAX_COOKIE_BYTES:
                cookies.append({'name': name, 'value': morsel.value, 'path': path,
                                'expires': expires})
    # The newest win.
    del cookies[:-MAX_COOKIES]
    return cookies


def cookie_header(cookies, request_path='/'):
    """The Cookie header value for a request to `request_path`, or None."""
    now = time.time()
    path = request_path or '/'
    matched = [c for c in cookies
               if (c.get('expires') is None or c['expires'] > now)
               and (path == c['path'] or path.startswith(c['path'].rstrip('/') + '/')
                    or c['path'] == '/')]
    matched.sort(key=lambda c: -len(c['path']))
    return '; '.join(f"{c['name']}={c['value']}" for c in matched) or None
