"""Browser telnet to a client on a gateway's LAN.

The same way in as the LAN shell (ssh.open_lan_shell): the caller opens a
forward on the gateway, from its tunnel address to the client's telnet port,
and this dials the forward. Telnet signs in inside the session: the client's
own login prompt is the first thing on the screen. With a telnet credential
(credentials.py) this answers the username and password prompts itself, once
each, then drops the secret; without one, what is typed crosses as
keystrokes.

telnetlib3 speaks the protocol: option negotiation, the terminal type, and
the window size (NAWS), which follows the browser's resize frames. Its
blocking wrapper runs the asyncio loop on a thread of its own, which suits
gateway-link's one thread per session.
"""

import json
import logging
import threading
import time

from telnetlib3.sync import TelnetConnection
from telnetlib3.telopt import NAWS

from . import recipes
from .credentials import CredentialError

logger = logging.getLogger(__name__)

_CONNECT_TIMEOUT = 10
# What the LAN shell starts its PTY at; the browser's first resize follows.
_COLS, _ROWS = 120, 32


def _keystrokes(text, binary):
    """A browser's keystrokes as telnet sends them. xterm sends Enter as a
    bare CR, which outside binary mode is CR NUL (RFC 854): a bare CR is
    undefined, and a busybox telnetd reads it as the start of a CR LF that
    never finishes."""
    if binary:
        return text
    out, i = [], 0
    while i < len(text):
        ch = text[i]
        out.append(ch)
        if ch == '\r' and (i + 1 >= len(text) or text[i + 1] != '\n'):
            out.append('\x00')
        i += 1
    return ''.join(out)


def _size(control):
    size = control.get('resize') if isinstance(control, dict) else None
    if not isinstance(size, dict):
        return None
    try:
        return (min(max(int(size.get('cols')), 20), 500),
                min(max(int(size.get('rows')), 5), 200))
    except (TypeError, ValueError):
        return None


def _resize(conn, cols, rows):
    """Tell the client the new size, when it asked for sizes at all."""
    writer = conn.writer
    protocol = writer.protocol
    protocol._extra['cols'], protocol._extra['rows'] = cols, rows
    if writer.local_option.enabled(NAWS):
        conn._loop.call_soon_threadsafe(writer._send_naws)


# How long the sign-in watches for prompts before leaving the rest to the person.
_LOGIN_SECONDS = 30
# How long to watch for a recipe's success or failure text.
_AFTER_PASSWORD_SECONDS = 15


class AutoLogin:
    """Answers a telnet client's user and password prompts once each, as
    a recipe's TelnetPlan says (recipes.py): prompts are literal text at the
    end of what the device sent, never a pattern. With `success` or
    `failure`, what comes after the password decides how the use is
    audited; the credential is dropped as soon as the password is typed."""

    def __init__(self, credential, plan):
        self.credential = credential
        self.plan = plan
        self.tail = ''
        self.sent_user = not plan.asks_user
        self.sent_password = False
        self.done = False
        self.deadline = time.monotonic() + _LOGIN_SECONDS

    def feed(self, text):
        """What to type next, given what the client just printed, or None."""
        if self.done:
            return None
        self.tail = (self.tail + text)[-512:]
        if self.sent_password:
            if self.plan.failure and recipes.holds(self.tail, self.plan.failure):
                self.finish('refused', 'the device refused the sign-in')
            elif self.plan.success and recipes.holds(self.tail, self.plan.success):
                self.finish('ok', 'signed in')
            elif time.monotonic() > self.deadline:
                self.finish('error' if self.plan.success else 'ok', 'no answer after the password')
            return None
        if time.monotonic() > self.deadline:
            self.finish('error', 'no password prompt')
            return None
        try:
            if not self.sent_user and recipes.ends_with_prompt(self.tail, self.plan.login_prompts):
                self.sent_user = True
                self.tail = ''
                return self.plan.user() + '\r'
            if recipes.ends_with_prompt(self.tail, self.plan.password_prompts):
                password = self.plan.password()
                self.sent_password = True
                self.tail = ''
                self.credential.drop()
                if not (self.plan.success or self.plan.failure):
                    self.finish('ok', 'password sent')
                else:
                    self.deadline = time.monotonic() + _AFTER_PASSWORD_SECONDS
                return password + '\r'
        except (recipes.RecipeError, CredentialError) as e:
            self.finish('error', str(e))
        return None

    def finish(self, result, detail):
        if not self.done:
            self.done = True
            if result == 'error' and self.sent_password:
                detail = 'closed before the device answered the password'
            self.credential.report(result, detail=detail)
            self.credential.drop()


def open_lan_telnet(spec, ws):
    """A telnet session to a LAN client, bridged to the socket until either
    side closes. `spec` is app._lan_telnet_spec's: host and port (the
    gateway's tunnel address and the forward), the label, and an AutoLogin
    when the caller sent a telnet credential."""
    login = spec.get('login')
    conn = TelnetConnection(spec['host'], spec['port'], timeout=_CONNECT_TIMEOUT,
                            encoding='utf8', encoding_errors='replace',
                            term='xterm-256color', cols=_COLS, rows=_ROWS,
                            connect_timeout=_CONNECT_TIMEOUT, connect_maxwait=1.0)
    conn.connect()
    stop = threading.Event()

    def pump_to_browser():
        try:
            while not stop.is_set():
                try:
                    data = conn.read_some(timeout=1)
                except TimeoutError:
                    continue
                text = data if isinstance(data, str) else data.decode('utf-8', 'replace')
                ws.send(text)
                if login is not None:
                    typed = login.feed(text)
                    if typed:
                        conn.write(_keystrokes(typed, conn.writer.outbinary))
        except Exception as e:                  # noqa: BLE001 -- EOF, or the browser gone
            logger.info('telnet to %s ended: %s', spec.get('label'), e)
        finally:
            stop.set()

    reader = threading.Thread(target=pump_to_browser, daemon=True)
    reader.start()
    try:
        while not stop.is_set():
            message = ws.receive(timeout=1)
            if message is None:
                continue
            if isinstance(message, bytes):
                message = message.decode('utf-8', 'replace')
            if message.startswith('\x00'):
                try:
                    size = _size(json.loads(message[1:]))
                except ValueError:
                    size = None
                if size:
                    _resize(conn, *size)
                continue
            conn.write(_keystrokes(message, conn.writer.outbinary))
    except Exception as e:                      # noqa: BLE001 -- a closed socket, mostly
        logger.info('telnet from the browser ended: %s', e)
    finally:
        stop.set()
        reader.join(timeout=2)
        conn.close()
        if login is not None:
            login.finish('error', 'closed before the password prompt')
