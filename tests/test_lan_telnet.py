"""Browser telnet to a client on a gateway's LAN: app.lan_telnet's spec and
telnet.open_lan_telnet, against a telnet server in this process.

Pinned:

  - the spec dials a forward port, 40000 to 40015, on an address the reach
    guard allows, and arrives as a NUL-led first message;
  - the client's own login prompt reaches the browser, and what is typed at
    it reaches the client, Enter as CR NUL the way telnet sends it;
  - the terminal type is the browser's, and the window size follows the
    browser's resize frames (NAWS);
  - a client that closes ends the session.

Run: python test_lan_telnet.py
"""

import asyncio
import json
import os
import queue
import sys
import threading
import time


import telnetlib3  # noqa: E402

from wg_gateway_link import app as gwlink  # noqa: E402
# The device listens on loopback here, which the guard never allows.
# The device stand-ins listen on loopback, which the guard always refuses;
# everything else still goes through it.
_guard = gwlink.check_reachable
gwlink.check_reachable = lambda host: host if host == '127.0.0.1' else _guard(host)
from wg_gateway_link import telnet  # noqa: E402

FAILED = []


def check(name, ok, detail=''):
    print(f"  {'ok  ' if ok else 'FAIL'}  {name}" + ('' if ok else f'  {detail}'))
    if not ok:
        FAILED.append(name)


SEEN = {}


async def device(reader, writer):
    """A device's telnetd: asks for a login, then says who it was and what
    size the terminal is, and hangs up."""
    writer.write('plc login: ')
    login = await reader.readline()
    SEEN['login'] = login
    SEEN['term'] = writer.get_extra_info('TERM')
    writer.write(f'welcome {login.strip()}\r\n')
    for _ in range(50):
        if writer.get_extra_info('cols') == 200:
            break
        await asyncio.sleep(0.05)
    SEEN['size'] = (writer.get_extra_info('cols'), writer.get_extra_info('rows'))
    writer.write(f"size {SEEN['size'][0]}x{SEEN['size'][1]}\r\n")
    await writer.drain()
    writer.close()


def serve():
    loop = asyncio.new_event_loop()
    started = threading.Event()
    port = {}

    async def main():
        server = await telnetlib3.create_server(host='127.0.0.1', port=0, shell=device,
                                                connect_maxwait=0.5)
        port['n'] = server.sockets[0].getsockname()[1]
        started.set()
        await asyncio.Event().wait()

    threading.Thread(target=lambda: loop.run_until_complete(main()), daemon=True).start()
    started.wait(5)
    return port['n']


class Browser:
    """The caller's end: types the account at the login prompt, then sends a
    resize, and keeps what came back."""

    def __init__(self):
        self.inbox = queue.Queue()
        self.screen = ''

    def send(self, message):
        self.screen += message
        if 'login:' in message:
            self.inbox.put('admin\r')
        if 'welcome' in message:
            self.inbox.put('\x00' + json.dumps({'resize': {'cols': 200, 'rows': 50}}))

    def receive(self, timeout=None):
        try:
            return self.inbox.get(timeout=timeout)
        except queue.Empty:
            return None


def main():
    print('lan telnet')
    good = '\x00' + json.dumps({'target': {'mgmtHost': '127.0.0.1'}, 'port': 40003, 'label': 'plc-1'})
    spec = gwlink._lan_telnet_spec(good)
    check('the spec dials the forward on the tunnel address',
          spec == {'host': '127.0.0.1', 'port': 40003, 'label': 'plc-1'}, spec)
    for what, message in [
        ('a query string', json.dumps({'target': {'mgmtHost': '127.0.0.1'}, 'port': 40003})),
        ('a port that is not a forward', '\x00' + json.dumps({'target': {'mgmtHost': '127.0.0.1'}, 'port': 23})),
        ('an address the guard refuses', '\x00' + json.dumps({'target': {'mgmtHost': '8.8.8.8'}, 'port': 40003})),
    ]:
        try:
            gwlink._lan_telnet_spec(message)
            check(f'refuses {what}', False, 'accepted')
        except (gwlink.UnreachableHost, TypeError, ValueError, AttributeError):
            check(f'refuses {what}', True)

    check('Enter is CR NUL outside binary mode', telnet._keystrokes('ls\r', False) == 'ls\r\x00')
    check('CR LF is left alone', telnet._keystrokes('a\r\nb', False) == 'a\r\nb')
    check('binary mode sends what was typed', telnet._keystrokes('ls\r', True) == 'ls\r')

    port = serve()
    browser = Browser()
    done = threading.Thread(target=telnet.open_lan_telnet,
                            args=({'host': '127.0.0.1', 'port': port, 'label': 'plc-1'}, browser),
                            daemon=True)
    started = time.time()
    done.start()
    done.join(15)
    check('the session ends when the device hangs up', not done.is_alive(), f'{time.time() - started:.1f}s')
    check("the device's login prompt reaches the browser", 'plc login:' in browser.screen, browser.screen)
    check('what is typed reaches the device', SEEN.get('login', '').strip() == 'admin', SEEN)
    check("the terminal type is the browser's", (SEEN.get('term') or '').lower() == 'xterm-256color', SEEN)
    check('the window size follows the resize', SEEN.get('size') == (200, 50), SEEN)
    check('and the device can say so', 'size 200x50' in browser.screen, browser.screen)

    if FAILED:
        print(f'{len(FAILED)} failed')
        sys.exit(1)
    print('lan telnet ok')


if __name__ == '__main__':
    main()
