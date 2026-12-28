"""What a gateway's web server is sent when its page is proxied.

The caller authenticates to this service with a bearer token in
Authorization; forwarding every header would send that token to every device
whose page anybody opened. The device is the least trusted hop in the path.
"""


from fastapi.testclient import TestClient  # noqa: E402
from starlette.datastructures import Headers  # noqa: E402
from starlette.websockets import WebSocketDisconnect  # noqa: E402

from wg_gateway_link import app as gwlink  # noqa: E402
from wg_gateway_link.auth import caller  # noqa: E402

gwlink.app.dependency_overrides[caller] = lambda: None
client = TestClient(gwlink.app)

SERVICE = 'Bearer service-token-for-the-caller'
BASIC = 'Basic YWRtaW46YWRtaW4='


class Recorder:
    """Stands in for the pooled session; keeps what it was asked to send."""

    def __init__(self):
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append({'method': method, 'url': url, **kwargs})
        raise gwlink.requests.ConnectionError('not a real gateway')


def proxied(headers, data=None, path='api/system/firmware'):
    recorder = Recorder()
    gwlink._ui_session = recorder
    gwlink.check_reachable = lambda host: host
    client.request(
        'POST' if data else 'GET', f'/gateways/0000000000000011/ui/{path}', content=data,
        headers={
            'X-Gateway-Host': '10.66.0.7',
            'X-Gateway-Ui-Port': '443',
            'X-Gateway-Ui-Scheme': 'https',
            'X-Gateway-Model': 'openwrt',
            **headers,
        })
    assert len(recorder.calls) == 1, 'ui_proxy did not reach the gateway'
    return recorder.calls[0]


def test_service_token_stays_here():
    sent = proxied({'Authorization': SERVICE, 'Cookie': 'console_session=abc'})
    names = {k.lower() for k in sent['headers']}
    assert 'authorization' not in names, 'service token forwarded to the device'
    assert sent['headers'].get('Cookie') == 'console_session=abc', \
        "the device's own session cookie must still reach it"


def test_device_basic_auth_restored():
    sent = proxied({'Authorization': SERVICE, 'X-Gateway-Authorization': BASIC})
    assert sent['headers'].get('Authorization') == BASIC, \
        "the browser's own credential for the device was lost"
    assert not any(k.lower().startswith('x-gateway-') for k in sent['headers'])


def test_internal_headers_stripped():
    sent = proxied({'Authorization': SERVICE, 'X-Internal-Token': 'x',
                    'X-Gateway-Ssh-User': 'root'})
    names = {k.lower() for k in sent['headers']}
    assert not names & {'x-internal-token', 'x-gateway-ssh-user', 'x-gateway-host'}


def test_upload_streams_with_its_length():
    image = b'\x1f\x8b' + b'\0' * 4096
    sent = proxied({'Authorization': SERVICE,
                    'Content-Type': 'application/octet-stream'}, data=image)
    assert len(sent['data']) == len(image), 'Content-Length would be lost'
    assert sent['timeout'] == (gwlink._UPLOAD_WRITE_TIMEOUT, gwlink._UPLOAD_READ_TIMEOUT)


def test_a_lan_device_keeps_no_idle_connection():
    """A microcontroller serves a few clients and drops one after a few idle
    seconds; a pool's idle connections would hold them all, so its polls
    would wait and its firmware uploads die. A gateway's console keeps the
    pool."""
    assert 'Connection' not in proxied({})['headers'], 'a gateway console keeps its connections'
    pooled, single = Recorder(), Recorder()
    gwlink._ui_session = pooled
    gwlink.check_reachable = lambda host: host
    saved, gwlink._one_shot = gwlink._one_shot, single.request
    try:
        client.post(
            '/gateways/0000000000000013/ui/api/v1/ota', content=b'\0' * 4096,
            headers={'X-Gateway-Host': '100.96.0.5', 'X-Gateway-Ui-Port': '40000',
                     'X-Gateway-Ui-Scheme': 'http', 'X-Gateway-Model': ''})
    finally:
        gwlink._one_shot = saved
    assert pooled.calls == [] and len(single.calls) == 1, 'a LAN device went through the pool'
    assert single.calls[0]['headers'].get('Connection') == 'close'


def test_both_console_routes_reach_the_proxy():
    """The console's root and every path under it are the proxy. A helper
    once landed between ui_proxy's two route decorators, so `/ui/` (the first
    page of every gateway's console) ran the helper and answered 500."""
    assert proxied({}, path='')['url'] == 'https://10.66.0.7:443/'
    assert proxied({}, path='a/b.js')['url'] == 'https://10.66.0.7:443/a/b.js'


def failure_answer(error):
    class Failing:
        def request(self, method, url, **kwargs):
            raise error
    gwlink._ui_session = Failing()
    gwlink.check_reachable = lambda host: host
    response = client.post(
        '/gateways/0000000000000011/ui/api/system/firmware', content=b'x',
        headers={'Authorization': SERVICE, 'X-Gateway-Host': '10.66.0.7',
                 'X-Gateway-Ui-Port': '443', 'X-Gateway-Ui-Scheme': 'https',
                 'X-Gateway-Model': 'openwrt'})
    assert response.status_code == 502
    return response.json()['error']


def test_a_dropped_connection_is_not_an_absent_gateway():
    """A firmware upload that reached the gateway and broke under the
    transfer is not a gateway that is off."""
    u3 = gwlink.urllib3.exceptions
    refused = gwlink.requests.ConnectionError(
        u3.MaxRetryError(None, '/api/system/firmware', u3.NewConnectionError(None, 'refused')))
    assert failure_answer(refused).startswith('No answer from 10.66.0.7:443')
    assert failure_answer(gwlink.requests.ConnectTimeout('slow')).startswith('No answer')
    aborted = gwlink.requests.ConnectionError(
        u3.ProtocolError('Connection aborted.', TimeoutError('The write operation timed out')))
    assert 'broke before the gateway answered' in failure_answer(aborted)
    eof = gwlink.requests.exceptions.SSLError(
        u3.MaxRetryError(None, '/api/system/firmware', u3.SSLError('UNEXPECTED_EOF_WHILE_READING')))
    assert 'broke before the gateway answered' in failure_answer(eof)


def test_assertion_reaches_the_device():
    """A device's own headers from the caller (an assertion of who is
    asking, say) pass through this hop untouched."""
    sent = proxied({'Authorization': SERVICE, 'X-Device-Assertion': 'eyJ.assertion'})
    assert sent['headers'].get('X-Device-Assertion') == 'eyJ.assertion'


def test_device_socket():
    """A WebSocket on the device host is opened to the device as ws://, at
    the forwarded port, with the browser's query kept and its own handshake
    headers left behind; the service token goes no further than here."""
    target = {'mgmt_host': '100.96.0.7', 'mgmt_ui_scheme': 'http'}
    assert gwlink.device_socket(target, 40000, 'ws', 'live=1') == 'ws://100.96.0.7:40000/ws?live=1'
    assert gwlink.device_socket({**target, 'mgmt_ui_scheme': 'https'}, 443, '', '') == 'wss://100.96.0.7:443/'
    class Socket:
        headers = Headers({
            'Authorization': SERVICE, 'Sec-WebSocket-Key': 'k', 'Sec-WebSocket-Version': '13',
            'X-Device-Assertion': 'eyJ.assertion', 'Cookie': 'session=device', 'X-Gateway-Host': '100.96.0.7'})
    sent = gwlink._socket_headers(Socket())
    names = {k.lower() for k in sent}
    assert not names & {'authorization', 'sec-websocket-key', 'sec-websocket-version', 'x-gateway-host'}, names
    assert sent['X-Device-Assertion'] == 'eyJ.assertion' and sent['Cookie'] == 'session=device'


class Gzipped:
    """A gateway answering with its console's gzipped, immutable chunk."""

    BODY = b'\x1f\x8b gzipped bytes'

    def __init__(self):
        self.calls = 0

    def request(self, method, url, **kwargs):
        self.calls += 1
        body = self.BODY

        class Raw:
            headers = {'Content-Type': 'text/javascript', 'Content-Encoding': 'gzip',
                       'Content-Length': str(len(body)), 'Connection': 'Keep-Alive',
                       'Cache-Control': 'public, max-age=31536000, immutable'}

            def read(self, decode_content=True):
                assert decode_content is False, 'the body was decoded on the way through'
                return body

            def stream(self, size, decode_content=True):
                assert decode_content is False, 'the body was decoded on the way through'
                yield body

        class Upstream:
            status_code = 200
            raw = Raw()
            headers = Raw.headers

        return Upstream()


def asset(path, model='openwrt', encoding='gzip, br'):
    # Streamed and read raw: the client would otherwise gunzip the body,
    # which is the thing under test.
    with client.stream(
            'GET', f'/gateways/0000000000000011/ui/{path}',
            headers={'X-Gateway-Host': '10.66.0.7', 'X-Gateway-Ui-Port': '443',
                     'X-Gateway-Ui-Scheme': 'https', 'X-Gateway-Model': model,
                     'Accept-Encoding': encoding}) as response:
        return response.status_code, response.headers, b''.join(response.iter_raw())


def test_console_chunks_are_kept_and_stay_gzipped():
    """Every Web UI open is a new host, so the browser never has the console
    cached; one copy here answers for every gateway on that build, and the
    gateway's gzip reaches the browser as it was sent."""
    gateway = Gzipped()
    gwlink._ui_session = gateway
    gwlink._assets = gwlink._AssetCache()
    gwlink.check_reachable = lambda host: host
    first = asset('assets/index-DFpJVYGf.js')
    second = asset('assets/index-DFpJVYGf.js')
    assert gateway.calls == 1, 'a hashed chunk crossed the tunnel twice'
    # The same answer both times, but for the count of requests left (RateLimit).
    same = [(status, {k: v for k, v in headers.items() if k.lower() != 'ratelimit'}, body)
            for status, headers, body in (first, second)]
    assert same[0] == same[1]
    status, headers, body = first
    assert status == 200 and body == Gzipped.BODY
    assert headers.get('Content-Encoding') == 'gzip'
    assert headers.get('Content-Length') == str(len(Gzipped.BODY))
    assert 'Connection' not in headers and 'Keep-Alive' not in headers

    asset('assets/index-DFpJVYGf.js', encoding='identity')
    asset('assets/index-DFpJVYGf.js', model='systemd')
    assert gateway.calls == 3, 'one encoding or one model answered for another'


def test_live_answers_are_never_kept():
    gateway = Gzipped()
    gwlink._ui_session = gateway
    gwlink._assets = gwlink._AssetCache()
    gwlink.check_reachable = lambda host: host
    for path in ('api/system/summary', 'index.html', 'assets/logo.png', 'api/system/summary'):
        status, headers, body = asset(path)
        assert headers.get('Content-Encoding') == 'gzip' and body == Gzipped.BODY
    assert gateway.calls == 4


class Page:
    """A gateway answering with its console's index.html, as uhttpd serves a
    static file: a Last-Modified and nothing about caching."""

    def __init__(self, cache_control=None):
        self.headers = {'Content-Type': 'text/html', 'Content-Length': '9',
                        'Last-Modified': 'Thu, 01 Jan 1970 00:00:00 GMT'}
        if cache_control:
            self.headers['Cache-Control'] = cache_control

    def request(self, method, url, **kwargs):
        headers = self.headers

        class Raw:
            def stream(self, size, decode_content=True):
                yield b'<!doctype'

        class Upstream:
            status_code = 200
            raw = Raw()

        Upstream.raw.headers = headers
        Upstream.headers = headers
        return Upstream()


def test_a_page_is_checked_on_every_load():
    """Kept by the browser's own heuristic, a console's index.html outlived
    the upgrade that replaced the assets it points at."""
    gwlink._ui_session = Page()
    gwlink.check_reachable = lambda host: host
    status, headers, body = asset('network/ports')
    assert status == 200 and headers.get('Cache-Control') == 'no-cache', headers
    gwlink._ui_session = Page('max-age=60')
    assert asset('index.html')[1].get('Cache-Control') == 'max-age=60', 'a page that says is taken at its word'



def test_every_socket_route_has_its_handler():
    """A socket to a device's root (the camera's /__port/12351/) was once
    accepted and then died, worker and all, for want of a handler. Each one
    reaches its handler on a thread of its own, which refuses a caller with
    no service token on the socket itself: a 1008 close, or on a terminal a
    red line in it and then the close."""
    eui = '0000000000000012'
    terminals = ('shell', 'tui', 'lan-shell', 'lan-telnet')
    for path in (f'/gateways/{eui}/ui-ws/', f'/gateways/{eui}/ui-ws/__port/12351/',
                 *(f'/gateways/{eui}/{name}' for name in (*terminals, 'session', 'tcp'))):
        try:
            with client.websocket_connect(path) as ws:
                if path.rsplit('/', 1)[1] in terminals:
                    assert 'Unauthorized' in ws.receive_text(), path
                ws.receive_text()
        except WebSocketDisconnect as e:
            if path.rsplit('/', 1)[1] not in terminals:
                assert (e.code, e.reason) == (1008, 'Unauthorized'), (path, e.code, e.reason)
        else:
            raise AssertionError(f'{path} was not refused')


if __name__ == '__main__':
    for name, fn in sorted(globals().items()):
        if name.startswith('test_') and callable(fn):
            fn()
            print(f'ok  {name}')
