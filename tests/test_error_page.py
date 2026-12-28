"""What a browser is shown when this service fails, and what a caller gets.

This service answers a browser with the error page and a caller with JSON,
and marks both with ERROR_HEADER so the caller can tell its failures from a
device's answers.
"""

import html


from fastapi.testclient import TestClient  # noqa: E402

from wg_gateway_link import app as gwlink  # noqa: E402
from wg_gateway_link import error_page  # noqa: E402
from wg_gateway_link.auth import caller  # noqa: E402

gwlink.app.dependency_overrides[caller] = lambda: None
client = TestClient(gwlink.app, raise_server_exceptions=False)

BROWSER = {'Accept': 'text/html,application/xhtml+xml,*/*;q=0.8'}
API = {'Accept': 'application/json'}
# A gateway, with its model: a target without one is a LAN device's UI, which
# gets a fresh connection per request instead of the pool patched below.
GATEWAY = {'X-Gateway-Host': '10.66.0.7', 'X-Gateway-Ui-Port': '443',
           'X-Gateway-Ui-Scheme': 'https', 'X-Gateway-Model': 'openwrt'}


class Failing:
    def __init__(self, error):
        self.error = error

    def request(self, *a, **k):
        raise self.error


def proxy(headers, error):
    gwlink._ui_session = Failing(error)
    gwlink.check_reachable = lambda host: host
    return client.get('/gateways/g/ui/', headers={**GATEWAY, **headers})


def mimetype(response):
    return response.headers['content-type'].split(';')[0]


def test_every_case_renders():
    for case, (status, title, sentence, _) in error_page.CASES.items():
        page = error_page.render(case)
        assert f'<title>{title}</title>' in page, case
        assert f'<p class="status">{status}</p>' in page, case
        assert html.escape(sentence) in page, case
        assert 'Go to the console' in page, case
        assert '<script' not in page, 'a page needs no script unless it retries'
        assert '{{' not in page, 'a placeholder was left in'


def test_message_is_escaped():
    page = error_page.render('refused', message='<img src=x onerror=alert(1)> {{title}}')
    assert '<img' not in page and '&lt;img' in page and '{{title}}' in page


def test_actions():
    page = error_page.render('offline', gateway_url='https://console.example/device/h',
                             home_url='https://console.example/', autoretry=True)
    assert 'class="primary" href="">Retry' in page
    assert 'href="https://console.example/device/h">Back to the gateway' in page
    assert '<script>' in page and 'id="note"' in page
    assert 'Retry' not in error_page.render('expired'), 'a dead link is not worth retrying'


def test_browser_gets_the_page_and_a_caller_gets_json():
    page = proxy(BROWSER, gwlink.requests.ConnectTimeout('x'))
    assert page.status_code == 502 and mimetype(page) == 'text/html'
    assert page.headers['X-Gateway-Link-Error'] == 'offline'
    assert 'Gateway not answering' in page.text

    api = proxy(API, gwlink.requests.ConnectionError('broke'))
    assert api.status_code == 502 and mimetype(api) == 'application/json'
    assert api.headers['X-Gateway-Link-Error'] == 'dropped'
    assert 'error' in api.json()

    fetch = proxy({'Accept': '*/*'}, gwlink.requests.ConnectionError('broke'))
    assert mimetype(fetch) == 'application/json', 'an XHR was handed a page'


def _boom():
    raise RuntimeError('boom')


gwlink.app.add_api_route('/boom', _boom)


def test_framework_defaults_are_ours():
    page = client.get('/nope', headers=BROWSER)
    assert page.status_code == 404 and b'Page not found' in page.content
    crashed = client.get('/boom', headers=BROWSER)
    assert crashed.status_code == 500 and b'Something went wrong' in crashed.content
    assert crashed.headers['X-Gateway-Link-Error'] == 'internal'
    body = client.get('/nope', headers=API)
    assert body.status_code == 404 and body.json() == {'error': error_page.CASES['not_found'][2]}
    assert body.headers['X-Gateway-Link-Error'] == 'not_found'
    wrong = client.get('/hostkey', headers=API)
    assert (wrong.status_code, wrong.headers['Allow']) == (405, 'OPTIONS, POST'), wrong.headers
    assert client.options('/hostkey').status_code == 204


if __name__ == '__main__':
    for name, fn in sorted(globals().items()):
        if name.startswith('test_') and callable(fn):
            fn()
            print(f'ok  {name}')
