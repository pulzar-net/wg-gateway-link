"""The source-proof plugin (contrib/source_proof.py): a token fetched from the
listener is answered with the address it came from; the route is behind the
caller check; the store keeps at most PER_SOURCE per address and LIMIT in all.

    python tests/test_source_proof.py
"""

import os
import socket
import urllib.error
import urllib.request


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


PORT = free_port()
os.environ.update({'GATEWAY_LINK_PLUGINS': 'wg_gateway_link.contrib.source_proof',
                   'SOURCE_PROOF_PORT': str(PORT), 'SOURCE_PROOF_INTERFACE': 'lo',
                   'OIDC_ISSUER': 'https://idp.example/realms/demo', 'OIDC_AUDIENCE': 'gateway-link'})

from fastapi.testclient import TestClient  # noqa: E402

from wg_gateway_link import app as link  # noqa: E402
from wg_gateway_link.contrib import source_proof  # noqa: E402

TOKEN = 'ab' * 32


def fetch(path):
    try:
        with urllib.request.urlopen(f'http://127.0.0.1:{PORT}{path}', timeout=3) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def check_store():
    source_proof._seen.clear()
    for i in range(source_proof.PER_SOURCE + 3):
        source_proof.record(f'{i:064x}', '10.0.0.1', now=float(i))
    own = [t for t, (a, _) in source_proof._seen.items() if a == '10.0.0.1']
    assert len(own) == source_proof.PER_SOURCE, own
    assert source_proof.sent_from(f'{0:064x}', now=20.0) is None, 'the oldest was kept'
    assert source_proof.sent_from(f'{10:064x}', now=20.0) == '10.0.0.1'
    assert source_proof.sent_from(f'{10:064x}', now=10.0 + source_proof.KEEP + 1) is None
    source_proof._seen.clear()
    print('  ok    the store keeps eight per address, for ten minutes')


def main():
    print('source proof')
    check_store()
    with TestClient(link.app) as client:
        assert client.post('/source-proof', json={'token': TOKEN}).status_code == 401
        link.app.dependency_overrides[link.caller] = lambda: 'test-caller'
        health = client.get('/health').json()
        assert health['sourceProof'] == {'port': PORT, 'address': '127.0.0.1'}, health
        assert 'wg_gateway_link.contrib.source_proof' in health['plugins'], health
        for bad in ('', 'AB' * 32, 'ab' * 31, 'ab' * 32 + '\n', 7):
            assert client.post('/source-proof', json={'token': bad}).status_code == 400, bad
        before = client.post('/source-proof', json={'token': TOKEN}).json()
        assert before == {'from': None, 'url': f'http://127.0.0.1:{PORT}/p/{TOKEN}'}, before
        print('  ok    the route is guarded, checks the token and names the url')
        assert fetch(f'/p/{TOKEN}') == 204
        assert fetch('/p/nothex') == 404 and fetch(f'/x/{TOKEN}') == 404 and fetch('/') == 404
        after = client.post('/source-proof', json={'token': TOKEN}).json()
        assert after['from'] == '127.0.0.1', after
        print('  ok    a fetched token is answered with its source')
        assert source_proof.start(PORT) is None, 'a second worker bound the port again'
        print('  ok    a second worker leaves the listener to the first')
    print('source proof: ok')


if __name__ == '__main__':
    main()
