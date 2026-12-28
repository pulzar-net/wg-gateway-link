"""/wireguard/peers/status answers only for the peers it is asked about.

A shared hub holds every organization's gateways; the answer must hold the
requested keys and nothing else.

    python test_wireguard_status.py
"""

import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
A, B, C = ('A' * 43 + '=', 'B' * 43 + '=', 'C' * 43 + '=')

PROBE = r'''
import json, os, sys
from wg_gateway_link import app as link
from fastapi.testclient import TestClient
from wg_gateway_link.auth import caller
link.app.dependency_overrides[caller] = lambda: None
client = TestClient(link.app)
out = {}
r = client.post('/wireguard/peers/status', json={'keys': [os.environ['A'], os.environ['C']]})
out['ok'] = [r.status_code, r.json()]
out['bad'] = client.post('/wireguard/peers/status', json={'keys': ['nope']}).status_code
out['none'] = client.post('/wireguard/peers/status', json={}).status_code
os.remove(os.path.join(os.environ['WIREGUARD_STATE_DIR'], 'status.json'))
out['down'] = client.post('/wireguard/peers/status', json={'keys': [os.environ['A']]}).status_code
print(json.dumps(out))
'''

with tempfile.TemporaryDirectory() as tmp:
    peer = {'endpoint': '203.0.113.9:4000', 'latestHandshake': 5, 'rx': 1, 'tx': 2}
    with open(os.path.join(tmp, 'status.json'), 'w') as handle:
        json.dump({'version': 'v1', 'publicKey': 'H' * 43 + '=',
                   'peers': {A: peer, B: peer}}, handle)
    result = subprocess.run(
        [sys.executable, '-c', PROBE], capture_output=True, text=True,
        env={**os.environ, 'HERE': HERE, 'A': A, 'C': C, 'GATEWAY_EPHEMERAL_DIR': tmp,
             'WIREGUARD_STATE_DIR': tmp,})
assert result.returncode == 0, result.stderr
out = json.loads(result.stdout.strip().splitlines()[-1])
status, body = out['ok']
assert status == 200 and list(body['peers']) == [A], body
assert B not in json.dumps(body), 'an unrequested peer leaked'
assert out['bad'] == 400 and out['none'] == 400 and out['down'] == 503, out
print('wireguard peer status ok')
