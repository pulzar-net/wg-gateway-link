"""The reach guard and what the instance says about itself.

Pinned:

  - the gateway ranges come from GATEWAY_VPN_CIDRS alone: with none set,
    every address is refused, and no built-in range admits anything;
  - inside the ranges, never a subnet's network or broadcast address, the
    hub's own address, the cluster's pod and service ranges, loopback,
    link-local or multicast, and never a hostname;
  - every gateway call runs that guard, so an address outside the ranges is
    refused before any connection is made;
  - WIREGUARD_HUB=0 turns the /wireguard routes into 404s rather than writing
    a peer set nothing will read;
  - /ssh/keys returns a public key only;
  - /health names the ranges, the hub and the session store.

Each instance is a fresh interpreter, because the service reads its ranges
once at start, as the pod does.

    python test_reach.py
"""

import json
import os
import subprocess
import sys
import tempfile

PROBE = r'''
import json, os
from wg_gateway_link import app as link
from fastapi.testclient import TestClient
from wg_gateway_link.auth import caller
link.app.dependency_overrides[caller] = lambda: None
client = TestClient(link.app)
hosts = json.loads(os.environ['HOSTS'])
out = {'reach': {}}
for host in hosts:
    try:
        link.check_reachable(host)
        out['reach'][host] = True
    except link.UnreachableHost:
        out['reach'][host] = False
r = client.post('/gateways/0000000000000011/status',
                json={'mgmtHost': '192.0.2.10', 'model': 'openwrt'})
out['status'] = [r.status_code, r.json()]
r = client.put('/wireguard/peers', json={'version': 'v', 'peers': []})
out['wireguard'] = r.status_code
out['keys'] = client.post('/ssh/keys').json()
out['health'] = client.get('/health').json()
print(json.dumps(out))
'''

HOSTS = ['100.96.0.2', '100.96.255.254', '100.96.0.0', '100.96.255.255', '100.96.0.1',
         '10.9.0.5', '10.9.0.0', '10.42.0.7', '10.43.0.1', '192.0.2.10', '127.0.0.1',
         '169.254.1.1', '224.0.0.1', 'gateway.example', '', '172.16.0.1']


def instance(env):
    clean = {k: v for k, v in os.environ.items()
             if not k.startswith(('GATEWAY_', 'WIREGUARD_'))}
    with tempfile.TemporaryDirectory() as tmp:
        result = subprocess.run(
            [sys.executable, '-c', PROBE], capture_output=True, text=True,
            env={**clean, **env, 'HOSTS': json.dumps(HOSTS),
                 'GATEWAY_EPHEMERAL_DIR': tmp, 'WIREGUARD_STATE_DIR': tmp})
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout.strip().splitlines()[-1])


def admitted(out):
    return [h for h, ok in out['reach'].items() if ok]


def main():
    bare = instance({})
    assert admitted(bare) == [], f'no ranges configured, yet admitted {admitted(bare)}'
    assert bare['status'][0] == 409, bare['status']
    assert bare['health']['cidrs'] == [], bare['health']

    hub = instance({'GATEWAY_VPN_CIDRS': '100.96.0.0/16,10.9.0.0/24',
                    'WIREGUARD_HUB_ADDRESS': '100.96.0.1/16', 'GATEWAY_LINK_NETWORK': 'demo',
                    'GATEWAY_CLUSTER_CIDRS': '10.42.0.0/16,10.43.0.0/16'})
    assert admitted(hub) == ['100.96.0.2', '100.96.255.254', '10.9.0.5'], admitted(hub)
    # An address outside the ranges is refused before anything is dialled.
    assert hub['status'][0] == 409 and 'outside' in hub['status'][1]['error'], hub['status']
    assert hub['wireguard'] == 200, hub['wireguard']
    health = hub['health']
    assert health['network'] == 'demo' and health['hub'] is True, health
    assert health['cidrs'] == ['100.96.0.0/16', '10.9.0.0/24'], health
    assert health['sessionStore'] == 'process', health

    # A range that holds the cluster's: the cluster still wins.
    wide = instance({'GATEWAY_VPN_CIDRS': '10.0.0.0/8', 'WIREGUARD_HUB': '0'})
    assert '10.42.0.7' not in admitted(wide) and '10.43.0.1' not in admitted(wide), admitted(wide)
    assert '10.9.0.5' in admitted(wide) and '10.9.0.0' in admitted(wide), admitted(wide)
    assert wide['wireguard'] == 404, wide['wireguard']
    assert wide['health']['hub'] is False and wide['health']['tunnelUp'] is None, wide['health']

    keys = hub['keys']
    assert set(keys) == {'keyId', 'publicKey'}, keys
    assert keys['publicKey'].startswith('ssh-ed25519 '), keys
    assert 'PRIVATE' not in json.dumps(keys), 'a private key left the pod'
    print('reach: ok')


if __name__ == '__main__':
    main()
