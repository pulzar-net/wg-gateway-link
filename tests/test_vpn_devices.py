"""People's devices on a hub: the peer set, and the forwards the hub allows.

Pinned:

  - PUT /wireguard/peers keeps a device's `reach` only for gateways in the
    same set, never another device and never an address outside the hub's
    ranges (refused, as any bad address is);
  - a device naming a gateway's key or address is left out, and the
    gateways' set still applies;
  - device-rules.sh empties the vpn_devices chain first, then lets each device
    open connections to exactly its gateways and take their replies, one
    rule pair per set of gateways; a device that reaches nothing gets no
    rule; and anything in peers.json that is not an address never reaches nft.

    python test_vpn_devices.py
"""

import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
RULES = os.path.join(os.path.dirname(HERE), 'wireguard', 'device-rules.sh')

K = {name: (name * 43)[:43] + '=' for name in 'ABCDEFGH'}

PROBE = r'''
import json, os, sys
from wg_gateway_link import app as link
from fastapi.testclient import TestClient
from wg_gateway_link.auth import caller
link.app.dependency_overrides[caller] = lambda: None
client = TestClient(link.app)
out = {}
for name, body in json.loads(os.environ['BODIES']).items():
    r = client.put('/wireguard/peers', json=body)
    out[name] = {'status': r.status_code}
    path = os.path.join(os.environ['WIREGUARD_STATE_DIR'], 'peers.json')
    if r.status_code == 200:
        out[name]['held'] = json.load(open(path))
print(json.dumps(out))
'''


def put(bodies):
    with tempfile.TemporaryDirectory() as tmp:
        env = {**os.environ, 'HERE': HERE, 'BODIES': json.dumps(bodies),
               'WIREGUARD_STATE_DIR': tmp, 'GATEWAY_VPN_CIDRS': '100.96.0.0/16',
               'WIREGUARD_HUB_ADDRESS': '100.96.0.1/16'}
        result = subprocess.run([sys.executable, '-c', PROBE], env=env, capture_output=True,
                                text=True, cwd=HERE)
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout.strip().splitlines()[-1])


def rules(held):
    with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False) as handle:
        json.dump(held, handle)
    try:
        result = subprocess.run(['sh', RULES, handle.name, 'wg0'], capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
        return result.stdout.splitlines()
    finally:
        os.unlink(handle.name)


def main():
    subprocess.run(['sh', '-n', RULES], check=True)
    gateways = [{'publicKey': K['A'], 'address': '100.96.0.2'},
                {'publicKey': K['B'], 'address': '100.96.0.3'},
                {'publicKey': K['C'], 'address': '100.96.0.4'}]
    out = put({
        'set': {'version': 'v1', 'peers': gateways + [
            # Org A's device: its gateways, plus a device address it must not get.
            {'publicKey': K['D'], 'address': '100.96.255.254',
             'reach': ['100.96.0.3', '100.96.0.2', '100.96.255.253']},
            # Org B's device.
            {'publicKey': K['E'], 'address': '100.96.255.253', 'reach': ['100.96.0.4']},
            # A second device of org A, same gateways: one rule for both.
            {'publicKey': K['H'], 'address': '100.96.255.250',
             'reach': ['100.96.0.2', '100.96.0.3']},
            # A gateway's key, and a gateway's address: left out.
            {'publicKey': K['A'], 'address': '100.96.255.252', 'reach': []},
            {'publicKey': K['F'], 'address': '100.96.0.4', 'reach': []},
            # Reaches nothing yet: a peer, but no rule.
            {'publicKey': K['G'], 'address': '100.96.255.251', 'reach': []},
        ]},
        'outside': {'version': 'v2', 'peers': gateways + [
            {'publicKey': K['D'], 'address': '100.96.255.254', 'reach': ['10.43.0.10']}]},
        'not-a-list': {'version': 'v3', 'peers': gateways + [
            {'publicKey': K['D'], 'address': '100.96.255.254', 'reach': '100.96.0.2'}]},
    })

    held = out['set']['held']['peers']
    by_address = {p['address']: p for p in held}
    assert out['set']['status'] == 200, out
    assert [p['address'] for p in held[:3]] == ['100.96.0.2', '100.96.0.3', '100.96.0.4']
    assert all('reach' not in p for p in held[:3]), 'gateways stay plain peers'
    assert by_address['100.96.255.254']['reach'] == ['100.96.0.2', '100.96.0.3'], held
    assert by_address['100.96.255.253']['reach'] == ['100.96.0.4'], held
    assert '100.96.255.252' not in by_address, "a device with a gateway's key is left out"
    assert by_address['100.96.0.4']['publicKey'] == K['C'], "the gateway keeps its address"
    assert sum(p['publicKey'] == K['F'] for p in held) == 0
    assert by_address['100.96.255.251']['reach'] == []
    assert out['outside']['status'] == 400, out
    assert out['not-a-list']['status'] == 400, out

    lines = rules(out['set']['held'])
    assert lines[0] == 'flush chain inet gateway_link vpn_devices', lines
    assert lines[1:] == [
        'add rule inet gateway_link vpn_devices iifname "wg0" oifname "wg0" ip saddr { 100.96.255.250, '
        '100.96.255.254 } ip daddr { 100.96.0.2, 100.96.0.3 } accept',
        'add rule inet gateway_link vpn_devices iifname "wg0" oifname "wg0" ip saddr { 100.96.0.2, '
        '100.96.0.3 } ip daddr { 100.96.255.250, 100.96.255.254 } ct state established,related '
        'accept',
        'add rule inet gateway_link vpn_devices iifname "wg0" oifname "wg0" ip saddr { 100.96.255.253 } '
        'ip daddr { 100.96.0.4 } accept',
        'add rule inet gateway_link vpn_devices iifname "wg0" oifname "wg0" ip saddr { 100.96.0.4 } '
        'ip daddr { 100.96.255.253 } ct state established,related accept',
    ], lines

    # No devices: the chain is emptied and nothing else.
    assert rules({'version': 'g', 'peers': gateways}) == ['flush chain inet gateway_link vpn_devices']

    # Whatever the file holds, only addresses reach nft.
    hostile = {'peers': [{'address': '100.96.255.254 } accept; add rule x',
                          'reach': ['100.96.0.2']},
                         {'address': '100.96.255.253',
                          'reach': ['100.96.0.2 } ip daddr 0.0.0.0/0 accept #']}]}
    assert rules(hostile) == ['flush chain inet gateway_link vpn_devices'], rules(hostile)

    print('vpn devices: ok')


if __name__ == '__main__':
    sys.exit(main())
