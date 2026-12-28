"""Plugins: GATEWAY_LINK_PLUGINS adds routes behind the caller check, fields
to /health and start/stop hooks; a plugin that fails stops the service.

    python test_plugins.py
"""

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

PROBE = r'''
import json
from fastapi.testclient import TestClient
from wg_gateway_link import app as link
import demo_plugin
out = {}
with TestClient(link.app) as client:
    out['unauthorized'] = client.get('/demo-plugin/ping').status_code
    link.app.dependency_overrides[link.caller] = lambda: None
    r = client.get('/demo-plugin/ping')
    out['ping'] = [r.status_code, r.json()]
    out['health'] = client.get('/health').json()
out['events'] = demo_plugin.events
print(json.dumps(out))
'''


def run(plugins):
    env = {**os.environ, 'GATEWAY_LINK_PLUGINS': plugins, 'GATEWAY_VPN_CIDRS': '100.96.0.0/16',
           'OIDC_ISSUER': 'https://idp.example/realms/demo', 'OIDC_AUDIENCE': 'gateway-link',
           'PYTHONPATH': os.pathsep.join(filter(None, [os.path.join(HERE, 'plugins_fixture'),
                                                       os.environ.get('PYTHONPATH')]))}
    return subprocess.run([sys.executable, '-c', PROBE], capture_output=True, text=True, env=env)


def main():
    result = run('demo_plugin')
    assert result.returncode == 0, result.stderr
    out = json.loads(result.stdout.strip().splitlines()[-1])
    assert out['unauthorized'] == 401, out
    assert out['ping'] == [200, {'pong': True, 'reach': '100.96.0.9'}], out
    assert out['health']['demoPlugin'] == 'ready', out['health']
    assert out['health']['plugins'] == ['demo_plugin'], out['health']
    assert out['events'] == ['start', 'stop'], out['events']

    for name in ('broken_plugin', 'no_such_plugin'):
        result = run(name)
        assert result.returncode != 0, f'{name}: the service started without its plugin'
    print('plugins: ok')


if __name__ == '__main__':
    main()
