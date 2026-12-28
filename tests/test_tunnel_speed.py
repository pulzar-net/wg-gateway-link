"""tunnel_speed against a stand-in for the gateway's tunnel console: the
probe sizes each direction, the gateway's count is the download's, and the
endpoint refuses anything but a WireGuard address."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from wg_gateway_link import tunnel_speed

seen = {'sink': [], 'source': []}


class Console(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        url = urlparse(self.path)
        assert url.path == '/api/speedtest/tunnel/source'
        n = int(parse_qs(url.query)['bytes'][0])
        seen['source'].append(n)
        self.send_response(200)
        self.send_header('Content-Length', str(n))
        self.end_headers()
        while n:
            k = min(n, 65536)
            self.wfile.write(b'x' * k)
            n -= k

    def do_POST(self):
        assert self.path == '/api/speedtest/tunnel/sink'
        n = int(self.headers['Content-Length'])
        assert self.headers.get('Transfer-Encoding') is None
        got = 0
        while got < n:
            chunk = self.rfile.read(min(65536, n - got))
            if not chunk:
                break
            got += len(chunk)
        seen['sink'].append(got)
        body = json.dumps({'received': got, 'seconds': 0}).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


server = ThreadingHTTPServer(('127.0.0.1', 0), Console)
threading.Thread(target=server.serve_forever, daemon=True).start()

r = tunnel_speed.measure('127.0.0.1', server.server_address[1], 1)
assert r['downloadMbps'] > 0 and r['uploadMbps'] > 0 and r['pingMs'] >= 0, r
# A probe each way, then a run sized from it; the run is never below a probe.
assert len(seen['sink']) == 2 and seen['sink'][0] == tunnel_speed.PROBE, seen
assert seen['sink'][1] >= tunnel_speed.PROBE and r['bytesReceived'] == seen['sink'][1], (seen, r)
assert seen['source'][:5] == [1] * 5 and seen['source'][5] == tunnel_speed.PROBE, seen
assert seen['source'][6] <= tunnel_speed.MAX_BYTES and r['bytesSent'] == seen['source'][6], (seen, r)
server.shutdown()

import os  # noqa: E402

os.environ['WIREGUARD_HUB_ADDRESS'] = '100.96.0.1/16'
from wg_gateway_link import app  # noqa: E402

from fastapi.testclient import TestClient
from wg_gateway_link.auth import caller
app.app.dependency_overrides[caller] = lambda: None
client = TestClient(app.app)
# An address off the tunnel, a LAN's, none: refused before anything is sent.
for host in ('10.1.2.3', '192.168.1.1', None):
    answer = client.post('/gateways/x/speedtest', json={'mgmtHost': host, 'mgmtUiPort': 8080})
    assert answer.status_code == 409, (host, answer.status_code, answer.json())
answer = client.post('/gateways/x/speedtest', json={'mgmtHost': '100.96.0.9', 'mgmtUiPort': True})
assert answer.status_code == 400, answer.json()
print('tunnel speed ok')
