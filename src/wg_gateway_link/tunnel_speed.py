"""How fast the WireGuard tunnel to one gateway is, from this end.

A gateway's own speed test is straight to the internet; this is the other
half, the path the console, SSH and management ride: this pod to the gateway
over wg0, to a plain-HTTP port the gateway keeps for the hub. The gateway
answers two endpoints with filler and a count (PulzrOS implements them):

  GET  /api/speedtest/tunnel/source?bytes=N   N bytes, the gateway's upload
  POST /api/speedtest/tunnel/sink             a body, the gateway's download

Each direction is sized from a short probe so it lasts about `seconds`, with
a Content-Length the gateway can check, rather than cut off at a deadline:
the gateway counts what it received, and a cut-off stream would leave it
nothing to answer with. The ping is the median of a few one-byte fetches,
which is a round trip through the tunnel and the gateway's HTTP stack, the
latency the console feels.
"""

import statistics
import time

import requests

PROBE = 2 * 1024 * 1024
MAX_BYTES = 256 * 1024 * 1024
CHUNK = 64 * 1024
_FILLER = b'x' * CHUNK


class _Filler:
    """A request body of `size` bytes, with a length requests can send as
    Content-Length rather than chunked: the gateway's sink wants one."""

    def __init__(self, size):
        self.size = size
        self.left = size

    def __len__(self):
        return self.size

    def read(self, n=-1):
        if self.left <= 0:
            return b''
        n = CHUNK if n is None or n < 0 or n > CHUNK else n
        n = min(n, self.left)
        self.left -= n
        return _FILLER[:n]


def _download(session, base, size, timeout):
    """Seconds to send `size` bytes to the gateway, and what it says it got."""
    started = time.monotonic()
    r = session.post(f'{base}/sink', data=_Filler(size), timeout=timeout,
                     headers={'Content-Type': 'application/octet-stream'})
    r.raise_for_status()
    took = time.monotonic() - started
    return took, int(r.json().get('received') or 0)


def _upload(session, base, size, timeout):
    """Seconds to take `size` bytes from the gateway, and how many came."""
    started = time.monotonic()
    got = 0
    with session.get(f'{base}/source', params={'bytes': size}, stream=True, timeout=timeout) as r:
        r.raise_for_status()
        for chunk in r.iter_content(CHUNK):
            got += len(chunk)
    return time.monotonic() - started, got


def _sized(rate, seconds):
    return int(max(PROBE, min(MAX_BYTES, rate * seconds)))


def measure(host, port, seconds):
    base = f'http://{host}:{port}/api/speedtest/tunnel'
    timeout = seconds * 3 + 10
    with requests.Session() as session:
        pings = []
        for _ in range(5):
            t = time.monotonic()
            session.get(f'{base}/source', params={'bytes': 1}, timeout=10).content
            pings.append((time.monotonic() - t) * 1000)

        took, got = _download(session, base, PROBE, timeout)
        took, got = _download(session, base, _sized(got / max(took, 0.001), seconds), timeout)
        down = got * 8 / max(took, 0.001) / 1e6
        received = got

        took, got = _upload(session, base, PROBE, timeout)
        took, got = _upload(session, base, _sized(got / max(took, 0.001), seconds), timeout)
        up = got * 8 / max(took, 0.001) / 1e6

    return {
        'downloadMbps': round(down, 2),
        'uploadMbps': round(up, 2),
        'pingMs': round(statistics.median(pings), 1),
        'bytesReceived': received,
        'bytesSent': got,
    }
