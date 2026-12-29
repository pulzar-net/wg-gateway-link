# SOCKS5 per site

A cloud service that talks plain TCP to devices at many sites (MQTT, SSH,
HTTPS, a device's own protocol) cannot route there: every site is
192.168.1.x. A SOCKS5 grant picks the site instead. Its connections leave
from that site's gateway.

```
caller ── POST /gateways/{id}/socks ──────────> grant: username, password, host, port
client ── SOCKS5 CONNECT 192.168.1.20:443 ────> gateway-link
       ── SSH direct-tcpip over the tunnel ───> the gateway ──> 192.168.1.20:443
```

## A grant

```json
POST /gateways/{id}/socks
{
  "mgmtHost": "100.96.0.2", "sshKeyId": "…", "sshCertificate": "…",
  "allow": ["192.168.1.0/24", {"address": "192.168.1.30", "ports": [1883, 8883]}],
  "ttlSeconds": 1800, "maxConnections": 16,
  "audit": {"org": "o-17"}
}
```

- The caller authenticates with its OIDC token, as on every route. The gateway
  target (`mgmtHost` and the SSH fields) passes the reach guard, and the gateway
  is signed in to over SSH right away. A credential block, if there is one,
  is used for that sign-in and then dropped.
- `allow` is the site's scanned LAN, or the devices you allow explicitly.
  Each entry is a private range, /16 or narrower (/48 for IPv6), with
  optional ports. A connection to anything else is refused, whatever the
  client asks.
- The answer is the grant's `username` and `password` (RFC 1929), plus
  `host`, `port` and `expiresAt`. The password is shown once.

The access token cannot be the SOCKS5 password, since RFC 1929 passwords are
at most 255 bytes. So the token buys a grant, and the grant's random
credential opens connections, for that site alone, until it expires or is
ended with `DELETE /gateways/{id}/socks/{grantId}`.

## Each connection

- Only CONNECT, and only to literal addresses: a name would let DNS pick the
  target after the check. Never loopback, link-local or multicast. No UDP.
- At most `maxConnections` at once per grant.
- It is carried as an SSH `direct-tcpip` channel from the gateway. The gateway's
  sshd must allow TCP forwarding (OpenSSH `AllowTcpForwarding`; dropbear
  allows it unless started with `-j`). gateway-link itself never dials a
  SOCKS target.
- If the gateway's SSH connection drops, the grant stops working. Ask for a new
  one.

## Audit

- `socks.grant`: the site, the gateway (`box`), the allow list, the caller and the TTL.
- `socks.connect`: the site, the target, the caller, and a `result` of `ok`,
  `refused` or `error`.
- `socks.close`: bytes each way and the duration.
- `socks.end`: `closed`, `expired` or `stopped`.

The caller's `audit` context is copied into each event.

## Exposure

SOCKS5 is plaintext, like the HTTP API. The NetworkPolicy admits only
`socks.callers`, which defaults to `networkPolicy.callers`. A caller outside
the cluster network should reach the endpoint through a mesh or a TLS
tunnel.

The protocol is [asyncio-socks-server](https://github.com/Amaindex/asyncio-socks-server),
pinned. `socks.py` is its policy addon.
