# Source proof (plugin)

An optional plugin that tells the caller which address a device's own
connection came from. It is for a link that can't be dialed, such as a
cellular modem in router mode, which answers at its own address and passes
nothing in. It is off until named:

```
GATEWAY_LINK_PLUGINS=wg_gateway_link.contrib.source_proof
NETGUARD_ALLOW_INBOUND="tun*:5201"
```

In the chart: `plugins: [wg_gateway_link.contrib.source_proof]` and
`wireguard.netguardAllowInbound: "tun*:5201"`, with the interface in
`wireguard.netguardInterfaces`.

## How it works

1. The caller makes a token (64 lowercase hex), asks `POST /source-proof`
   with `{"token": ...}` for the `url`, and hands both to the device.
2. The device fetches `url` (`http://<pod address>:5201/p/<token>`) through
   the link, so the connection carries the link's address.
3. The caller asks `POST /source-proof` again: `from` is the address the
   token arrived from in the last ten minutes, or `null`.

| Answer | |
|---|---|
| `200 {"from": "<address>" \| null, "url": "<url>" \| null}` | `url` is null when the pod has no interface named `SOURCE_PROOF_INTERFACE`* |
| `400` | the token is not 64 lowercase hex |
| `401` | the caller check failed, as on every route |
| `503` | the listener isn't running |

The proof is TCP, so an address is recorded only after a handshake whose
reply went to it. Anything behind the same modem can send from its address
too, so count the proof only where nobody else can name that address.

The listener answers one fixed-length path. It keeps a token for ten minutes,
holds at most 4096 tokens and eight from any one address, and drops a
connection that is silent for five seconds. It runs once per pod: other
workers ask it over loopback.

| Variable | Default | |
|---|---|---|
| `SOURCE_PROOF_PORT` | `5201` | The listener's port. |
| `SOURCE_PROOF_INTERFACE` | `tun` | Interface-name prefix whose first IPv4 address goes in `url`. |
