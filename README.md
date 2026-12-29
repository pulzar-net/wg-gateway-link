# wg-gateway-link

A WireGuard hub and the one route from a support console to the devices
behind it: their web UIs, SSH shells, telnet and TCP forwards. It signs in to
those devices for the technician, keeps the device's session on the server,
and never hands the device's cookies to the browser.

gateway-link decides nothing. It holds no users, organizations or database.
A decision service of yours (a console, an operator portal) decides who may open
what, then calls gateway-link with an OIDC client-credentials token and the
connection details for that one request: the device's tunnel address, ports,
host key, and, when it should sign in, a write-only credential.

```
browser ──> your console ──(OIDC token, target, credential)──> gateway-link ──WireGuard──> device
              decides                                              routes, signs in
```

## What it does

- **WireGuard hub.** A sidecar owns `wg0`; the service hands it the peer set
  your console pushes (`PUT /wireguard/peers`) and reads back handshakes.
  Gateways cannot reach each other or the pod; a person's device peer reaches
  only the gateways it is given.
- **Reach guard.** Every dial is to a literal IP inside `GATEWAY_VPN_CIDRS`,
  never the cluster, the hub itself, loopback, link-local or a subnet's
  network or broadcast address. Nothing is reachable until you set the ranges.
- **Web UI proxy** (`/gateways/{id}/ui/...`, `/ui-ws/...`): HTTP and
  WebSockets to the device's UI, with the console CA and name pinning for
  devices that carry a console certificate.
- **Shells**: SSH with short-lived certificates (`POST /ssh/keys`), a fleet
  key, pinned host keys; LAN SSH and telnet through a gateway's forwards; a
  raw TCP tunnel for `ssh -J`.
- **Credentials from OpenBao**: a product-signed grant (a two-minute JWT)
  redeems one stored device credential; the secret never passes through
  the product. See [docs/openbao.md](docs/openbao.md).
- **SOCKS5 per site** (`/gateways/{id}/socks`): plain TCP from a cloud
  service to devices on one site's LAN, through that site's gateway, when
  every site is 192.168.1.x. See [docs/socks.md](docs/socks.md).
- **Automatic sign-in** to device UIs and shells, with a server-side session
  jar. See [docs/sign-in.md](docs/sign-in.md).
- **Audit events** for every credential use, to the log and optionally a
  signed webhook.

The internal API is described in [spec/openapi.yaml](spec/openapi.yaml).

## Run it

The image runs two containers from the same build: the app (unprivileged,
read-only root) and the hub sidecar (`/app/wireguard/hub.sh`, `NET_ADMIN`).
The Helm chart in [charts/wg-gateway-link](charts/wg-gateway-link) wires them
together:

```bash
helm install gateway-link charts/wg-gateway-link \
  --set oidc.issuer=https://idp.example/realms/support \
  --set oidc.audience=gateway-link \
  --set network.cidrs='{100.96.0.0/16}' \
  --set wireguard.address=100.96.0.1/16 \
  --set wireguard.generateKey=true
```

With `wireguard.generateKey=true` the hub makes its private key on its own
volume the first time and never shows it; `GET /wireguard/status` gives the
public key. Or supply one with `wireguard.existingSecret`.

All settings are in [docs/configuration.md](docs/configuration.md).

## Extending it

- **Device models** (`GATEWAY_MODELS_PATH`): the status and restart commands
  per model. The bundled catalog has `systemd` and `openwrt`.
- **Login recipes** (`RECIPE_DIR`): how a vendor's UI signs in, as a
  declarative JSON document or a WebAssembly planner from a device-type
  package. See [docs/recipes.md](docs/recipes.md).
- **Plugins** (`GATEWAY_LINK_PLUGINS`): Python modules that add routes behind
  the same authentication, health fields and background work. Build an image
  `FROM` this one with the plugin installed. One ships in the image, off by
  default: [source proof](docs/source-proof.md).

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[test]'
python tests/run.py
```

`test_session.py` and `test_certificate.py` need OpenSSH's `sshd`; the
netguard and hub tests need `sh`. CI runs everything, plus shellcheck, the
chart, the spec and the image.

## License

Apache-2.0. See [LICENSE](LICENSE).
