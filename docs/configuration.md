# Configuration

Everything is an environment variable, read once at start. The chart sets
them from `values.yaml`; `extraEnv` passes anything else.

## Calls (OIDC)

| Variable | Default | |
|---|---|---|
| `OIDC_ISSUER` | (required) | The token's `iss`. Unset: every route but `/health` answers 503. |
| `OIDC_AUDIENCE` | (required) | Must be in the token's `aud`. In Keycloak, add an audience mapper to the calling client. |
| `OIDC_JWKS_URL` | discovery | The issuer's keys. Unset: read from `<issuer>/.well-known/openid-configuration`, which must name the same issuer. |
| `OIDC_ALGORITHMS` | `RS256,ES256` | Asymmetric only; `HS*` and `none` stop the service. |
| `OIDC_ALLOWED_CLIENTS` | any | Comma-separated `azp` (or `client_id`) values. |
| `OIDC_REQUIRED_SCOPE` | none | Must be in the token's `scope`. |
| `OIDC_REQUIRED_ROLE` | none | Must be in `realm_access.roles` or `resource_access.<client>.roles`. |
| `OIDC_ROLE_CLIENT` | any client | Read roles from this `resource_access` client only. |
| `OIDC_LEEWAY_SECONDS` | `30` | Clock skew allowed on `exp`, `nbf`, `iat`. |
| `OIDC_USER_AGENT` | `wg-gateway-link` | For discovery and JWKS requests. |

## Reach

| Variable | Default | |
|---|---|---|
| `GATEWAY_VPN_CIDRS` | none | Comma-separated ranges devices live in. Nothing else is ever dialled; unset, nothing is. |
| `GATEWAY_CLUSTER_CIDRS` | `10.42.0.0/16,10.43.0.0/16` | Pod and service ranges, refused even inside `GATEWAY_VPN_CIDRS`. |
| `WIREGUARD_HUB_ADDRESS` | none | The hub's address with prefix, e.g. `100.96.0.1/16`. Refused as a target; the speed test needs it. |
| `LAN_FORWARD_PORTS` | `40000-40015` | The ports a gateway's LAN forwards answer on (`lan-shell`, `lan-telnet`, `tcp`). |
| `GATEWAY_LINK_NETWORK` | empty | A label for `/health`. |

## WireGuard hub

The app reads and writes `WIREGUARD_STATE_DIR`; the sidecar (`wireguard/hub.sh`)
owns `wg0`.

| Variable | Default | |
|---|---|---|
| `WIREGUARD_HUB` | `1` | `0`: no hub here, `/wireguard/*` answers 404. |
| `WIREGUARD_STATE_DIR` | `/run/wireguard` | Shared by the two containers. |
| `WIREGUARD_PRIVATE_KEY_FILE` | `/etc/wireguard-hub/private.key` | Sidecar only. |
| `WIREGUARD_GENERATE_KEY` | `0` | `1`: the sidecar makes the key file if it is missing. Put it on a volume. |
| `WIREGUARD_LISTEN_PORT` | `51820` | Sidecar only. |
| `WIREGUARD_SYNC_INTERVAL` | `5` | Seconds between peer-set checks. |
| `NETGUARD_INTERFACES` | `wg0` | Interfaces whose peers may not start connections into the pod. Globs allowed (`tun*`). |
| `NETGUARD_ALLOW_INBOUND` | none | `IFACE:PORT ...` exceptions, for a plugin that listens on a tunnel. |

## SSH

| Variable | Default | |
|---|---|---|
| `GATEWAY_SSH_KEY_PATH` | none | The fleet key, offered after a certificate and a credential key. |
| `GATEWAY_SSH_USER` | `root` | When the call names none. |
| `GATEWAY_SSH_KNOWN_HOSTS_PATH` | `/etc/gateway-ssh/known_hosts` | Used when the call pins no host key. |
| `GATEWAY_EPHEMERAL_DIR` | `/dev/shm/gateway-link-keys` | Session keys from `POST /ssh/keys`. Memory-backed. |
| `GATEWAY_EPHEMERAL_TTL` | `360` | Seconds a session key lives. |
| `GATEWAY_TUI_COMMAND` | none | What the `tui` socket runs. Unset: the socket refuses. |
| `GATEWAY_MODELS_PATH` | bundled | A models catalog (status and restart commands, default UI port). |
| `GATEWAY_LINK_SESSIONS` | `64` | Concurrent proxied WebSocket sessions. |

## Web UIs and device sessions

| Variable | Default | |
|---|---|---|
| `CONSOLE_CA_CERT_FILE` | none | The CA that signs devices' console certificates. Unset: a call that asks for name pinning answers 409. |
| `CONSOLE_NAME_PATTERN` | `[0-9a-f]{16}\.gateway\.internal` | Names a console certificate may carry. |
| `SESSION_STORE_URL` | in process | `redis://` or `rediss://` (Redis or Valkey). Needed with more than one replica. |
| `SESSION_SEAL_KEY` | see below | 32 bytes, base64: seals every session record. |
| `SESSION_SEAL_KEY_FILE` | none | Read, or made (mode 0600) if missing. Without either, a per-process key: sessions end on restart. |
| `SESSION_STORE_PREFIX` | `gwl` | Key prefix in the store. |
| `SESSION_IDLE_SECONDS` | `180` | Idle timeout, 30 to 1800. Short: small devices have few session slots. |
| `SESSION_TTL_SECONDS` | `3600` | Absolute lifetime, at most 12 hours. |
| `SESSION_COOKIE` | `gwl_session` | gateway-link's cookie name toward the browser. |
| `RECIPE_DIR` | none | Integration manifests with login recipes, by ref (`vendor/name@1` → `vendor/name@1.json`; a wasm module beside it). |

## Credentials (OpenBao)

| Variable | Default | |
|---|---|---|
| `OPENBAO_ADDR` | none | OpenBao's address. Unset: no grants are redeemed. |
| `OPENBAO_ALLOW_HTTP` | off | Take a plain http `OPENBAO_ADDR`, which carries grants and secrets in the clear. |
| `OPENBAO_CA_CERT` | system CAs | Its CA certificate file. |
| `OPENBAO_JWT_MOUNT` / `OPENBAO_KV_MOUNT` | `jwt` / `creds` | |
| `OPENBAO_GRANT_ROLE` / `OPENBAO_ROTATE_ROLE` | `grant` / `rotate` | The JWT roles for sign-in and rotation grants. |
| `GRANT_AUDIENCE` | none | The `aud` a grant must carry. |
| `GRANT_ISSUERS` | any | Comma-separated `iss` values taken (OpenBao's `bound_issuer` checks it too). |
| `OPENBAO_CLEANER_ROLE` | none | Kubernetes auth role for the cleaner, signed in with the pod's service account. |
| `OPENBAO_CLEANER_TOKEN_FILE` | none | Or a file holding a token with the `gwl-cleaner` policy. |
| `OPENBAO_K8S_MOUNT` | `kubernetes` | |
| `CREDENTIAL_INLINE_SECRETS` | `0` | `1`: a credential block may carry `secret` instead of `grant`. For deployments without OpenBao. |
| `SESSION_SEALED_TTL_SECONDS` | `900` | The longest a basic or digest session, which holds the device's credential, lives. |

## Credentials (OpenBao)

| Variable | Default | |
|---|---|---|
| `OPENBAO_ADDR` | none | OpenBao's address. Unset: no grants are redeemed. |
| `OPENBAO_ALLOW_HTTP` | off | Take a plain http `OPENBAO_ADDR`, which carries grants and secrets in the clear. |
| `OPENBAO_CA_CERT` | system CAs | Its CA certificate file. |
| `OPENBAO_JWT_MOUNT` / `OPENBAO_KV_MOUNT` | `jwt` / `creds` | |
| `OPENBAO_GRANT_ROLE` / `OPENBAO_ROTATE_ROLE` | `grant` / `rotate` | The JWT roles for sign-in and rotation grants. |
| `GRANT_AUDIENCE` | none | The `aud` a grant must carry. |
| `GRANT_ISSUERS` | any | Comma-separated `iss` values taken (OpenBao's `bound_issuer` checks it too). |
| `OPENBAO_CLEANER_ROLE` | none | Kubernetes auth role for the cleaner, signed in with the pod's service account. |
| `OPENBAO_CLEANER_TOKEN_FILE` | none | Or a file holding a token with the `gwl-cleaner` policy. |
| `OPENBAO_K8S_MOUNT` | `kubernetes` | |
| `CREDENTIAL_INLINE_SECRETS` | `0` | `1`: a credential block may carry `secret` instead of `grant`. For deployments without OpenBao. |
| `SESSION_SEALED_TTL_SECONDS` | `900` | The longest a basic or digest session, which holds the device's credential, lives. |

## SOCKS5

| Variable | Default | |
|---|---|---|
| `SOCKS_ENABLED` | `0` | `1`: serve SOCKS5 and the `/socks` routes (docs/socks.md). |
| `SOCKS_HOST` | `0.0.0.0` | |
| `SOCKS_PORT` | `1080` | |
| `SOCKS_ADVERTISE_HOST` | none | The host callers are told to dial, returned with each grant. |
| `SOCKS_MAX_GRANTS` | `256` | Live grants this instance holds. |
| `SOCKS_TTL_SECONDS` | `3600` | A grant's life when the caller gives none; at most 12 hours. |

## Audit

| Variable | Default | |
|---|---|---|
| `AUDIT_WEBHOOK_URL` | none | Each event is also POSTed here, from a queue. |
| `AUDIT_WEBHOOK_SECRET` | none | Signs the body: `X-Audit-Signature: sha256=<hex HMAC>`. |

## Everything else

| Variable | Default | |
|---|---|---|
| `ERROR_HEADER` | `X-Gateway-Link-Error` | Marks this service's own failures, so a caller tells them from a device's answers. |
| `ERROR_PAGE_TEMPLATE` | bundled | An HTML template for failures a browser sees. |
| `PRODUCT_NAME` | `the console` | Used in the error page's links. |
| `RATE_LIMIT_REDIS_URL` | in process | Shared rate-limit counts. |
| `RATE_LIMIT` | per route | Overrides the per-address limit, e.g. `120/minute`. |
| `GATEWAY_LINK_PLUGINS` | none | Comma-separated modules; each `register(link)` runs at start. A failure stops the service. |
| `LOG_LEVEL` | `INFO` | |
