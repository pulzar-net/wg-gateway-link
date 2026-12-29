# Signing in to devices

The caller sends a credential block with the request that needs it. The block
carries a grant, not the secret: gateway-link redeems it at OpenBao for the
one stored credential it names (docs/openbao.md), uses that once, drops it,
and never logs or returns it. What it keeps is the
device's answer: cookies, a token a recipe captured.

The exceptions are HTTP basic and digest, an http or inject recipe, and a
`lazy` sign-in: the device asks for the login on every request, or may ask
for it later, so it stays in the sealed session record until the session
ends, and is gone with it. Such a session lives at most
SESSION_SEALED_TTL_SECONDS (15 minutes by default), and its `session.open`
event says `sealedCredential: true`; the caller opens a new one, with a new
grant, when it ends. Use a form recipe where the device offers a session
cookie.

## The credential block

```json
{
  "kind": "form",
  "grant": "<the product's signed grant>",
  "recipe": "acme/hub@1",
  "recipeDocument": { "id": "web", "form": { "…": "…" } },
  "form": { "path": "/login", "usernameField": "user", "passwordField": "pass" }
}
```

| kind | used by | how |
|---|---|---|
| `basic` | `ui-sessions` | `Authorization: Basic`, added to each request in the session. |
| `digest` | `ui-sessions` | HTTP Digest, primed with the last nonce so a request does not pay a 401 first. |
| `form` | `ui-sessions` | A form or wasm recipe, or the plain form login. |
| `web` | `ui-sessions` | A device web login, used as its recipe says: form, wasm, http or inject. With no recipe, whichever of Basic and Digest the device asks for. |
| `ssh-key` | shells, status, restart, exec | A private key (Ed25519, ECDSA or RSA, OpenSSH or PEM). |
| `ssh-password` | the same | Offered only after every key, and on keyboard-interactive. |
| `telnet` | `lan-telnet` | Typed on the login and password prompts, once each (a telnet recipe may name them). |

`kind` must be the stored credential's kind. `username` and `recipe`, when
unset, are the stored credential's. Without OpenBao, and only with
CREDENTIAL_INLINE_SECRETS=1, a block may carry `username` and `secret` itself.

An `audit` object beside the credential (ticket, technician, anything) is
copied into the audit events for that use.

## Web UIs: the session jar

1. `POST /gateways/{id}/ui-sessions` with the target and the credential.
   gateway-link signs in and answers `{sessionId, cookie, setCookie,
   idleSeconds, expiresAt}`.
2. The caller gives the browser `setCookie` (or sends `X-Gateway-Session`
   itself) and proxies `/gateways/{id}/ui/...` as before.
3. On each request gateway-link adds the device's cookies and auth from the
   jar, and takes the device's `Set-Cookie` into the jar. The browser never
   sees a device cookie, only `gwl_session`.
4. `DELETE /gateways/{id}/ui-sessions/{sessionId}` signs out (where the
   recipe has a `logout`) and forgets the session. Idle sessions are signed
   out the same way when they expire.

A session is bound to its gateway and target: another gateway's id, host or
port with it answers 403. An expired one answers 410, and so does a request
whose answer the recipe's `expired` rule matches (a 401 by default): the
device ended its session, and since the grant was for one sign-in, this one
ends too (`session.close` with reason `expired`).

When the person's session at the product ends, the product calls
`POST /product-sessions/{sid}/end` with `{"issuer": "<the grants' iss>"}`:
every device web UI session opened with a grant carrying that `sid` ends as
a DELETE of it would, signing out of the device, with `session.close` reason
`ended`. `issuer` is required: every grant carries `iss`, and a sid is the
issuer's own. The jar finds the sessions by a keyed digest of issuer and sid,
never by a session id. For a grant's life plus a sign-in after the end, a
sign-in with that sid that finishes is signed out again and answered 409. Terminals are not cut: each holds its credential only for its
own sign-in, and ends with its socket.

Records are sealed (AES-256-GCM, the key from `SESSION_SEAL_KEY`) and stored
under an HMAC of the session id, so the store never holds a usable id or a
readable cookie.

Without a session, proxied requests carry no cookies from anyone else: the
shared connection pool keeps none.

## Shells

The order SSH tries is: the call's certificate, the credential's key, the
fleet key, the credential's password, then a person (keyboard-interactive
relayed to the terminal). Each attempt with a credential is audited.

On the `shell` and `tui` sockets the credential cannot go in the query: open
with `?credential=1` and send a first text frame of NUL followed by
`{"credential": {...}, "audit": {...}}`. On `session`, `lan-shell` and
`lan-telnet` it goes in the first control frame beside the target.

## Audit events

Each is a JSON log line on the `wg_gateway_link.audit` logger, and a POST to
`AUDIT_WEBHOOK_URL` when set:

```json
{"event": "credential.use", "at": "2026-12-28T15:04:05Z", "kind": "form",
 "purpose": "ui-session", "result": "ok", "gatewayId": "…", "caller": "console",
 "target": "100.96.0.9:443", "session": "3f2a…", "context": {"ticket": "T-1"},
 "person": "person-7", "tenant": "org-17", "credential": "hub-admin",
 "grant": "<jti>", "issuer": "https://console.example", "device": "…", "use": "web"}
```

`result` is `ok`, `refused` or `error`. `session.open` and `session.close`
(with `reason`: `closed`, `idle`, `expired` or `ended`, and `signedOut`) follow a UI session,
naming the grant's `person` and `tenant`.
`session` is a short hash of the id, never the id.
