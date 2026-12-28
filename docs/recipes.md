# Login recipes

A login recipe says how one kind of device signs in. It belongs to that
device type's package, not to gateway-link: gateway-link has no vendor code.

A recipe is a planner. Given the device's last answer, it says what request
to make next, that the sign-in is done, or that the device refused it.
gateway-link makes every request itself, to the session's target only,
through the reach guard. A planner never touches the network and never sees
the secret: `{{credential.secret}}` is filled in by gateway-link, and every
response is handed back with the secret replaced by `[credential]`.

## Where a recipe comes from

| credential block | recipe |
|---|---|
| `recipeDocument: {...}` | that document (declarative only) |
| `recipe: "acme/router@1"` | `RECIPE_DIR/acme/router@1.json` |
| `kind: form`, neither | the plain form login, from `form` |
| `kind: basic` or `digest`, neither | a probe of `/` |

A recipe's `kind` must match the credential's.

## Declarative recipes

```json
{
  "recipe": 1,
  "kind": "form",
  "steps": [
    {"method": "GET", "path": "/login",
     "extract": {"csrf": {"from": "body", "regex": "name=\"csrf\" value=\"([^\"]+)\""}}},
    {"method": "POST", "path": "/login",
     "form": {"user": "{{credential.username}}", "pass": "{{credential.secret}}",
              "csrf": "{{var.csrf}}"},
     "expect": {"status": [302], "cookie": "SID", "locationNot": "/login"}}
  ],
  "inject": {"headers": {"X-CSRF-Token": "{{var.csrf}}"}},
  "logout": {"method": "POST", "path": "/logout", "form": {"csrf": "{{var.csrf}}"}},
  "probe": "/",
  "idleSeconds": 120
}
```

| field | |
|---|---|
| `recipe` | `1`. |
| `kind` | `form` (default), `basic`, `digest` or `telnet`. |
| `steps` | 1 to 8 requests, in order. A form recipe needs at least one. |
| `inject.headers` | Added to every proxied request in the session. Variables only. |
| `logout` | One request, made when the session closes or idles out. No credential. |
| `probe` | The path basic and digest sign-ins check. |
| `idleSeconds` | The session's idle timeout, 30 to 1800, when the caller gives none. |
| `telnet` | `{"usernamePrompt": "...", "passwordPrompt": "..."}`: literal text each prompt line ends with, case ignored. |

A step:

| field | |
|---|---|
| `method` | `GET`, `POST`, `PUT`, `PATCH` or `DELETE`. |
| `path` | A path on the device, starting with `/`. Never the secret. |
| `query` | An object. Never the secret. |
| `headers` | Text values. Not `Host`, `Cookie`, `Content-Length`, `Transfer-Encoding` or `Connection`. |
| `form`, `json` or `body` | At most one. |
| `extract` | `name: {from, ...}` → `{{var.name}}`: `body` with `regex` (group 1), `json` with `pointer`, `header` or `cookie` with `name`. |
| `expect` | Checked on this step's answer before the next step: `status` (a list), `cookie`, `newCookie`, `bodyHas`, `bodyNot`, `locationNot` (patterns). Unset: any 2xx or 3xx. |

Patterns are [RE2](https://github.com/google/re2/wiki/Syntax), matched in time linear in the answer, so no recipe can stall the service on a page the device sends. RE2 has no backreferences or lookaround.

Cookies the device sets during the sign-in go into the session jar. Patterns
are Python regular expressions of at most 512 characters, matched against at
most 1 MiB of the device's answer: keep them simple (no nested repeats), since
the answer comes from the device.

## WebAssembly recipes

A manifest in `RECIPE_DIR` with `"runtime": "wasm"` names a module and its
sha256:

```json
{"recipe": 1, "kind": "form", "runtime": "wasm",
 "module": "acme-router.wasm", "sha256": "…", "idleSeconds": 120}
```

The module runs in `pulzr_host`'s wasmtime sandbox (install the `wasm` extra)
with only the `log` and `now` imports. Each call to its handler gets one
event and answers the same three ways a declarative recipe does:

```json
{"request": {"method": "POST", "path": "/login", "form": {"…": "…"}}, "vars": {}}
{"done": {"inject": {"headers": {}}, "logout": {"…": "…"}, "vars": {}}}
{"refused": "why"}
```

Requests from a module are checked exactly as declarative steps are.

WebAssembly recipes are form sign-ins only. The `login-recipe` capability in
pulzr-package-sdk that packages them is not published yet; until it is, this
interface may change.
