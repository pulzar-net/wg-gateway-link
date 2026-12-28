# Login recipes

A login recipe says how one kind of device signs in. It belongs to that
device's package, not to gateway-link, which has no vendor code. The format
is pulzr-package-sdk's integration manifest: its `login` recipes, as the
SDK's [integration guide](https://github.com/pulzar-net/pulzr-package-sdk/blob/main/docs/src/content/docs/integration-package.md)
describes them and its `integration.schema.json` checks them. gateway-link
runs them as the platform's own executor (pulzr-codec's `login.rs`) does,
step for step.

gateway-link makes every request itself, to the session's target only,
through the reach guard. A module never touches the network and never holds
a credential.

## Where a recipe comes from

| credential block | recipe |
|---|---|
| `recipeDocument: {...}` | that recipe (form or telnet; a wasm one needs its package) |
| `recipe: "acme/hub@1"` | `RECIPE_DIR/acme/hub@1.json`, an integration manifest: the first recipe whose `match` fits the target |
| `recipe: "acme/hub@1#admin"` | that manifest's recipe `admin` |
| `kind: form`, neither | the plain form login, from `form` |
| `kind: basic` or `digest` | no recipe: a probe of `/` with the credential |
| `kind: telnet`, neither | the default prompts (`login:` or `user name:`, then `password:`) |

`match` (`scheme`: `http`, `https` or `telnet`; `port`) filters on the
session's target; a key left out matches anything. A telnet credential takes
only telnet recipes, a form credential only form and wasm ones. Basic and
digest sign in by themselves and refuse a recipe.

## Credentials

A recipe names the credentials it uses, and is given those only.
gateway-link has two: `username` and `password`, the stored credential's
username and secret. A recipe naming any other is refused.

The manifest's `credentials` schema says which are secret (`writeOnly` or
`format: password`); a manifest that marks none has both secret. In an
inline recipe, `password` is secret and `username` is not.

A secret never goes in a step's path or a `check`, `logout` or session
header, and a session holding one is refused. Neither may what a template
made of it reads back: `basic:`, `b64:`, `urlenc:` and `json:` of a secret count as
the secret; a digest (`md5hex:`, `sha1hex:`, `sha256hex:`) does not. What a
module reads of a device's answer has every such value replaced by
`[credential]`, and so has every error.

## Form recipes

```json
{
  "id": "web",
  "match": {"scheme": "https", "port": 443},
  "credentials": ["username", "password"],
  "form": {
    "steps": [
      {"method": "GET", "path": "/login",
       "capture": {"csrf": {"from": "body", "after": "name=\"csrf\" value=\"", "before": "\""}}},
      {"method": "POST", "path": "/login",
       "headers": {"content-type": "application/x-www-form-urlencoded"},
       "body": "user={{urlenc:credential.username}}&pass={{urlenc:credential.password}}&csrf={{urlenc:var.csrf}}",
       "expect": {"status": [302], "cookie": "SID", "not_body": "Wrong password"}}
    ],
    "session": {"cookies": true, "headers": {"x-csrf-token": "{{var.csrf}}"}}
  },
  "check": {"path": "/api/whoami", "status": [200]},
  "expired": {"status": [401], "location": "/login"},
  "logout": {"method": "POST", "path": "/logout", "body": "csrf={{urlenc:var.csrf}}"}
}
```

- Up to 16 steps. `headers` and `body` are templates; a `path` takes
  captured values only.
- Templates: `{{credential.<name>}}`, `{{var.<captured>}}`,
  `{{basic:<user>:<password>}}` (a Basic `Authorization` value), and
  `md5hex:`, `sha1hex:`, `sha256hex:`, `b64:`, `urlenc:`, `json:` (a JSON
  string's inside, without the quotes: `"{{json:credential.password}}"`) before
  space-separated terms (`credential.x`, `var.x`, `'literal'`), nestable:
  `{{md5hex:credential.username ':' var.realm ':' credential.password}}`.
- `capture`: from the `body` between `after` and `before`, `json` at a
  `pointer`, a `header` or `cookie` by `name`, or the redirect's `location`
  (whole, or between `after` and `before`). Literal text, never a pattern.
- `expect`: one of the `status`es (unset: 200 to 399), the `cookie` set, the
  `body` text there, the `not_body` text not. A step that fails it refuses
  the sign-in.
- Cookies the device sets go on the steps after, as a browser would;
  `session.cookies` (default `true`) keeps them as the session, and
  `session.headers` adds headers made of captured values to every request.
- `check` is a request with the session that shows it works (unset status:
  200 to 399). `expired` is how a proxied answer shows the device ended the
  session: a `status`, a redirect whose location says `location`, or a page
  (text or JSON, up to 1 MiB) that says `body`; without it, a 401. The
  session then ends here too, with `session.close` reason `expired`: the
  grant was for one sign-in, so open the device again.
- `logout` is gateway-link's own, until the format has one: one request
  when the session closes or idles out, with captured values, never a
  credential.

## Rotation

A form recipe may carry `rotate`, gateway-link's own until the format has
one: steps in the form steps' shape, run on a session signed in with the
current password, whose templates name the new one as
`{{credential.new_password}}`. `password` says what gateway-link makes
(`length` 12 to 64, default 24; `symbols`, default `false`).

```json
"rotate": {
  "steps": [{"method": "POST", "path": "/admin/password",
             "headers": {"content-type": "application/x-www-form-urlencoded"},
             "body": "old={{urlenc:credential.password}}&new={{urlenc:credential.new_password}}",
             "expect": {"status": [200], "not_body": "error"}}],
  "password": {"length": 24}
}
```

A recipe that rotates must carry a `check`, which proves the new password, and
may not name `new_password` in its `credentials` (nor may a manifest's
credentials schema declare it). A rotate step uses only values a form step or
an earlier rotate step captured, and `logout` only what a form step captured. `POST
/gateways/{id}/credentials/rotate` runs it (docs/openbao.md, Rotation).

## WebAssembly recipes

`"wasm": {}` in an installed manifest: the package's `module` (its
`module` file beside the manifest, checked against `sha256`) answers each
step. Install the `wasm` extra. Each login gets an instance of its own,
dropped after it: its state is empty and its `pz.http` reaches nothing.

```json
{"event": "login", "recipe": "admin", "origin": "https://100.96.0.9:8443",
 "credentials": ["username", "password"], "step": 0, "responses": []}
```

The module answers with up to 8 requests (their responses come in the next
step's `responses`), the session to keep, or why the device refused:

```json
{"login": {"requests": [{"method": "GET", "path": "/auth/challenge"}]}}
{"login": {"session": {"cookies": true, "headers": {"x-auth-token": "…"}}}}
{"login": {"error": "the hub refused the user or password"}}
```

A request names a credential as a placeholder, in the templates above, and
gateway-link fills it in on the way to the device; never in a path. A login
has at most 16 steps.

## Telnet recipes

```json
{"id": "console", "match": {"scheme": "telnet", "port": 23},
 "credentials": ["username", "password"],
 "telnet": {"user": "{{credential.username}}", "password": "{{credential.password}}",
            "login_prompt": "User:", "success": "hub>", "failure": "Login incorrect"}}
```

`login_prompt` (default `login:` or `user name:`), `password_prompt`
(default `password:`), `success` and `failure` are literal text of up to 64
characters, matched case-insensitively: the prompts at the end of what the
device sent, `success` and `failure` anywhere after the password. Each prompt
is answered once. With `success` or `failure`, the `credential.use` event's
result is what the device said; without, `ok` once the password is typed.
The credential is dropped as soon as it is.

## Installing

`RECIPE_DIR/<vendor>/<name>@<version>.json` is the manifest; a wasm
module lies beside it. The chart's `recipes` value installs manifests from a
ConfigMap (`{ref, document}`); a module, being binary, goes in through
`extraVolumes`.
