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
| `recipeDocument: {...}` | that recipe (form, http, inject or telnet; a wasm one needs its package) |
| `recipe: "acme/hub@1"` | `RECIPE_DIR/acme/hub@1.json`, an integration manifest: the first recipe whose `match` fits the target |
| `recipe: "acme/hub@1#admin"` | that manifest's recipe `admin` |
| `kind: form`, neither | the plain form login, from `form` |
| `kind: web`, neither | an http recipe: whichever challenge the device sends |
| `kind: basic` or `digest` | no recipe: a probe of `/` with the credential |
| `kind: telnet`, neither | the default prompts (`login:` or `user name:`, then `password:`) |

`match` (`scheme`: `http`, `https` or `telnet`; `port`) filters on the
session's target; a key left out matches anything. A telnet credential takes
only telnet recipes, a form credential only form and wasm ones, and a web
credential any web recipe: how a device signs in is its type's, and can
change without the stored login changing. Basic and digest sign in by
themselves and refuse a recipe.

## Credentials

A recipe names the credentials it uses, and is given those only.
gateway-link has two: `username` and `password`, the stored credential's
username and secret. A recipe naming any other is refused.

The manifest's `credentials` schema says which are secret (`writeOnly` or
`format: password`); a manifest that marks none has both secret. In an
inline recipe, `password` is secret and `username` is not.

A secret never goes in a step's path or a `check`, `logout` or session
header, and a session holding one is refused. Neither may what a template
made of it reads back: every function of a secret counts as the secret but
a digest (`md5hex:`, `sha1hex:`, `sha256hex:`, `md5:`). What a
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
  `{{basic:<user>:<password>}}` (a Basic `Authorization` value), and the
  [functions](#template-functions) before space-separated terms
  (`credential.x`, `var.x`, `'literal'`), nestable:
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

## Template functions

Each applies to what follows it, the outermost last. Text becomes bytes as
UTF-8 unless `latin1:` says otherwise, and bytes left at the end read as
Latin-1.

| Function | |
|---|---|
| `md5hex:`, `sha1hex:`, `sha256hex:` | the digest, as lowercase hex |
| `b64:` | base64 |
| `urlenc:` | percent-encoded, all but `A-Z a-z 0-9 - . _ ~` |
| `json:` | a JSON string's inside, without the quotes: `"{{json:credential.password}}"` |
| `latin1:` | text as Latin-1 bytes; a character past U+00FF becomes `?` |
| `utf8:` | text as UTF-8 bytes |
| `md5:` | the MD5 digest, as bytes |
| `hex:` | bytes as lowercase hex |
| `alnum:` | only `A-Z a-z 0-9` kept |
| `des-ecb:<key>:` | DES-ECB with an 8-character key (printable ASCII, no `:`, `{` or `}`), zero-padded to whole blocks; nothing for nothing |

**DES protects nothing.** It is there because some devices' pages send the
password that way, with the key in the page for anyone to read.

## HTTP recipes

```json
{"id": "camera", "credentials": ["username", "password"], "http": {}}
```

For a device that asks for Basic or Digest auth: gateway-link sends each
request as it is, answers the first 401's challenge (Digest when offered,
else Basic) and sends the request again, then answers ahead on the requests
after, the nonce count moved on. A second 401 to an answer is the login
refused, unless it says only that the nonce is `stale`: the session ends
with the `login_refused` page, and the device is not asked again. A
challenge gateway-link cannot answer (`qop="auth-int"` alone, an algorithm
it lacks) goes to the page as it came. Requests sent at once each take their
own nonce count, so a device that refuses a replay sees none. A web
credential without a recipe is this recipe. Nothing is sent when the session
opens but the recipe's `check`, if it has one. The recipe names `password`,
and `username` if the device asks for one; it has no `expired`, `logout` or
`rotate`. The Digest answer is the one requests builds.

## Inject recipes

```json
{
  "id": "camera",
  "credentials": ["username", "password"],
  "inject": {
    "autofill": {"fields": {"#username": "pulzr", "#password": "pulzr-saved"}, "submit": "#b_login"},
    "body": [{"between": ["<passwd>", "</passwd>"], "value": "{{hex:des-ecb:WebLogin:latin1:credential.password}}"}],
    "query": [{"path": "/cgi-bin/getuid", "params": {"password": "{{alnum:credential.password}}"}}],
    "cookies": [{"name": "ipc_*_password", "value": "{{hex:md5:latin1:credential.password}}"}],
    "answers": [{"path": "/getUserConfigPwdEntrypt", "between": ["Username=\"", "\""], "username": "pulzr"}],
    "refused": ["passwordError", "passwordLock"]
  }
}
```

For a device whose pages keep no session and send the login with every
request. The page signs in with stand-ins, and gateway-link puts the login
in on the way to the device, so the browser never holds it:

- `body`: in a request body of up to 1 MiB, what is between each pair of
  markers becomes the value. A larger body goes as the page sent it.
- `query`: on that path (slashes at either end aside), each named parameter
  is set: the first takes the value, later ones go, and one the request
  lacks is added at the end.
- `cookies`: each cookie the page sends whose name matches (`*` and `?` as
  wildcards) takes the value, percent-encoded. None is added.
- `answers`: in the device's answers on that path (a 200, not encoded), the
  stored username between the markers reads as the stand-in, for a page that
  looks for the name it signed in with among the device's accounts.
- `refused`: a 200 of at most 64 bytes, not encoded, whose whole body (white
  space aside) is one of these is the login refused: the session ends with
  the `login_refused` page, and the device sees one wrong try, not one per
  request.
- `autofill` is for the product's own page script, which fills the stand-ins
  in and presses the button; gateway-link ignores it.

At least one of `body`, `query` and `cookies` carries the login. The session
keeps the login sealed, for at most 15 minutes; nothing is sent when it
opens. An inject recipe has no `check`, `expired`, `logout` or `rotate`. A
socket to the device gets the cookie rules too.

## Signing in on a 401

`"lazy": true` beside the credential, with a form recipe, is for a device
that takes the caller's own header (an assertion it can check) and asks for
its login only by answering 401. Nothing is sent when the session opens; the
first 401 runs the recipe and sends the request again with its session, and
the next 401 does the same. The login is kept sealed, for at most 15
minutes. A refused sign-in ends the session with the `login_refused` page.

A device that answers a sign-in step or a `check` with a 5xx broke; the
login did not fail. The answer is 502 `device_failed`, the stored login is
kept, and a lazy session stays open to try again on the next 401.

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
