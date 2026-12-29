# Credentials from OpenBao

A product (a console, an operator portal) decides who may use which stored
device credential. gateway-link signs in to the device. The secret goes from
OpenBao to gateway-link, never through the product:

```
person ── "open the hub's admin page" ──> product: decides
product ── POST /gateways/{id}/ui-sessions {credential: {kind, grant}} ──> gateway-link
gateway-link ── auth/jwt/login (the grant) ──> OpenBao: checks signature, aud, exp, use
             <── a token: one read, a minute, one path
gateway-link ── read creds/data/<tenant>/<credential> ──> OpenBao
             <── {kind, secret, username?, recipe?}
gateway-link ── signs in to the device; keeps the session; drops the secret
```

## The grant

A JWT the product signs (EdDSA, ES256 or RS256, with a `kid` its JWKS
publishes), valid for at most two minutes:

| claim | |
|---|---|
| `iss`, `aud` | the product; gateway-link's audience |
| `sub` | the person, named in every audit event of the use |
| `iat`, `exp`, `nbf?` | `exp` at most 120 s after `iat` |
| `jti` | unique per grant, never reused; redeemed once |
| `tenant`, `credential` | the stored credential's path: one segment each, `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` |
| `device` | exactly the device called: the gateway id for the gateway itself, `<gatewayId>/<label>` for a device behind it (a forward's or a web session's `label`). Neither is taken for the other, and a forward with no label takes no grant. |
| `sid` | the person's session at the product |
| `use` | `web` (basic, digest, form, web), `shell` (SSH, telnet), `rotate` |

The schema is `CredentialGrant` in spec/schemas/credential.yaml, and the
stored secret's is `StoredCredential`.

## Who checks what

- **OpenBao** (the JWT role) checks the signature, issuer, audience, expiry
  and `use`. Its policy, templated on the alias's `tenant` and `credential`,
  lets the token read that one secret, once.
- **gateway-link** checks what OpenBao cannot:
  - `device` against the call;
  - the two-minute life;
  - the ids' pattern;
  - a `jti` seen before (in the session store, so across replicas with Redis);
  - afterwards, a stored credential of another kind than the block's.

Before redeeming, it reads the claims unverified, to refuse early. Nothing
is trusted until OpenBao has verified the signature.

Single use is gateway-link's: OpenBao takes the same JWT again until it
expires. Only gateway-link may reach OpenBao's JWT login (a NetworkPolicy, or
OpenBao's own listener), and the roles set their expiration, not-before and
clock-skew leeways to 5 seconds, so OpenBao's defaults (150 and 60) never
stretch a grant past its two minutes.

Grants and secrets cross the network to OpenBao, so `OPENBAO_ADDR` is https:
plain http is refused unless `OPENBAO_ALLOW_HTTP` is set (a test server, or a
mesh that encrypts the pod network).

## Why the role keys on jti

OpenBao evaluates a templated policy against the alias's metadata as it is
at each request. With one alias per person (`user_claim: sub`), a person's
second grant would re-write the metadata, and re-scope the first grant's
live token to the second credential. proofs/openbao_scope.py shows this on a
real server. So the alias is per grant (`user_claim: jti`), and the person
comes in through `claim_mappings` (`sub` as `person`).

The cost is one identity record (entity) per redeemed grant. gateway-link's
cleaner removes each one right after the read. Its policy, `gwl-cleaner`, can
only list, read and delete identity entities, and no secret. Every ten
minutes it also sweeps what a crash left.

## Setting it up

1. **OpenBao itself:** deploy/openbao-values.yaml for openbao-helm, with Raft,
   the static-key auto-unseal from a Kubernetes Secret, and the file audit
   device. OpenBao 2.7 takes audit devices from its configuration only.
2. **OpenBao's side of grants:** charts/wg-gateway-link/files/openbao/apply.sh,
   run by the chart's `openbao.configure` Job on every install and upgrade,
   or by hand with the bao CLI. It sets up:
   - the KV v2 mount;
   - JWT auth (the product's JWKS, `bound_issuer`);
   - the policies `gwl-grant-read`, `gwl-grant-rotate` and `gwl-cleaner`;
   - the roles `grant` (web and shell, one read, 60 s) and `rotate` (rotate, three uses: read, write, rollback; 300 s);
   - the cleaner's kubernetes role, bound to this release's service account.
3. **wg-gateway-link:** `openbao.addr`, `openbao.grantAudience`,
   `openbao.grantIssuers`, and `networkPolicy.openbao` when OpenBao is in the
   cluster.

The product writes each credential as a `StoredCredential` at
`creds/<tenant>/<credential>`, with a policy of its own that gateway-link
does not hold.

## Rotation

`POST /gateways/{id}/credentials/rotate` with a credential block carrying a
grant whose `use` is `rotate` sets a new password on the device and stores
it, or changes neither. The `rotate` role's token has three uses (the read,
the write and a rollback) and lives 300 seconds (`ROTATE_TOKEN_TTL`), so a
rollback still works after three slow sign-ins. The recipe must carry a
`check`: it is the proof. In order:

1. The device's connection is set up: a gateway this service can't reach
   changes nothing.
2. The next version, a new password gateway-link makes, is written with
   check-and-set on the version read: a concurrent rotation fails here,
   before the device is touched. `credential.rotate.start` is audited with
   both version numbers, so a crash from here on leaves the good version
   named.
3. Signed in with the current password, the recipe's `rotate` steps set
   the new one (docs/recipes.md).
4. A fresh sign-in with the new password, and the recipe's `check`, prove
   it, and a sign-in with the old one must now fail. Every sign-in is
   signed out.

Whatever goes wrong after step 2, an unexpected error included, ends the
same way: whichever password signs in decides what OpenBao keeps. Only the
old one: it is written back as the version after (result `refused`). Both:
the device takes any password, nothing proves the change, and the new
version is kept (result `error`). Neither: both versions stay in the KV
history and the result (`error`) names them, for a person to look at. The
new password is never answered, logged or audited; `credential.rotate`
names the person, the credential, the result and the version that holds
the password now.

## Audit

gateway-link's `credential.use` event names the grant's person, tenant,
credential, jti (as `grant`), issuer, device and use, never the grant
itself. OpenBao's audit log names the person too (the token's metadata) and
HMACs secret values.
