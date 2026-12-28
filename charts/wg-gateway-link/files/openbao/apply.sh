#!/bin/sh
# OpenBao configuration for wg-gateway-link's credential grants, applied with
# the bao CLI. Idempotent: run it on every install and upgrade.
#
#   BAO_ADDR, BAO_TOKEN     where, and a token allowed to configure it
#   GRANT_ISSUER            the product that signs grants (its `iss`)
#   GRANT_AUDIENCE          gateway-link's audience (the grants' `aud`)
#   GRANT_JWKS_URL          the issuer's JWKS, or
#   GRANT_PUBKEYS_FILE      PEM public keys, one file
#   KV_MOUNT=creds JWT_MOUNT=jwt TOKEN_TTL=60 ROTATE_TOKEN_TTL=300 GRANT_ROLE=grant ROTATE_ROLE=rotate
#   K8S_AUTH=1              the cleaner signs in with its service account:
#   K8S_MOUNT=kubernetes K8S_SERVICE_ACCOUNT K8S_NAMESPACE
#   POLICY_DIR              where the .hcl files are (default: beside this)
#
# Audit devices are not here: OpenBao takes them from its configuration file
# only (deploy/openbao-values.yaml).
set -eu

: "${GRANT_ISSUER:?}" "${GRANT_AUDIENCE:?}"
KV_MOUNT="${KV_MOUNT:-creds}"
JWT_MOUNT="${JWT_MOUNT:-jwt}"
TOKEN_TTL="${TOKEN_TTL:-60}"
# A rotation holds its token through three sign-ins before a rollback.
ROTATE_TOKEN_TTL="${ROTATE_TOKEN_TTL:-300}"
for ttl in "${TOKEN_TTL}" "${ROTATE_TOKEN_TTL}"; do
    case "$ttl" in ''|*[!0-9]*) echo "openbao: not a number of seconds: $ttl" >&2; exit 2 ;; esac
done
GRANT_ROLE="${GRANT_ROLE:-grant}"
ROTATE_ROLE="${ROTATE_ROLE:-rotate}"
K8S_AUTH="${K8S_AUTH:-0}"
K8S_MOUNT="${K8S_MOUNT:-kubernetes}"
POLICY_DIR="${POLICY_DIR:-$(dirname "$0")/policies}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

say() { printf 'openbao: %s\n' "$*"; }

for name in "$KV_MOUNT" "$JWT_MOUNT" "$K8S_MOUNT" "$GRANT_ROLE" "$ROTATE_ROLE"; do
    case "$name" in ''|*[!A-Za-z0-9_-]*) echo "openbao: not a mount or role name: $name" >&2; exit 2 ;; esac
done

if ! bao read "sys/mounts/${KV_MOUNT}" > /dev/null 2>&1; then
    bao secrets enable -path="${KV_MOUNT}" -version=2 kv
    say "enabled kv v2 at ${KV_MOUNT}/"
fi

if ! bao read "sys/auth/${JWT_MOUNT}" > /dev/null 2>&1; then
    bao auth enable -path="${JWT_MOUNT}" jwt
    say "enabled jwt auth at ${JWT_MOUNT}/"
fi
if [ -n "${GRANT_JWKS_URL:-}" ]; then
    bao write "auth/${JWT_MOUNT}/config" jwks_url="${GRANT_JWKS_URL}" bound_issuer="${GRANT_ISSUER}" > /dev/null
elif [ -n "${GRANT_PUBKEYS_FILE:-}" ]; then
    bao write "auth/${JWT_MOUNT}/config" jwt_validation_pubkeys=@"${GRANT_PUBKEYS_FILE}" \
        bound_issuer="${GRANT_ISSUER}" > /dev/null
else
    echo 'openbao: GRANT_JWKS_URL or GRANT_PUBKEYS_FILE is required' >&2
    exit 2
fi
accessor="$(bao read -field=accessor "sys/auth/${JWT_MOUNT}")"

for policy in grant-read grant-rotate cleaner; do
    sed -e "s|@KV@|${KV_MOUNT}|g" -e "s|@ACCESSOR@|${accessor}|g" \
        "${POLICY_DIR}/${policy}.hcl" > "${work}/${policy}.hcl"
    bao policy write "gwl-${policy}" "${work}/${policy}.hcl" > /dev/null
done
say "policies gwl-grant-read, gwl-grant-rotate, gwl-cleaner"

# One alias per grant (user_claim jti): a templated policy is evaluated
# against the alias's metadata at each request, so an alias shared by a
# person's grants would let a later grant re-scope an earlier one's token.
role() {
    name="$1" uses="$2" policy="$3" num_uses="$4" ttl="$5"
    cat > "${work}/${name}.json" <<JSON
{
  "role_type": "jwt",
  "user_claim": "jti",
  "bound_audiences": ["${GRANT_AUDIENCE}"],
  "bound_claims": {"use": ${uses}},
  "expiration_leeway": 5,
  "not_before_leeway": 5,
  "clock_skew_leeway": 5,
  "claim_mappings": {"sub": "person", "tenant": "tenant", "credential": "credential",
                     "device": "device", "sid": "sid", "use": "use"},
  "token_policies": ["${policy}"],
  "token_no_default_policy": true,
  "token_type": "service",
  "token_ttl": ${ttl},
  "token_explicit_max_ttl": ${ttl},
  "token_num_uses": ${num_uses}
}
JSON
    bao write "auth/${JWT_MOUNT}/role/${name}" @"${work}/${name}.json" > /dev/null
}
# A sign-in grant's token reads once and is spent; a rotation's reads, writes
# the next version, and on failure writes the old one back.
role "${GRANT_ROLE}" '["web", "shell"]' gwl-grant-read 1 "${TOKEN_TTL}"
role "${ROTATE_ROLE}" '["rotate"]' gwl-grant-rotate 3 "${ROTATE_TOKEN_TTL}"
say "jwt roles ${GRANT_ROLE}, ${ROTATE_ROLE}"

if [ "${K8S_AUTH}" = 1 ]; then
    : "${K8S_SERVICE_ACCOUNT:?}" "${K8S_NAMESPACE:?}"
    if ! bao read "sys/auth/${K8S_MOUNT}" > /dev/null 2>&1; then
        bao auth enable -path="${K8S_MOUNT}" kubernetes
        bao write "auth/${K8S_MOUNT}/config" \
            kubernetes_host="https://${KUBERNETES_SERVICE_HOST}:${KUBERNETES_SERVICE_PORT}" > /dev/null
        say "enabled kubernetes auth at ${K8S_MOUNT}/"
    fi
    bao write "auth/${K8S_MOUNT}/role/gwl-cleaner" \
        bound_service_account_names="${K8S_SERVICE_ACCOUNT}" \
        bound_service_account_namespaces="${K8S_NAMESPACE}" \
        token_policies=gwl-cleaner token_no_default_policy=true token_ttl=900 > /dev/null
    say "kubernetes role gwl-cleaner for ${K8S_NAMESPACE}/${K8S_SERVICE_ACCOUNT}"
fi
