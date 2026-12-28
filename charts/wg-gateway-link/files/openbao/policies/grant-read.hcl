# A redeemed grant reads its one credential: the path is the grant's own
# tenant and credential, from its alias (one per grant, keyed by jti).
path "@KV@/data/{{identity.entity.aliases.@ACCESSOR@.metadata.tenant}}/{{identity.entity.aliases.@ACCESSOR@.metadata.credential}}" {
  capabilities = ["read"]
}
