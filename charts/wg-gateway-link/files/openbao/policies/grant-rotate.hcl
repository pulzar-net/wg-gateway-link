# A rotation grant reads its one credential and writes its next version.
path "@KV@/data/{{identity.entity.aliases.@ACCESSOR@.metadata.tenant}}/{{identity.entity.aliases.@ACCESSOR@.metadata.credential}}" {
  capabilities = ["read", "create", "update"]
}
