# gateway-link's cleaner: removes the identity record each redeemed grant
# leaves behind. It can list, read and delete identity entities, and nothing
# else: no secret, no policy, no auth configuration.
path "identity/entity/id" {
  capabilities = ["list"]
}
path "identity/entity/id/*" {
  capabilities = ["read", "delete"]
}
