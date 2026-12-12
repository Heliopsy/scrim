## Why

Every approval for a connection scrim cannot read (`egress.raw`, `connection://<host>:<port>`) and
for a project value seen in clear (`egress`, `project://<file>#<key>`) logged
`ERROR secret labels could not be read; rules on them count as matching ... unknown store`, and its
audit entry said the labels were unknown. Neither scheme names a configured store, so the control
plane's label lookup asked the store set for it and failed. The result was worse than log noise: a
deny rule on `secret.labels` (for example `"vaultwarden.collection.Prod" in secret.labels`) counted
as matching and denied every raw connection and every project value egress, without an approval.

## What Changes

- A reference with scheme `connection` or `project` that names no configured store is not a failed
  label lookup. A connection has no labels; a project value has the labels its reference gives it
  (`store.name: project`, `store.path`, `store.field`, derived labels), the same ones the data
  plane's snapshot carries for it.
- Any other reference to a store that is not configured still fails closed.

## Impact

- `internal/stores`: `ConnectionScheme`, `ProjectScheme`.
- `internal/stores/refresh`: `SecretLabels`.
- No protocol or configuration change.
