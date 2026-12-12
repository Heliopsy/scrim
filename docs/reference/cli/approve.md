# scrim approve

<!-- Generated from the command tree by `just cli-docs`. Do not edit. -->

Global flags are listed in [the CLI reference](README.md#global-flags).

## scrim approve

Approve a pending approval and create its grant.

```text
scrim approve <approval-id> | --latest [flags]
```

Flags:

```text
      --always[=true|false]   for an egress approval: allow this value (or connection) toward this host from now
                              on, without expiry
      --json[=true|false]     print the result as JSON
      --latest[=true|false]   decide the newest pending approval of your own scrim run sessions
      --reason string         reason recorded in the audit log
      --ttl duration          grant duration (default: the rule's grant ttl; capped at its maximum)
```
