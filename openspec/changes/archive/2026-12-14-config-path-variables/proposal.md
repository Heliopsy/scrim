## Why

Config paths could not use `~`, `${HOME}` or other environment variables, so a config shared
across machines and users needed per-user absolute paths. Users worked around it by overriding
`SCRIM_STORES_<NAME>_ROOT` and `SCRIM_STORES_<NAME>_AGE_IDENTITY` from a wrapper script.

## What Changes

- New: settings and collection fields that hold a path (`Path` in the registry, which every
  `KeyMaterial` setting is; `PathFields` and `KeyMaterialFields` in a collection) expand a leading
  `~` or `~/` to `$HOME` and `${NAME}` to the variable `NAME` of scrim's environment, when the
  configuration is built. `${XDG_CONFIG_HOME}`, `${XDG_DATA_HOME}`, `${XDG_STATE_HOME}` and
  `${XDG_CACHE_HOME}` fall back to their XDG defaults below `$HOME`.
- New: the path of a `file:` reference expands the same way. `env:`, `cred:` and store references,
  literals and resolved values are never expanded.
- New: an unset or empty variable, `~` without an absolute `HOME`, and a result that is not an
  absolute path are errors naming the setting and its source. `${env:NAME}` is an error that names
  `${NAME}`: `env:` is the secret reference form, and a path variable is not secret.
- New: `admin.url` and `databases.<name>.listen` expand only in their `unix:/path` form.
- New: `scrim status` and `scrim config show` show the expanded value; status lists each
  expanded path with the form written under Configuration.
- Fixed: `Config.OwnPaths` missed `file:` references outside declared secret fields, such as a
  brokered MCP server's `env: {X: {secret: file:...}}` (#242) and `identity.store-credentials`
  entries, so `scrim run` did not hide them and an agent could read the file. It now walks every
  setting value and collection field.
- A running daemon expands with the environment it started with; a reload does not see a changed
  environment. The system service expands with its own `HOME=/var/lib/scrim`.

The form is `${NAME}`, the one shells, systemd and compose files use, rather than `${env:NAME}`,
which would read like a secret reference whose value scrim redacts and never shows.

## Impact

- Specs: configuration (new requirements on path expansion); credential-injection (every file
  reference is one of scrim's own files).
- Code: `internal/config` (expand.go, registry, collections, build, manager status),
  `internal/status`, the path settings' declarations, the `stores`, `databases`,
  `notify.plugins` and `exec.commands` collections.
- Docs: configuration.md ("Paths and variables", generated reference rows), stores/sops.md,
  stores/local.md.
