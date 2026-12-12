## Why

One per-user daemon serves every `scrim run` session, but the first run hosted it with that run's
configuration (`SCRIM_CONFIG` included) and later runs never sent theirs: the mint input had no
config field. A session started from a second repository got the first repository's stores, rules
and hidden files. Its own catalog placeholders, rendered by its `scrim run`, had no values in the
daemon and reached providers unreplaced (401), its rules did not apply, and its store roots, key
files and config files stayed readable in the session.

## What Changes

- The daemon `scrim run` starts reads the user/global configuration only.
- `scrim run` resolves the session's repository files (`--config` or `SCRIM_CONFIG`, else
  `.scrim.yaml` and `.scrim.local.yaml` of the repository), layers them over the user/global
  configuration itself, and sends their paths at mint (`MintInput.config`) and when asking for
  scrim's own files (`GET /v1/own-paths?config=`).
- The daemon reads the files itself (owned by its user, not writable by others), builds a profile
  cached by content hash, and serves it to the session: the repository's stores (values redacted for
  every session, injected for its sessions only), catalog entries, policy rules, brokered MCP
  servers, provider chain and own files. Policy stays per session through rules scoped by
  `agent.session`, which the control plane verifies.
- Daemon-wide settings set differently by a repository are reported as warnings at session start;
  a store or catalog entry that collides with the daemon's or another running profile's refuses the
  session.
- `scrim status` lists the active profiles.

## Impact

- Code: `internal/config` (session resolution, layered build), `internal/localapi` (mint and
  own-paths), `internal/daemon` (profiles, snapshot, policy overlay), `internal/app` (policy
  overlay), `internal/run`, `internal/cli`, `internal/status`, `internal/stores/storeconfig`.
- Specs: configuration.
- A 3.0 daemon refuses the new mint field; `scrim run` retries without it and warns.
