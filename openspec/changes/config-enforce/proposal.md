## Why

With configuration per repository, a repository's `.scrim.yaml` overrides the user configuration for
its sessions, policy included, and an agent in a session can edit that file. That stays the default,
but a user (or an administrator, in the system file) needs a way to say what a repository, or a
user, must not change.

## What Changes

- A config file may hold a top-level `enforce` list of setting keys, sections, collections,
  collection instances or instance fields. Each entry is checked against the settings registry; one
  that names nothing is an error.
- Config files are layered system, user, project (the repository's files of a `scrim run` session).
  A setting a layer enforces keeps that layer's value (or the default) in every more specific layer;
  a value a lower layer sets for it is ignored with a warning naming the key, the file that set it
  and the file that locked it. `scrim run` prints those warnings at session start; the session
  starts. A lower layer cannot unlock.
- Enforcing `policy` or `policy.rules-file` keeps a repository's rules out: its sessions are decided
  by the user's rules.
- The system file is read for its `enforce` list even when a user file shadows it, and only the
  settings it locks apply from it.
- The environment and flags are not bound by `enforce`.

## Impact

- Code: `internal/config` (file key, layers, locks, schema), `internal/daemon` (profile warnings).
- Specs: configuration.
- Docs: docs/configuration.md "Enforcing settings", docs/run.md "Configuration per repository";
  schema/config-v1.json.
