## Why

A user who trusts a set of values (their own `.env`) wants them usable toward any API without
listing hosts one by one. Bindings accept `api.example.com` and `*.example.com` but not `*`: a
`hosts: ["*"]` entry passed validation nowhere and matched nothing, so the only way to use a value
with a new service was to add its host and restart.

## What Changes

- A host pattern `*` binds a credential to every host (default port only; `*:*` for every port).
  The Go catalog and the data plane's tool proxy both accept and match it.
- Tool profiles skip `*` when they write host names into a tool's configuration, as they skip
  `*.example.com`.
- The catalog docs say what `*` gives up: the host binding is what stops a placeholder that a
  prompt injection sends to a stranger's server from being filled in, and `*` turns that off for
  the entry.

## Impact

- Code: `internal/catalog`, `internal/profiles`, `dataplane/crates/scrim-toolproxy/src/host.rs`.
- Specs: credential-injection.
- No change for existing bindings.
