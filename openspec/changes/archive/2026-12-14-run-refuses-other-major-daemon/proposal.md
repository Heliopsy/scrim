## Why

After an upgrade from 2.x, `scrim run` reused the 2.x daemon still running for older sessions and
failed with "minting a session failed: invalid: the request body is not valid JSON for this route",
which names neither the cause nor the remedy.

## What Changes

- A client that reuses a running daemon of another major version refuses it with an error naming
  the daemon's pid and both versions and saying to end the sessions using it. Source builds, whose
  version is not a release number, are not checked.
- docs/upgrading.md says to end 2.x sessions before the first 3.x one.

## Impact

- Code: `internal/daemon/lease.go`.
- Specs: deployment.
