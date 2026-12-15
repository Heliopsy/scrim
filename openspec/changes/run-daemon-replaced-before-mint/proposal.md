## Why

The "Documented commands" CI job failed on main with `scrim run` refusing to start: "minting a
session failed: unavailable: cannot reach scrim at .../api.sock" and "scrim's data plane is not
ready: scrim is not ready: map[]". The run had found the idle background daemon an earlier
`scrim run` started, and `scrim proxy`, starting at the same moment, stopped that daemon to take
its place before the run minted its session. The run checks for a daemon on its way out only until
it has read the CA certificate; after that it failed closed, although the next daemon was about to
be ready. The same happens when the daemon's own idle timeout ends it in that window.

## What Changes

- `scrim run` checks, when the readiness check or the mint fails on a daemon that `scrim run`
  started in the background, whether that daemon is gone (no longer answering, another process on
  its socket, or the same one no longer ready). If so it releases it and acquires the next daemon,
  up to three attempts, then fails closed as before.
- A service or a daemon run by `scrim proxy` that stops answering still makes the run refuse.
- The docs test waits for the `scrim proxy` it started (by process id), not for whichever daemon
  answers on the admin socket.

## Impact

- `internal/run` (`Prepare`), `internal/daemon` (`Lease.Gone`), `internal/cli` (adapter).
- No setting, API or protocol change.
