## 1. Run

- [x] 1.1 `Lease.Gone` reports a background daemon that stopped after the run found it
- [x] 1.2 `scrim run` moves on to the next daemon when its readiness check or mint fails on a gone
  daemon, at most three attempts
- [x] 1.3 docs/run.md says so

## 2. Tests

- [x] 2.1 `TestRunUsesTheNextDaemonWhenOneGoes` with both CI errors, watched failing without the fix
- [x] 2.2 `TestLeaseGoneAfterReplacement` with a real background daemon stopped by
  `StopIdleBackground`
- [x] 2.3 The docs test's readiness probe checks the process id of the `scrim proxy` it started
