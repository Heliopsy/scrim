## Why

When no scrim daemon was running, the first `scrim run` started one inside its own process and
stopped it when its agent exited (`Lease.Release` called `Daemon.Shutdown` without looking at other
sessions). A second `scrim run` started meanwhile had found that daemon and used it: when the first
agent exited, the second session lost its LLM base URL, forward proxy, DNS and egress in the middle
of its task, and nothing in the second session said why.

A daemon hosted in a run's process cannot outlive that run without keeping the user's terminal: the
shell waits for the process, and Go cannot fork. So the daemon has to be its own process.

Two related gaps: a newer `scrim` used against an older daemon that is still serving sessions said
nothing unless the major version differed, so a patch upgrade silently did not take effect; and a
session whose daemon stopped answering showed only failed requests (the egress logs at debug level).

## What Changes

- `scrim run` with no daemon running starts one as a detached background process
  (`scrim proxy --detach --exit-when-idle=...` with the run's config flags and environment): its own
  session, no controlling terminal, not a descendant of any run, logging to
  `$XDG_STATE_HOME/scrim/run-daemon.log`. A file lock in the runtime directory makes concurrent runs
  start one daemon between them. `--print-env` mints no session and still starts a daemon in its own
  process for the dry run only.
- That daemon serves every `scrim run` session of the user and exits `run.daemon-idle-timeout`
  (default 30s) after the last session ended, so the next run starts the installed version. A
  daemon started any other way (`scrim proxy`, a service) never exits on its own.
- The daemon info reports `exit_when_idle`. A run that uses a daemon of another version prints one
  line before the agent starts: the version the daemon runs, and that the new one takes over once
  every session using it has ended (or, for a daemon that does not exit on its own, to restart it).
- A running session checks its daemon every 15s and says once when it stops answering or being
  ready, and again when it is back.
- The hidden `scrim proxy` flags `--detach` and `--exit-when-idle` are internal to `scrim run`.

## Impact

- `internal/daemon` (spawn, idle exit, lease, info), `internal/cli` (`run`, `proxy`),
  `internal/run` (daemon watch).
- New setting `run.daemon-idle-timeout`.
- Entry-page links for `secret_ask_human` from a daemon started by `scrim run` go to its log and the
  configured notifiers, as they already did for a daemon run by a service; they no longer print in
  the first run's terminal.
- Tests: `TestSpawnedDaemonOutlivesTheRunThatStartedIt`, `TestSpawnConcurrentRunsShareOneDaemon`,
  `TestVersionNotice` (`internal/daemon`), `TestRunSpawnOptions` (`internal/cli`),
  `TestWatchDaemonSaysWhenTheDaemonStops` (`internal/run`), end to end
  `TestRunDaemonOutlivesFirstRun` (`test/e2e/session`).
