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
  (`scrim proxy --detach --exit-when-idle=...` on the user/global configuration, with the run's
  setting flags and environment but not `--config` or `SCRIM_CONFIG`, as #307 requires): its own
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
- A running session checks its daemon every 15s and records when it stops answering or being
  ready, and when it is back; it says so, with the time, after the agent exits (nothing is written
  into the agent's terminal while it runs).
- `secret_ask_human` entry links go to the desktop notifier (with an action that opens the link),
  to ntfy (as the click target) and to the daemon's log. `scrim run` lists its session's links
  still open after the agent exits (`GET /v1/sessions/self/asks`, session root only).
- The hidden `scrim proxy` flags `--detach` and `--exit-when-idle` are internal to `scrim run`.

## Impact

- `internal/daemon` (spawn, idle exit, lease, info), `internal/cli` (`run`, `proxy`),
  `internal/run` (daemon watch).
- New setting `run.daemon-idle-timeout`.
- `internal/notify` (`Ask`/`Asker`, desktop and ntfy), `internal/agentapi`, `internal/agenttools`
  (open asks per session), `internal/localapi` (`/v1/sessions/self/asks`). Entry links no longer
  print in the first run's terminal while its agent runs; they reach the human through the
  notifiers, the daemon's log and the summary after the agent exits.
- Tests: `TestSpawnedDaemonOutlivesTheRunThatStartedIt`, `TestSpawnConcurrentRunsShareOneDaemon`,
  `TestVersionNotice` (`internal/daemon`), `TestRunSpawnOptions` (`internal/cli`),
  `TestWatchDaemonSaysWhenTheDaemonStops`, `TestRunWritesNothingWhileTheAgentRuns`, `TestAskSummary`
  (`internal/run`), `TestAskOpensTheEntryLink` (`internal/notify/desktop`),
  `TestAskCarriesTheEntryLink` (`internal/notify/ntfy`), `TestAskNotifierReachesTheHuman`
  (`internal/agentapi`), `TestSessionAsksListsOpenLinks` (`internal/agenttools`),
  `TestSessionAsksRoute` (`internal/localapi`), end to end
  `TestRunDaemonOutlivesFirstRun` (`test/e2e/session`).
