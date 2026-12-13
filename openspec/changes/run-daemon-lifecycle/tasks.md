## 1. Background daemon

- [x] 1.1 `scrim run` starts a missing daemon as a detached process (`scrim proxy --detach`) on the user/global configuration (no --config or SCRIM_CONFIG; repository files go per session at mint), logging to run-daemon.log
- [x] 1.2 The daemon is reparented away from the run (an intermediate process exits at once), so no session claims it
- [x] 1.3 A lock in the runtime directory: concurrent runs start one daemon
- [x] 1.4 The daemon exits `run.daemon-idle-timeout` after the last session; a run asking for its endpoints keeps it up while it mints
- [x] 1.5 `--print-env` keeps the in-process daemon for the dry run
- [x] 1.6 `scrim proxy` stops an idle background daemon, waits for it to exit and holds the spawn lock until its own daemon has started, and refuses while it serves sessions; a spawned daemon that cannot bind its listeners fails the run at once

## 2. Notices

- [x] 2.1 Daemon info reports `exit_when_idle`; a run on a daemon of another version prints one line before the agent starts
- [x] 2.2 A session says, after the agent exits, when its daemon stopped answering and when it was back
- [x] 2.3 Entry links go to the desktop notifier (Open action), ntfy and the daemon's log; `scrim run` lists its session's open links after the agent exits

## 3. Verification and docs

- [x] 3.1 Unit tests: two runs on one spawned daemon, the first ends, the second keeps it; the daemon exits after the last; concurrent runs start one daemon
- [x] 3.2 End to end: two `scrim run` sessions, the first exits and its run returns, the second's next model and tool requests go through (fails on 3.x main)
- [x] 3.3 docs/run.md, docs/troubleshooting.md, docs/upgrading.md, settings reference
- [x] 3.4 End to end: a run in a repository with .scrim.yaml spawns a daemon without --config or SCRIM_CONFIG, and the session gets the repository's catalog entry
- [x] 3.5 A run that finds a daemon still starting waits for it; one that finds a daemon stopping (idle timeout, or `scrim proxy` replacing it) uses the next daemon
