## Why

`scrim run -- claude` hands the terminal to a full-screen agent. When a request of the session waits
on an approval (an `egress` or `egress.raw` connection), two things wrote into that terminal while
the agent ran: `scrim run`'s session prompt ("allow once: scrim approve <id> ..."), and, when
`scrim run` started the daemon in its own process, the terminal notifier, which wrote to the process's
standard error. The lines landed on top of Claude Code's interface and garbled its input field until
the approval was answered. No formatting of those lines fixes that: anything written under a
full-screen interface corrupts it.

## What Changes

- `scrim run` writes nothing into the agent's terminal between the agent's start and its exit. Its
  notices, warnings and log lines written meanwhile are held (bounded) and printed after the exit.
- The session prompt is gone. The mint answer of the local API names the daemon's notifiers that
  show approvals outside a terminal (`approval_notifiers`, a new field). With a desktop notifier the
  notification is the prompt and `scrim run` says nothing about approvals. Without one (no server on
  the daemon's session bus, `notify.desktop.enabled: off`, a system service, a daemon older than this
  change) it prints one line before the agent starts saying how to answer from another terminal, and
  lists the approvals that were asked after the agent exits.
- The terminal notifier writes to the control plane's log stream instead of the process's standard
  error. For `scrim proxy` and services that is the same stream; for a daemon `scrim run` starts it
  is `run-daemon.log`.
- No new setting: `notify.desktop.enabled` already chooses the desktop channel, and no setting may
  put lines into the agent's terminal while it runs.

## Impact

- Affected specs: policy-approvals ("Session approvals while the agent owns the terminal",
  "Session approvals without a desktop notifier", "Terminal notifier writes to the log stream"; the
  unarchived `run-real-values` change's "Session terminal prompt" keeps only its local API part),
  interception ("Nothing written into the agent's terminal while it runs").
- Affected code: `internal/run` (`prompt.go`, `hold.go`, `run.go`), `internal/cli/run.go`,
  `internal/localapi` (mint answer), `internal/agentapi`, `internal/daemon`, `internal/app/policy.go`,
  `internal/notify/terminal` (setting description).
- Docs: run.md, approvals.md, upgrading.md, configuration.md (generated).
- Compatibility: the mint answer gains a field; an older `scrim run` ignores it, and a newer
  `scrim run` treats a daemon that does not send it as one without a desktop notifier.
