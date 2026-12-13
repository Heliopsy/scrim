# Tasks

## 1. Quiet terminal

- [x] 1.1 Hold scrim run's own output and log while the agent runs, print it after the exit (`TerminalHold`); verify: `TestTerminalHold`, `TestRunWritesNothingWhileTheAgentRuns`, watched failing with the hold removed
- [x] 1.2 Drop the session prompt; record the session's approvals silently and list them after the exit without a desktop notifier; verify: `TestApprovalSummary`, `TestRunWritesNothingWhileTheAgentRuns`
- [x] 1.3 Mint answer names the notifiers that show approvals outside a terminal; verify: `TestMintReturnsApprovalNotifiers`
- [x] 1.4 Line before the agent starts when no desktop notifier shows approvals; verify: `TestApprovalNotice`
- [x] 1.5 Terminal notifier writes to the log stream (run-daemon.log under scrim run); verify: `TestTerminalNotifierWritesToTheLog`, watched failing with `os.Stderr`

## 2. Docs

- [x] 2.1 run.md, approvals.md, upgrading.md; `notify.terminal.enabled` description and generated configuration.md
- [x] 2.2 `run-real-values` "Session terminal prompt" reduced to its local API part
