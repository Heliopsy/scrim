## 1. Protocol

- [x] 1.1 `HelloRequest.ask_withdraw`, `AskRequest.withdraw`, `AskAnswer.approval_id` and `AskAnswer.hint` (compatible additions)
- [x] 1.2 Control plane: the supervisor advertises withdrawals and cancels a withdrawn ask's context

## 2. Approvals

- [x] 2.1 `Service.Hold`: identical egress requests share one pending approval; joining checks no rate limit and sends no notification
- [x] 2.2 The last request to stop waiting abandons a still pending approval (`scrim:abandoned`, `approval.abandoned`)
- [x] 2.3 `notify.Withdrawer`: notifiers are told when an approval is settled, expires or is abandoned, here or on another replica
- [x] 2.4 `notify.Noticer`: the first approval request refused by the rate limit is announced, at most every 10 minutes per agent
- [x] 2.5 `ratelimit.approvals` defaults: burst 30, 300 per hour; `approvals.timeout` default 90s
- [x] 2.6 The gate waits through `Hold` and answers asks with the approval id and a hint

## 3. Notifiers

- [x] 3.1 Desktop: normal urgency, `CloseNotification` on withdraw, notices
- [x] 3.2 Desktop: a failed press is shown (Always refused: Allow once and Deny again; late press: notice)
- [x] 3.3 Terminal: notices

## 4. Data plane

- [x] 4.1 The ask broker withdraws an ask whose waiter gives up (timeout, dropped future) when the control plane advertised it
- [x] 4.2 Refusals carry `approval_id` and `hint`; 403 `egress_denied` and `policy_denied` bodies
- [x] 4.3 A raw connection waiting for a decision stops waiting when its client closes it; bytes sent meanwhile are relayed on allow
- [x] 4.4 Default ask timeout 90s

## 5. CLI

- [x] 5.1 Admin API `own=true`: approvals of the caller's own sessions
- [x] 5.2 `scrim approve --latest [--always]`, `scrim deny --latest`
- [x] 5.3 `scrim approvals watch` (`--all`, `--no-prompt`, `--interval`)

## 6. Verification and docs

- [x] 6.1 Tests over SQLite: five parallel connections, one approval, one notification, all released; abandon; rate limit notice; answer carries the approval id and hint
- [x] 6.2 Desktop tests on a private bus: urgency, close on withdraw, failed press, notice
- [x] 6.3 docs/approvals.md, docs/state-and-observability.md, docs/upgrading.md, generated configuration and CLI reference
- [x] 6.4 End to end with an isolated daemon over SQLite: five parallel requests, one approval, all released; requests giving up abandon it; rate limit refusal announced and hinted; the 403 names the approval
