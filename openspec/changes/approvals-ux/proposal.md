## Why

Approvals for a `scrim run` session failed in ways the user could not see:

- "Allow once" on an egress approval leaves no grant, so every new git or ssh connection asked
  again. Past `ratelimit.approvals.burst` (10) the gate denied every ask with "approvals rate limit
  exceeded" and nothing told the human.
- Every connection or request asked on its own: five parallel connections to one host meant five
  approvals and five notifications. When a waiting connection went away, its approval stayed
  pending, and approving it released nothing.
- Desktop notifications were critical (urgency 2), so GNOME and KDE kept them on screen with
  buttons that looked live after the approval was settled elsewhere or had expired.
- A button press that could not settle the approval (expired, already decided, or Always that
  can leave no grant) only wrote a log line.
- The agent's refusal (403 `egress_denied`) named no approval and no next step.
- `approvals.timeout` (2m) equalled Claude Code's Bash tool timeout, so a late answer raced the
  kill of the command and the retry asked again.
- Without desktop buttons (ssh, headless, `run.network: open`) the only way to answer was typing
  an approval id.

## What Changes

- Identical egress requests waiting at the same time (same agent and session, action, reference,
  destination and rule) share one pending approval and one notification. Joining one checks no
  rate limit. When the last waiting request goes away, the approval is abandoned: expired by
  `scrim:abandoned` with an `approval.abandoned` audit entry.
- The data plane withdraws an ask when its client goes away or its deadline passes
  (`AskRequest.withdraw`, sent only to a control plane that sets `HelloRequest.ask_withdraw`). A
  raw connection waiting for a decision is watched for the client closing it.
- When the approvals rate limit refuses an agent's request, the human is told once (desktop and
  terminal notifiers, `notify.Noticer`), at most every 10 minutes per agent.
- `ratelimit.approvals` defaults to a burst of 30 and 300 per hour.
- Notifiers that can take a request back (`notify.Withdrawer`) are told when an approval is
  settled by any channel, expires or is abandoned. The desktop notifier closes its notifications
  then, and uses normal urgency.
- A desktop button press that fails shows why: Always that can leave no grant is shown again with
  Allow once and Deny; a late press gets a short notice.
- `AskAnswer` carries the approval id and a hint; the 403 `egress_denied` body has
  `approval_id` and `hint`.
- `approvals.timeout` defaults to 90s.
- `scrim approve --latest [--always]`, `scrim deny --latest` and `scrim approvals watch` answer
  the caller's own sessions' approvals without typing an id. The admin API list takes
  `own=true`.

## Impact

- Protocol: compatible additions to `HelloRequest`, `AskRequest` and `AskAnswer`; no version bump.
- `internal/approval`, `internal/gate`, `internal/dataplane` (supervisor), `internal/notify`
  (`Withdrawer`, `Noticer`), `internal/notify/desktop`, `internal/notify/terminal`,
  `internal/ratelimit`, `internal/cli`; data plane `scrim-dataplane` (asks, egress) and
  `scrim-toolproxy` (refusals, raw connections).
- Docs: approvals.md, run.md, configuration.md, state-and-observability.md, upgrading.md, CLI
  reference.
