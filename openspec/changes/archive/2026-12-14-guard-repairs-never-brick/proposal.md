## Why

A Claude Code session was refused with `422 scrim: redaction failed, the request still contained a
secret value: too many places needed repair (68, limit 64)`. Claude Code resends the whole
conversation every turn, so every later request was refused as well, until `/clear`. The session
was locked by redaction although nothing had leaked: the guard had already built the repaired body
when it gave up.

Three things made it worse. The limit check returned before the repaired body was re-checked, so
a repairable request was refused. The count covered the whole resent body and repaired parts were
never remembered, so the history was counted again every turn and the count only grew. And a value
still present after one repair round refused the request even when it sat inside a JSON string
that could simply be withheld.

The owner decided: fix it and send. Every leftover value is replaced, no value may leave, and the
limit becomes a warning instead of a refusal.

## What Changes

- The guard repairs to a fixpoint, up to four rounds, re-checking the repaired body each time. Past
  `redaction.guard.max-repairs` it still repairs and re-checks; the body is sent and reported.
- New setting `redaction.guard.on-limit` (`repair`, the default, or `refuse`), sent as
  `RedactionSettings.guard_on_limit` (field 15, compatible). `refuse` keeps the old behaviour for
  strict deployments.
- Only repairs in parts of the body no earlier request repaired count against the limit. Parts are
  the verdict cache's segments, remembered by a keyed BLAKE3 hash (key derived from the
  placeholders, so a hash of a part that held a value cannot be guessed offline), cleared with the
  snapshot.
- A value still present after the last round: the LLM proxy replaces the whole enclosing JSON
  string with `[scrim: withheld <reference>]`, runs the guard over the result again, and sends it.
  Only a value that sits outside any JSON string (a header, a URL, a key's quote) refuses the
  request.
- A request sent past the limit or with values withheld is audited as `dataplane.guard_degraded`
  (new event kind `EVENT_KIND_GUARD_DEGRADED`), counted in `scrim_guard_degraded_total`, notified
  once per agent per ten minutes on notifiers that can show a notice (desktop, terminal, ntfy), and
  shown by `scrim status` and `scrim doctor`. Nothing is added to the request that goes upstream.
- The bypass matrix gains an availability check: a `guard` row withheld although nothing leaked
  fails. Rows where a refusal is the documented answer use the new `guard-or-refused` expectation.

Not changed: the guard's detection, the redactor's matching, and the guard and its oracle reaching
the same verdict on every input. Decoded binary parts, headers and URL components still refuse a
value left after repair: they have no JSON string to withhold.

## Impact

- `scrim-redact`: `Guard::check_whole` repair rounds, `OnLimit`, `GuardScratch::repairs` and
  `incomplete`, the repaired-segment set; the oracle repairs the same way.
- `scrim-llm`: `GuardVerdict::Degraded` and `strict`, `outgoing::withhold_strings`,
  `AuditEvent::GuardDegraded`.
- `scrim-dataplane`: `guard_on_limit` from the snapshot, the event mapping.
- Control plane: the setting, the event sink (audit, metric, notice), `notify.Noticer`,
  `scrim status`.
- Docs: troubleshooting, upgrading, configuration, monitoring, leak assurance.
