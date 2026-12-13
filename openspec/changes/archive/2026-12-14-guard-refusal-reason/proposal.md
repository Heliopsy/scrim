## Why

A request the guard withholds reached the agent as `422 scrim: redaction failed, the request still
contained a secret value`, and the data plane log and the audit entry said only `guard_refused`.
Neither said why the guard refused or which value was involved, so the person (or the agent) had to
guess. In the case that prompted this, a project value appeared in many case variants and the guard
hit its limit of 64 repairs per request; the cause could only be found by reading the code.

## What Changes

- A guard refusal says why: `a value was still present after repair`, or `too many places needed
  repair (N, limit 64)`. The guard reports the entries involved (the values still present after
  repair, or every value it found), mapped to their references.
- The 422 body, in every provider's error shape and in the WebSocket error event, adds the reason,
  up to three references (the rest counted) and one next step.
- The audit entry for the refusal carries the reason as `why` (`still_present`, `too_many_repairs`),
  `detail` (the same words), `repairs` and `repair_limit`, and every reference in `refs`. The data
  plane's `request refused` log line carries `why` and `refs`.
- `docs/troubleshooting.md` explains how to read a 422 and what to do for each reason.

References and counts only: no value and no byte of the request in any of them.

## Impact

- `scrim-redact`: `GuardScratch::withheld` and `Guard::max_repairs`.
- `scrim-llm`: `GuardVerdict::Refused` gains `why: GuardRefusal`, `Refusal` gains `guard`, and
  `AuditEvent::Refused` gains `guard`. Error message wording for `guard_refused` changes; the code
  and status do not.
- `scrim-dataplane`: guard refusal audit attributes.
- No protocol change: the attributes travel in `Event.attrs`.
