## 1. Spec

- [x] 1.1 Deltas for redaction, llm-proxy, observability and leak-assurance

## 2. Guard

- [x] 2.1 Repair rounds to a fixpoint (at most four); the limit no longer returns before the re-check
- [x] 2.2 `OnLimit` (`repair`, `refuse`) in the redaction core config
- [x] 2.3 Count only repairs in segments no earlier body repaired; remember the body's last segment
  in the shape the next turn cuts it
- [x] 2.4 Leftover ranges after the last round (`GuardScratch::incomplete`)
- [x] 2.5 The oracle repairs the same way; `agrees_with_oracle` tests pass

## 3. LLM proxy

- [x] 3.1 `GuardVerdict::Degraded`, `strict` for callers that cannot withhold in place
- [x] 3.2 Withhold the enclosing JSON string of a leftover value, guard the result again
- [x] 3.3 `AuditEvent::GuardDegraded`, `EVENT_KIND_GUARD_DEGRADED`

## 4. Control plane

- [x] 4.1 `redaction.guard.on-limit`, `RedactionSettings.guard_on_limit`
- [x] 4.2 Audit, metric and notice for degraded requests; `scrim status` and `scrim doctor`

## 5. Tests

- [x] 5.1 Default limit, a multi-word value repeated 500 times in a tool result, a 30-turn
  conversation: never withheld, never leaked, same bytes on resend, history bytes stable
- [x] 5.2 Leak matrix: a `guard` row withheld without a leak fails
- [x] 5.3 Real data plane under the daemon with a fake provider: the 69-repair request is sent
  redacted, the next turn hits the prompt cache, one degraded audit entry

## 6. Docs

- [x] 6.1 Troubleshooting, upgrading, configuration, monitoring, leak assurance
