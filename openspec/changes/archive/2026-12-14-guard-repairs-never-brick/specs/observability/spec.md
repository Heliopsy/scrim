## ADDED Requirements

### Requirement: Degraded guard requests are reported

A request the guard repaired past `redaction.guard.max-repairs`, or forwarded with values
withheld, SHALL be recorded as a `dataplane.guard_degraded` audit entry with outcome ok, carrying
counts and references only. It SHALL be counted, shown by `scrim status` and `scrim doctor`, and
announced on notifiers that can show a notice, at most once per agent per ten minutes.

#### Scenario: Conversation past the limit

- **WHEN** an agent's request is forwarded with 69 repairs and the limit is 64
- **THEN** the audit log has a `dataplane.guard_degraded` entry with count 69, limit 64 and the references, `scrim_guard_degraded_total{provider,agent}` goes up by one, `scrim status` shows the degraded request of the last 24 hours, and the desktop notifier shows one notice naming the agent, the count and the limit

#### Scenario: Every turn degraded

- **WHEN** the same agent sends ten degraded requests within ten minutes
- **THEN** each is audited and counted, and one notice is shown
