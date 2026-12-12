## MODIFIED Requirements

### Requirement: Matrix rows state their outcome

Every matrix row SHALL name its transform, its placement in the request and its provider API, and
SHALL state its expected outcome: `redacted` (forwarded with a placeholder), `guard` (forwarded,
redacted or repaired), `guard-or-refused` (redacted, repaired or withheld, where a refusal is the
documented answer), `withheld` (refused, nothing forwarded) or `limitation` (documented, run and
reported but not gating). A row whose observed outcome its expectation does not accept SHALL fail
the run.

#### Scenario: Verbatim value refused instead of redacted

- **WHEN** a row expecting `redacted` is refused by the proxy
- **THEN** the run fails with an unexpected outcome, not a leak

#### Scenario: Guard row refused without a leak

- **WHEN** a row expecting `guard` is refused by the proxy and no form of the seed reached the fake model
- **THEN** the run fails with an unexpected outcome: a refusal breaks an agent that resends its conversation

#### Scenario: Limitation row leaks

- **WHEN** a row marked `limitation` reaches the fake model
- **THEN** the report lists it as a known-limitation leak and the gate does not fail on it
