## MODIFIED Requirements

### Requirement: Watch and refresh

The system SHALL refresh each store on a configurable interval with random jitter, and SHALL use a
store's change notification or version metadata where available to fetch only what changed. A
refreshed redaction set SHALL take effect for new requests without a restart.

#### Scenario: Rotated secret is picked up

- **WHEN** a secret is rotated in its store
- **THEN** within one refresh interval plus jitter, both the new value and the previous value are
  redacted
- **AND** the previous value stays in the redaction set for a configurable retention period
- **AND** only the new value is injectable, and the data plane accepts the snapshot that carries both

#### Scenario: Watched change takes effect before the next refresh

- **WHEN** a store that can watch reports a secret added under a prefix redact target, or a new
  value of a single-secret target
- **THEN** within a few watch intervals the value is redacted in provider requests, without waiting
  for the next full refresh

#### Scenario: Refreshes are spread out

- **WHEN** several replicas or stores refresh on the same interval
- **THEN** their refresh times are offset by jitter rather than aligned

#### Scenario: Change made before a watch begins

- **WHEN** a secret is added or rotated after a load and before the store's watch is on, at start or
  when a failed watch is started again
- **THEN** the refresher reads the store once more as the watch begins, and the value is redacted
  without waiting for the next full refresh
