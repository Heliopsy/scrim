## ADDED Requirements

### Requirement: Shared approvals signing key in the chart

Unless the configuration sets `approvals.signing-key`, the chart SHALL give every central scrim
replica the same approvals signing key from the Secret slot `approvals`: a key of at least 32 bytes
generated once and kept across upgrades and uninstalls, or a Secret the operator supplies. A key
the user's configuration sets, including one in an existing ConfigMap, SHALL win over the chart's,
and the chart SHALL refuse a configuration key together with the `approvals` slot.

#### Scenario: Generated key shared and kept

- **WHEN** the chart is installed with no `approvals.signing-key` in `config` and no
  `secrets.existing.approvals`
- **THEN** it renders a kept Secret `<fullname>-approvals` with a generated `signing-key`, mounts
  it into central scrim and sets `approvals.signing-key` to the mounted file, and an upgrade reads
  the same key back

#### Scenario: Operator key wins

- **WHEN** `config.approvals.signing-key` is set
- **THEN** the chart renders, mounts and sets no approvals key of its own

#### Scenario: Key in an existing ConfigMap wins

- **WHEN** `existingConfigMap` names a configuration that sets `approvals.signing-key`
- **THEN** the chart's reference is in a file scrim reads before that configuration, so the
  configuration's key is the one used

#### Scenario: Both sources refused

- **WHEN** `config.approvals.signing-key` and `secrets.existing.approvals` are both set
- **THEN** the chart refuses to render and names both
