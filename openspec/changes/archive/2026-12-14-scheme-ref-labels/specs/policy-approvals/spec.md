## ADDED Requirements

### Requirement: Labels of scrim's own references

A reference whose scheme is `connection` or `project` and names no configured store SHALL NOT be a
failed label lookup. A connection SHALL have no labels; a project value SHALL have the labels its
reference gives it, the same ones the snapshot carries for it.

#### Scenario: Raw connection under a label rule

- **WHEN** a deny rule reads `secret.labels` and a session opens a raw connection to `connection://203.0.113.10:22`
- **THEN** the deny rule does not match, no error is logged and the audit entry records no label failure

#### Scenario: Project value egress

- **WHEN** a rule allows `egress` when `secret.labels["store.name"] == "project"` and a project value is seen toward an unbound host
- **THEN** the rule matches and no error is logged
