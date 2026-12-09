## ADDED Requirements

### Requirement: Any-host binding

A binding's host pattern `*` SHALL match every host on the scheme's default port, and `*:*` every
host on any port. Such a binding SHALL be accepted by configuration validation and by the data
plane, and its credential SHALL be injected toward any destination the rest of the binding
(methods, paths, policy) allows.

#### Scenario: Value bound to every host

- **WHEN** a catalog entry binds `project://.env` with `hosts: ["*"]` and the agent sends the
  placeholder of one of its values to `https://bin.example.test`
- **THEN** the upstream receives the real value

#### Scenario: Pattern forms

- **WHEN** a binding names `*.*` or `**`
- **THEN** configuration validation refuses it as not a host name
