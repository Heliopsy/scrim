## ADDED Requirements

### Requirement: Unmapped service accounts are unknown by default

A verified service account no `identity.kubernetes.agents` rule maps SHALL be an unknown caller
unless `identity.kubernetes.unmapped` is `derive`, which names it `<namespace>/<service account>`.
`unknown` SHALL be the default. The first time an account is treated as unknown, the system SHALL
log a warning naming the namespace, the service account and the settings that change it, never the
token.

#### Scenario: Unmapped service account by default

- **WHEN** no `identity.kubernetes.agents` rule maps service account `agents/agent-a`, the unmapped
  setting is left at its default, and a pod running as it calls scrim twice
- **THEN** both calls are from an unknown caller, nothing is injected for them, and one warning names
  `agents`, `agent-a`, `identity.kubernetes.agents` and `identity.kubernetes.unmapped: derive`

## MODIFIED Requirements

### Requirement: Kubernetes service account identity

The system SHALL identify in-cluster callers by projected service account tokens with a scrim-specific
audience, verified through the cluster (TokenReview), and SHALL derive the identity from namespace,
service account and pod: the agent name of the `identity.kubernetes.agents` rule that maps the
service account, kind `k8s`, with those as labels. Tokens with another audience SHALL be refused, and
the caller SHALL be unknown.

#### Scenario: Pod with a projected token

- **WHEN** `identity.kubernetes.unmapped` is `derive` and a pod in namespace `agents` with service
  account `agent-a` calls scrim with its projected token
- **THEN** it is identified as `agents/agent-a` with its pod name attached

#### Scenario: Token with the wrong audience

- **WHEN** a pod presents its default API token instead of the scrim-audience token
- **THEN** the call is refused

#### Scenario: Two service accounts, two outcomes

- **WHEN** a rule denies injection for `agent.labels.service_account == "agent-b"` and pods running as
  `agent-a` and `agent-b`, both identified, send the same request through the forward proxy
- **THEN** the request from `agent-a` is injected and the one from `agent-b` is refused, and each
  decision's audit entry names the caller as `kubernetes` with its namespace and service account

#### Scenario: Token never forwarded

- **WHEN** a pod sends its token in `x-scrim-session` to the base URL and as proxy credentials to a tool API
- **THEN** neither the provider nor the tool API receives the token, and it appears in no log or audit entry

### Requirement: Agent writes to stores that cannot check

For a governed store that cannot say whether an identity may write without writing (AWS, Azure Key
Vault, Infisical, Doppler, 1Password Connect), an agent's write SHALL be refused when
`identity.refuse-unchecked-writes` names the store or is `*`, which SHALL be the default, and SHALL
otherwise be made with scrim's own identity once scrim's rules allow it. A write the setting refuses
SHALL be logged as a warning naming the setting, and its error SHALL name the store and the
setting. `scrim doctor` SHALL warn per such store whose writes are unchecked.

#### Scenario: Unchecked write refused by default

- **WHEN** `identity.refuse-unchecked-writes` is not set, agent A has its own identity for store
  `aws`, and scrim's rules allow its `secret_gen` into `aws://prod/db`
- **THEN** the write is refused, nothing is written, and the log names
  `identity.refuse-unchecked-writes`

#### Scenario: Refused by setting

- **WHEN** `identity.refuse-unchecked-writes` is `[aws]` and scrim's rules allow an agent's write to
  `aws://prod/db`
- **THEN** the write is refused and nothing is written

#### Scenario: Old behaviour restored

- **WHEN** `identity.refuse-unchecked-writes` is `[]` and scrim's rules allow an agent's write to
  `aws://prod/db`
- **THEN** it is written with scrim's own identity and audited with `store_write_check` `unchecked`
