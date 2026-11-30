## ADDED Requirements

### Requirement: Chart maps agents explicitly by default

The chart's `identity.kubernetes.unmapped` SHALL default to `unknown`, so only service accounts
mapped in `identity.kubernetes.agents` are agents unless the operator sets `derive`.

#### Scenario: Unmapped agent pod

- **WHEN** the same request comes through the launcher from a labelled pod whose service account no
  rule maps, with the chart's defaults
- **THEN** the caller is unknown, nothing is injected, and scrim logs a warning naming the account

## MODIFIED Requirements

### Requirement: Agent pod identity in the chart

With Kubernetes identity on (the chart's default), the chart SHALL give every labelled agent
container a projected service account token for scrim's audience and a launcher that sends it where
scrim expects a caller's token (the password of the proxy user `k8s` and `x-scrim-session`), SHALL
let scrim create TokenReviews and nothing else, and SHALL install no policy rule that injects for
unknown callers.

#### Scenario: Agent started through the launcher

- **WHEN** an agent command in a labelled pod whose service account `identity.kubernetes.agents`
  maps runs through the launcher and sends a placeholder toward the credential's bound host
- **THEN** scrim identifies the pod's service account with TokenReview and the built-in rule injects
  the credential

#### Scenario: Agent started without the launcher

- **WHEN** the same request comes from a process started without the launcher
- **THEN** the caller is unknown and nothing is injected

#### Scenario: Token never forwarded

- **WHEN** an identified agent calls a provider through the base URL
- **THEN** neither the provider nor scrim's logs see the agent's token
