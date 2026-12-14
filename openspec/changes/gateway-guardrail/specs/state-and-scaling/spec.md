## MODIFIED Requirements

### Requirement: Rate-limited operations

Four classes SHALL be limited per agent, each with a rate, an interval and a burst
(`ratelimit.<class>.*`, rate 0 turns it off): `agent-api` (agent tool calls), `approvals`
(approvals created; joining a pending identical one creates none), `asks` (`secret_ask_human`) and
`gateway` (guardrail requests per gateway caller). A request the backend cannot decide SHALL be
refused. Backend keys SHALL be a hash of class and agent. Both backends SHALL pass one contract
suite.

#### Scenario: Agent API limit

- **WHEN** an agent calls agent tools faster than `ratelimit.agent-api.*` allows
- **THEN** the call past the burst is refused with `rate_limited` (HTTP 429 on the local API) and audited
- **AND** other agents are not affected

#### Scenario: Gateway limit

- **WHEN** a gateway caller sends guardrail requests faster than `ratelimit.gateway.*` allows
- **THEN** the request past the burst is answered with the format's block answer and audited as
  `tool.gateway`

#### Scenario: Limiter unreachable

- **WHEN** `ratelimit.backend` is `valkey` and Valkey does not answer
- **THEN** limited requests are refused, not let through
