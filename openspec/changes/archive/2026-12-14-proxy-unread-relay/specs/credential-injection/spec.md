## RENAMED Requirements

- FROM: `### Requirement: Protocol upgrades are refused`
- TO: `### Requirement: Protocol upgrades are relayed after a decision`

## MODIFIED Requirements

### Requirement: Protocol upgrades are relayed after a decision

The tool proxy SHALL NOT read an upgraded stream (for example WebSocket). A protocol upgrade from a
client that proves a `scrim run` session SHALL be decided as `egress.raw` toward
`connection://host:port`; when allowed it SHALL be sent upstream without the client's proxy
credentials and relayed byte for byte after the server's `101`. An upgrade from any other client
SHALL be refused with `upgrade_unsupported`. A WebSocket handshake toward a provider host the LLM
proxy claims SHALL be handed to the LLM proxy and served there (llm-proxy spec, "WebSocket
connections").

#### Scenario: WebSocket handshake

- **WHEN** a client that proves no session sends a WebSocket upgrade request through the tool proxy
- **THEN** the request is refused with `upgrade_unsupported`

#### Scenario: WebSocket handshake to a provider host

- **WHEN** an agent sends a WebSocket upgrade request through the forward proxy to `api.openai.com`
- **THEN** the LLM proxy serves it and redacts every message

#### Scenario: kubectl exec in a session

- **WHEN** `kubectl exec` in a `scrim run` session upgrades its connection to the API server and
  the `egress.raw` decision allows it
- **THEN** the handshake reaches the server without `Proxy-Authorization` and the upgraded stream
  passes both ways untouched

#### Scenario: Upgrade to a private address

- **WHEN** a session upgrades a connection to an address that is private and not loopback
- **THEN** no `egress.raw` decision is asked and the upgrade is relayed

#### Scenario: Denied upgrade

- **WHEN** the `egress.raw` decision for an upgrade is denied
- **THEN** the client receives 403 `egress_denied` and nothing is sent upstream
