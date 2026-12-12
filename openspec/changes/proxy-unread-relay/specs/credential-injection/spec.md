## RENAMED Requirements

- FROM: `### Requirement: Protocol upgrades are refused`
- TO: `### Requirement: Protocol upgrades are relayed after a decision`

## MODIFIED Requirements

### Requirement: Protocol upgrades are relayed after a decision

The tool proxy SHALL NOT read an upgraded stream (for example WebSocket). A protocol upgrade from a
client that proves a `scrim run` session SHALL be decided as `egress.raw` toward
`connection://host:port` (an address that is private and not loopback needs no decision), and when
allowed SHALL be sent upstream without the client's proxy credentials and relayed byte for byte
after the server's `101`. A denied upgrade SHALL be refused with `egress_denied` and nothing sent
upstream. An upgrade from any other client SHALL be refused with `upgrade_unsupported`.

#### Scenario: WebSocket handshake

- **WHEN** a client that proves no session sends a WebSocket upgrade request through the tool proxy
- **THEN** the request is refused with `upgrade_unsupported`

#### Scenario: kubectl exec in a session

- **WHEN** `kubectl exec` in a `scrim run` session upgrades its connection to the API server and
  the `egress.raw` decision allows it
- **THEN** the handshake reaches the server without `Proxy-Authorization` and the upgraded stream
  passes both ways untouched

#### Scenario: Denied upgrade

- **WHEN** the `egress.raw` decision for an upgrade is denied
- **THEN** the client receives 403 `egress_denied` and the server receives nothing
