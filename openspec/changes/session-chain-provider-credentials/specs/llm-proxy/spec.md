## ADDED Requirements

### Requirement: Per-session chain

The proxy SHALL send a provider request through the chained upstream its session chose when it was
minted: none, the configured chain, or one URL of `proxy.chain.url` and `proxy.chain.allowed`.
Redaction SHALL stay before the chain and placeholder resolution after it, and a route that
authenticates itself SHALL never be chained.

#### Scenario: Two sessions on one daemon

- **WHEN** a daemon chains to a compression proxy, one session was started with `scrim run --no-chain`
  and another with plain `scrim run`, and both send a request holding a known secret
- **THEN** the first request reaches the provider directly and the second through the compression
  proxy, both with the secret replaced by a placeholder

### Requirement: Session chain needs the session's token

A request SHALL get its session's chain only when it carries that session's token; any other request
SHALL take the route's chain.

#### Scenario: Session chain without the session's token

- **WHEN** a request names a session that chose no chain by its bare id, or carries another session's
  token
- **THEN** it takes the route's chain

### Requirement: Session chain fixed at mint

Minting a session with a chain URL that is neither `proxy.chain.url` nor in `proxy.chain.allowed`
SHALL be refused, and no API SHALL change a session's chain after it is minted.

#### Scenario: Chain not allowed

- **WHEN** `scrim run --chain http://attacker.example` is started and the URL is not allowed
- **THEN** the session is not minted and the agent is not started

### Requirement: Provider credentials by reference

The proxy SHALL put the value of a provider credential scrim holds (`proxy.credentials.<kind>`) in
the credential's header in place of the placeholder a live session derives from its token for that
kind, after redaction and the guard, on the copy that leaves for the provider or the chained
upstream. Any other value of the header SHALL pass through unchanged.

#### Scenario: Claude OAuth token held by scrim

- **WHEN** `proxy.credentials.anthropic-oauth` names a file holding a token from
  `claude setup-token`, and Claude Code under `scrim run` sends `Authorization: Bearer` with the
  placeholder it was given
- **THEN** the provider receives the real token as the bearer token, and the token appears in no
  log, capture or agent environment

#### Scenario: The agent's own key

- **WHEN** a request carries a key that is not a live session's placeholder
- **THEN** the provider receives that key unchanged

#### Scenario: Ended session

- **WHEN** a session has ended and a request carries its placeholder
- **THEN** the placeholder is forwarded unchanged and the provider refuses it

### Requirement: Unloaded provider credential is refused

A request that carries a live session's placeholder for a provider credential whose value is not
loaded SHALL be refused with `credential_unavailable`, naming the reference, before its body is read.

#### Scenario: Store not loaded

- **WHEN** the data plane's snapshot holds no value for the reference of a route's credential and an
  agent sends its placeholder
- **THEN** the agent gets `credential_unavailable` and nothing reaches the provider

## MODIFIED Requirements

### Requirement: Agent provider credentials pass through

The proxy SHALL forward the agent's own provider authentication (API key, OAuth token or session
credential) to the provider unchanged, except a live session's placeholder for a provider credential
scrim holds (see "Provider credentials by reference"), and SHALL never write it to logs, captures,
metrics or the audit log.

#### Scenario: Subscription login

- **WHEN** an agent authenticated with its own OAuth login sends a request through the proxy
- **THEN** the provider receives the same authorization header the agent sent
- **AND** the header value appears in no log line or capture file

### Requirement: Upstream chaining

The proxy SHALL support forwarding to a configured chained upstream (for example a
context-compression proxy) instead of the provider, and SHALL apply redaction before the request
reaches the chained upstream and placeholder resolution after its response returns. A provider
credential scrim holds SHALL travel to the chained upstream in place of its placeholder, as the
agent's own key does.

#### Scenario: Chained compression proxy sees only placeholders

- **WHEN** a chained upstream is configured and an agent sends a request containing a known secret
- **THEN** the chained upstream receives the request with the secret replaced by a placeholder
- **AND** the agent receives the response with placeholders resolved under the tool policy
