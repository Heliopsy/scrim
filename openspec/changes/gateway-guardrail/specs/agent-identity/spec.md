## ADDED Requirements

### Requirement: Gateway callers

A caller of the gateway guardrail listener SHALL be identified by a client certificate when the
listener serves TLS with `identity.client-certificates` on and the caller presents one, else by the
bearer token in `Authorization` or `x-api-key`: a `gateway.callers.<name>` token (principal
`gateway:<name>`) or a Kubernetes service account token. A gateway caller SHALL be allowed
redaction only. scrim SHALL refuse to start with `gateway.enabled` on and none of the three set.

#### Scenario: Wrong or missing token

- **WHEN** a gateway sends no credential, or a token no caller has
- **THEN** the request is refused with 401, audited as `tool.gateway` with the reason, and nothing is
  redacted

#### Scenario: No way to identify a gateway

- **WHEN** `gateway.enabled` is on with no `gateway.callers`, no Kubernetes identity and no client
  certificates over TLS
- **THEN** scrim does not start and names the settings that would identify a gateway

#### Scenario: Client certificate

- **WHEN** a gateway presents a client certificate mapped to `litellm-gw` on the TLS gateway listener
- **THEN** its requests are redacted and audited as `mtls:litellm-gw`, and a certificate from another
  CA is refused

### Requirement: Gateway caller tokens

`gateway.callers.<name>.token` SHALL be a reference, never a literal, of at least 16 bytes. It
SHALL be compared in constant time against every caller's token, accepted on the gateway listener
only, and in the redaction set as one of scrim's own credentials.

#### Scenario: Short token

- **WHEN** a caller's token resolves to fewer than 16 bytes
- **THEN** scrim does not start with the gateway on and names the caller
