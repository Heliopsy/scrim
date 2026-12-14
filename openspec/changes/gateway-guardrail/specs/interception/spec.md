## ADDED Requirements

### Requirement: Gateway guardrail endpoint

With `gateway.enabled` on, scrim SHALL serve a guardrail endpoint on `gateway.listen` in three
formats: LiteLLM's Generic Guardrail API (`/beta/litellm_basic_guardrail_api`), Portkey's webhook
guardrail (`/portkey`) and agentgateway's webhook (`/request`, `/response`). Each string SHALL pass
through the data plane's redactor and guard, as for `/v1/redact`. Off, nothing SHALL listen.

#### Scenario: Provider receives placeholders through LiteLLM

- **WHEN** LiteLLM runs scrim as a `pre_call` Generic Guardrail API guardrail and a chat request
  carries a known value in the user text, an earlier tool call's arguments and a tool result
- **THEN** the provider receives the placeholder in all three places and never the value

#### Scenario: Provider receives placeholders through agentgateway

- **WHEN** agentgateway runs scrim as a request webhook guardrail and the messages' text carries a
  known value
- **THEN** the provider receives the placeholder and never the value

#### Scenario: Provider receives placeholders through Portkey

- **WHEN** the Portkey gateway runs scrim as a webhook input guardrail and the request carries a known
  value
- **THEN** Portkey forwards scrim's rewritten body and the provider never receives the value

#### Scenario: Listener off by default

- **WHEN** `gateway.enabled` is off and `gateway.listen` is set
- **THEN** nothing listens on that address

### Requirement: Gateway guardrail answers in the gateway's shape

The answer SHALL return the request's text with values replaced by placeholders in the shape the
gateway writes back: LiteLLM `texts` one to one with those sent, plus `tool_calls`,
`structured_messages` and `tools` when they changed; Portkey the whole `request.json` or
`response.json`; agentgateway a Mask action with the same messages and roles. A request with no
value SHALL be answered with the format's pass answer.

#### Scenario: Nothing to replace

- **WHEN** a LiteLLM guardrail request holds no known value
- **THEN** scrim answers `action: NONE` and the gateway sends the request unchanged

### Requirement: Gateway guardrail fails closed

Once the caller is identified, every failure (redactor or guard refusing, body over
`gateway.max-body-size`, text over the redactor's limit, `gateway.timeout`, the `gateway` rate
limit, a body that does not parse) SHALL be answered with the format's block answer: LiteLLM
`BLOCKED`, Portkey `verdict: false`, agentgateway Reject with 503. No answer SHALL carry the text
unredacted.

#### Scenario: scrim cannot redact

- **WHEN** the data plane has no redactor or the guard withholds the text
- **THEN** each format answers its block, and the gateway blocks the request

#### Scenario: scrim down

- **WHEN** scrim stops while LiteLLM (`unreachable_fallback: fail_closed`), agentgateway
  (`failureMode: failClosed`) or Portkey (`deny: true`, `failOnError: true`) uses it as a guardrail
- **THEN** the gateway refuses the request and the provider receives nothing

### Requirement: Gateway listener stays local without TLS

scrim SHALL refuse to start with `gateway.enabled` on and a non-loopback `gateway.listen` without
`gateway.tls.cert-file`, so a gateway's credential never crosses a network in clear text.

#### Scenario: Plain HTTP off loopback

- **WHEN** `gateway.listen` is `0.0.0.0:9799` and `gateway.tls.cert-file` is empty
- **THEN** scrim does not start and names `gateway.tls.cert-file`

### Requirement: Gateway guardrail audit

A guardrail request that replaced values or failed SHALL be audited as `tool.redact` under the
gateway's principal, with the number of values replaced, the store references and the format, and
a refused or rate-limited caller as `tool.gateway`. No entry, log line or answer SHALL hold a value
or a caller's token.

#### Scenario: Redaction audited

- **WHEN** a gateway's request has one value replaced
- **THEN** the audit log holds `tool.redact` for `gateway:<name>` with `1 values replaced` and the
  reference, and not the value
