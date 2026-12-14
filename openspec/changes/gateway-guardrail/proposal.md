## Why

LLM gateways (LiteLLM, Portkey, agentgateway) sit between many agents and the providers and can call
an external guardrail on every request. scrim's redactor is reachable only as `POST /v1/redact` on
the Unix socket or the TLS edge listener, with a raw-text body no gateway sends, so a gateway cannot
use it without an adapter of its own (docs/gateways.md). One HTTP endpoint that speaks each
gateway's guardrail format lets a gateway have scrim replace known secret values before a request
leaves, without a plugin.

## What Changes

- A new listener, off by default (`gateway.enabled`), on `gateway.listen` (`127.0.0.1:9799`),
  serving three guardrail formats over one redaction core: LiteLLM's Generic Guardrail API
  (`POST /beta/litellm_basic_guardrail_api`), Portkey's webhook guardrail (`POST /portkey`) and
  agentgateway's guardrail webhook (`POST /request`, `POST /response`). Every string of the request
  goes through the data plane's redactor and guard, the path of `/v1/redact`.
- Callers: a bearer token per gateway (`gateway.callers.<name>.token`, a reference, at least 16
  bytes, compared in constant time), a Kubernetes service account token, or a client certificate
  when `gateway.tls.*` serves TLS and `identity.client-certificates` is on. A caller may only have
  text redacted. scrim refuses to start with the listener on and no way to identify a caller, or on
  a non-loopback address without TLS.
- Fail closed: after the caller is identified, any failure (redactor or guard, body limit
  `gateway.max-body-size`, `gateway.timeout`, rate limit `ratelimit.gateway.*`, a body that does
  not parse) is answered with the protocol's block answer; a refused caller gets 401 with the block
  answer in the body.
- Audit: a redaction that replaced values or failed is audited as `tool.redact` under the gateway's
  principal with counts and references, a refused caller as `tool.gateway`; never a value.
- `identity.SourceGateway` (principal `gateway:<name>`) and the rate-limit class `gateway`.
- docs/gateways.md: a section per gateway with its configuration and fail-closed settings, and the
  coverage limits of each format (agentgateway's webhook carries no tool call arguments).
- End-to-end tests run LiteLLM, agentgateway and the Portkey gateway in rootless podman in front of
  the fake provider (CI job `gateways`).

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `interception`: gateway guardrail endpoint, its formats, fail-closed answers and limits.
- `agent-identity`: gateway callers.
- `state-and-scaling`: the `gateway` rate-limit class.

## Impact

New package `internal/gateway`, wiring in `internal/daemon/gateway.go`, settings `gateway.*` and
`ratelimit.gateway.*`. Nothing changes while `gateway.enabled` is off. Placeholders in a gateway's
traffic are not restored: the gateways have no hook that would hand a reply back with the session
it belongs to.
