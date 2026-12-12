## MODIFIED Requirements

### Requirement: Fail closed on redaction error

The proxy SHALL refuse a request with a distinct error status when redaction or the guard fails for
any reason, including malformed input, an unknown schema shape or an internal error, and SHALL
never forward the original bytes as a fallback. A known value the guard cannot repair SHALL refuse
the request only where it cannot be withheld (see "Values left after repair are withheld").

#### Scenario: Malformed request body

- **WHEN** a request body cannot be parsed well enough to redact it
- **THEN** the agent receives an error with the redaction-failed status
- **AND** the provider receives nothing

#### Scenario: Guard finds an unrepairable leak

- **WHEN** the guard detects a known value in the outgoing bytes that it cannot repair, outside any JSON string of the body (a header name, a URL, bytes that are not a JSON document)
- **THEN** the request is refused and the audit log records which secret reference was involved

## ADDED Requirements

### Requirement: Values left after repair are withheld

When a known value is still present after the guard's last repair round, the proxy SHALL replace
the whole JSON string that holds it with the JSON string `[scrim: withheld <reference>]` (each
reference once), run the guard over the result again, and forward it only when the guard finds it
clean or repairs it fully. The proxy SHALL add nothing to the request it forwards to say so; the
request is reported as degraded in the audit log.

#### Scenario: Value left inside a tool result

- **WHEN** a value survives every repair round inside the content string of a tool result
- **THEN** the provider receives the request with that string replaced by `[scrim: withheld <reference>]`, the rest of the body unchanged, valid JSON, and no form of the value
- **AND** a degraded event records one value withheld

#### Scenario: Value left where nothing can be withheld

- **WHEN** a value survives every repair round across the quotes of a key, in a header or in the request URL
- **THEN** the request is refused with `guard_refused` naming the reference, and nothing is forwarded
