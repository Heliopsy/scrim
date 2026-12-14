## ADDED Requirements

### Requirement: Anthropic paths without the API version

On an Anthropic route whose upstream is a bare origin, a base-URL request for `/messages` or
`/messages/count_tokens` after the route prefix SHALL be handled as the same path under `/v1`, with
the same redaction, guard, chaining and restore as any Messages request. Other routes, and requests
routed by provider host, SHALL forward the path as it came.

#### Scenario: Client whose Anthropic base URL ends in the version

- **WHEN** a client that appends `/messages` to its Anthropic base URL (the Vercel AI SDK reading
  `ANTHROPIC_BASE_URL`) sends a Messages request to `http://127.0.0.1:9790/anthropic/messages`
- **THEN** the provider, or the chained upstream, receives it at `/v1/messages` with known values
  replaced by placeholders

#### Scenario: Gateway upstream with a path

- **WHEN** the Anthropic route's upstream is `https://gateway.example/anthropic/v1` and a client sends
  `/anthropic/messages`
- **THEN** the gateway receives `/anthropic/v1/messages`
