## MODIFIED Requirements

### Requirement: Cloud provider routes authenticate themselves

A cloud provider route SHALL authenticate every request itself, toward its own upstream only, with
credentials it reads from stores by reference, and SHALL drop the authentication the agent sent. An
`openai-compatible` route without `api-key` is the exception: the agent's own authentication passes
through. A cloud provider route SHALL NOT be chained.

#### Scenario: Vertex access token minted

- **WHEN** a Vertex route is configured with a service account key and an agent sends a
  streamRawPredict request
- **THEN** scrim mints an access token with a JWT signed by the key, sends it as a bearer token with
  the redacted request, and reuses it for later requests until shortly before it expires

#### Scenario: Token endpoint refuses

- **WHEN** the token endpoint refuses the route's credential
- **THEN** the request is refused with `credential_unavailable` naming the token endpoint's host and
  status, and nothing is sent to the provider

#### Scenario: Chain configured

- **WHEN** `proxy.chain.url` is set and a Bedrock provider route is configured
- **THEN** the built-in routes go through the chain and the Bedrock route sends its signed requests
  to Bedrock directly

## ADDED Requirements

### Requirement: Self-hosted OpenAI-compatible routes

A `providers` instance of kind `openai-compatible` SHALL be served at `/<name>` with OpenAI's wire
handling toward its required `upstream` origin, which SHALL use https unless its host is
`localhost` or a loopback, private or link-local address. With `api-key` the route SHALL send it as
a bearer token and drop the agent's authentication. The route SHALL claim no forward-proxy host and
SHALL NOT be chained, not even through a chain a session chose.

#### Scenario: Local server without a key

- **WHEN** `providers.taichi` has kind `openai-compatible` and upstream `http://127.0.0.1:11435`, and
  an agent sends a chat completion with a known secret to `/taichi/v1/chat/completions`
- **THEN** the server receives the redacted request at `/v1/chat/completions` with the agent's own
  `Authorization` header

#### Scenario: Plain http to a public host

- **WHEN** an `openai-compatible` instance names `http://models.example:8080` as its upstream
- **THEN** the configuration is refused, naming the `upstream` setting

#### Scenario: Session chose a chain

- **WHEN** a session started with `--chain` sends a request to an `openai-compatible` route
- **THEN** the request goes to the route's upstream directly, not to the chain
