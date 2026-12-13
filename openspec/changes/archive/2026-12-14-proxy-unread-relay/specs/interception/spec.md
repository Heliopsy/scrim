## MODIFIED Requirements

### Requirement: Forward proxy mode

scrim SHALL act as an HTTP forward proxy with TLS interception, so agents that honour proxy
environment variables reach providers through scrim without a base URL change. The only connections
it SHALL pass through uninspected are those of "Connections that cannot be intercepted are relayed
after a decision" and protocol upgrades relayed after a decision.

#### Scenario: HTTPS_PROXY set

- **WHEN** an agent with the proxy environment set connects to a provider host
- **THEN** scrim terminates TLS with its CA, redacts the request and forwards it

#### Scenario: Tool traffic on the same listener

- **WHEN** an agent with the proxy environment set connects to a host that is not a model provider,
  and scrim can intercept the connection
- **THEN** scrim terminates TLS, handles the request in the tool proxy (credential injection and
  response redaction) and never passes the connection through uninspected

## ADDED Requirements

### Requirement: Connections that cannot be intercepted are relayed after a decision

For a client that proves a `scrim run` session, a `CONNECT` tunnel that cannot be intercepted
SHALL be decided as `egress.raw` toward `connection://host:port` before the `CONNECT` is answered,
and relayed byte for byte when allowed. Toward addresses that are all private and not loopback it
SHALL be relayed without a decision. A denial SHALL answer the `CONNECT` with 403 `egress_denied`.
A host scrim routes and any `CONNECT` from a client without a session SHALL be intercepted.

#### Scenario: kubectl with a client certificate

- **WHEN** `kubectl` in a session connects through the forward proxy to an API server whose
  certificate is issued by the cluster's own CA and which asks for the client certificate of the
  kubeconfig, and the `egress.raw` decision allows it
- **THEN** the tunnel is relayed, `kubectl` verifies the server against its own CA, the server
  receives the client certificate, and the request succeeds

#### Scenario: Denied relay

- **WHEN** the `egress.raw` decision for such a tunnel is denied
- **THEN** the `CONNECT` receives 403 with `x-scrim-error: egress_denied` and nothing reaches the
  server

#### Scenario: Pinned client

- **WHEN** a client refused scrim's certificate for a host whose certificate scrim trusts
- **THEN** its next tunnel to that host is decided and relayed

#### Scenario: Bound host

- **WHEN** a credential binding names a host whose certificate scrim does not trust
- **THEN** tunnels to it are intercepted, never relayed

### Requirement: Which tunnels cannot be intercepted

A tunnel SHALL count as one that cannot be intercepted when the client refused scrim's certificate
for that `host:port` before, or when a TLS probe by scrim finds that scrim does not trust the
server's certificate or that the server asks for a client certificate. Probe findings SHALL be
cached by `host:port` for at most 10 minutes.

#### Scenario: Probe of a cluster API server

- **WHEN** a session's client opens a tunnel to a server whose certificate chains to a CA scrim
  does not trust
- **THEN** the tunnel is decided and relayed, and a second tunnel within 10 minutes does not probe
  again

### Requirement: Session browser trust store

With the namespace view or the home mirror, `scrim run` SHALL show the session its own NSS
database at `~/.pki/nssdb`, created in the session directory with `certutil` and trusting scrim's
CA: mounted only over an existing directory, or linked from the mirror. The user's database SHALL
NOT be written or created. When it cannot be done and a browser MCP server is configured or the
user's database exists, `scrim run` SHALL warn and say why.

#### Scenario: Headless Chromium

- **WHEN** headless Chromium in a session loads an HTTPS page through scrim's forward proxy
- **THEN** it accepts scrim's certificate and the user's `~/.pki/nssdb` is unchanged after the
  session

#### Scenario: No certutil

- **WHEN** `certutil` is not installed and `~/.pki/nssdb` exists
- **THEN** `scrim run` warns that browsers in the session do not trust scrim's CA and names the
  package

### Requirement: Browser MCP servers in a session without a display

In the `scrim` and `proxy-only` networks the display servers SHALL stay masked. When the project's
`.mcp.json` or the user's Claude Code configuration declares an MCP server that drives a browser
(by its name, command or arguments: Playwright, chrome-devtools, Puppeteer) and scrim does not
broker it, `scrim run` SHALL warn before the agent starts that the session has no display and say
to run the server headless or declare it under `mcp.servers` with `display: true`.

#### Scenario: Playwright MCP in .mcp.json

- **WHEN** the project's `.mcp.json` runs `@playwright/mcp` and the session uses the `scrim` network
- **THEN** the pre-start warnings name the server and suggest `--headless` or a brokered server
  with `display: true`
