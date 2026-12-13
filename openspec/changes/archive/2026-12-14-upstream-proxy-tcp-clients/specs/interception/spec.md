## ADDED Requirements

### Requirement: Non-HTTP connections through the upstream proxy

The control plane's connections to the PostgreSQL state backend, Valkey, NATS, the servers behind
the database proxies and the Kubernetes API (TokenReview) SHALL go through the upstream proxy as
`CONNECT` tunnels with the proxy's credentials, unless the upstream proxy exceptions name the
destination. TLS to the server SHALL run inside the tunnel, and a refused tunnel SHALL fail.

#### Scenario: State backend behind a proxy

- **WHEN** `network.upstream-proxy.url` is `http://proxy.corp:3128` and `state.postgres.dsn` names
  `db.corp.example` with `sslmode=verify-full`
- **THEN** scrim asks the proxy for a tunnel to `db.corp.example:5432` and verifies the server's
  certificate for `db.corp.example` inside it

#### Scenario: In-cluster backend skips the proxy

- **WHEN** `network.upstream-proxy.no-proxy` lists `.svc` and `valkey.addresses` is
  `valkey.scrim.svc:6379`
- **THEN** scrim connects to Valkey directly

#### Scenario: Refused tunnel to NATS

- **WHEN** the upstream proxy answers the `CONNECT` to a NATS server with `407`
- **THEN** the connection fails and scrim does not connect to the server directly
