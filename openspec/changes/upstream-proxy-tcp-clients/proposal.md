## Why

docs/limitations.md said that not every outbound connection uses the upstream proxy: the
PostgreSQL state backend, Valkey, NATS, the database proxies' connections to their servers and
Kubernetes TokenReview connected directly. On a network that only reaches out through a proxy,
those backends could not be used unless they sat inside the network, and TokenReview was the one
HTTP client that ignored the proxy on purpose.

## What Changes

- `netproxy.Dialer` opens a TCP connection through the upstream proxy as an HTTP `CONNECT`
  tunnel, with the same proxy, no-proxy entries and `Proxy-Authorization` as the HTTP clients,
  and dials directly only where no-proxy names the destination. A refused tunnel fails the dial.
- The PostgreSQL state backend, the Valkey client, the NATS connection and the database proxies
  dial through it. TLS to the server runs inside the tunnel, verified against the server's name.
  PostgreSQL and NATS hand the server's name to the dialler unresolved, so the proxy resolves it
  and no-proxy entries match the configured name.
- Kubernetes TokenReview uses a transport cloned from the default one, so it follows the upstream
  proxy like every other control plane HTTP client.
- The Helm chart, with `upstreamProxy.inClusterDirect`, sets `identity.kubernetes.api-server` to
  `https://kubernetes.default.svc`, which the `.svc` no-proxy entry covers, so TokenReview stays
  direct in a cluster.
- docs/limitations.md keeps only plugins, which make their own connections.

## Impact

- Affected specs: interception (Non-HTTP connections through the upstream proxy, added),
  deployment (Kubernetes API reached directly behind a proxy, added).
- Affected code: internal/netproxy, internal/state/postgres, internal/valkeyconn,
  internal/natsconn, internal/dbproxy, internal/identity/kube, internal/testing/connectproxy,
  deploy/helm/scrim.
- Behaviour change: with an upstream proxy set and no no-proxy entry for them, these connections
  now go through the proxy. A deployment outside the chart that reaches its database, Valkey,
  NATS or API server directly while using a proxy for everything else lists them in
  `network.upstream-proxy.no-proxy` (or `NO_PROXY`).
