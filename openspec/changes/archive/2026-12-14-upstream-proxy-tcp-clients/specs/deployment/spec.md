## ADDED Requirements

### Requirement: Kubernetes API reached directly behind a proxy

With `upstreamProxy.url` set to a proxy and `upstreamProxy.inClusterDirect` on, the chart SHALL
have TokenReview call the API server by the name `kubernetes.default.svc`, which the in-cluster
no-proxy entries cover, for central scrim and every sidecar.

#### Scenario: TokenReview in a cluster behind a corporate proxy

- **WHEN** the chart is rendered with `upstreamProxy.url: http://proxy.corp.example:3128` and
  Kubernetes identity
- **THEN** the configuration sets `identity.kubernetes.api-server` to
  `https://kubernetes.default.svc` and TokenReview does not go through the proxy

#### Scenario: In-cluster entries turned off

- **WHEN** `upstreamProxy.inClusterDirect` is false
- **THEN** the chart does not set the API server, and scrim uses `KUBERNETES_SERVICE_HOST` through
  the proxy unless `noProxy` names it
