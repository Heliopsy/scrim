## 1. Dialer

- [x] 1.1 `netproxy.Dialer`: CONNECT tunnel with the installed proxy's no-proxy entries and credentials, environment before Install, no direct fallback
- [x] 1.2 Tests with an in-process CONNECT proxy: credentials, TLS verified inside the tunnel, no-proxy, refused tunnel, timeout

## 2. Clients

- [x] 2.1 PostgreSQL state backend (DialFunc, names unresolved), Valkey (TLS inside the tunnel), NATS (custom dialler, no host lookup), database proxies
- [x] 2.2 Kubernetes TokenReview on a transport cloned from the default one
- [x] 2.3 One test per client asserting it dials through the proxy, with TLS for the server's name where the client runs TLS

## 3. Chart and docs

- [x] 3.1 Chart: `api-server: https://kubernetes.default.svc` with inClusterDirect; unit tests and goldens
- [x] 3.2 docs/configuration.md, docs/kubernetes.md, docs/limitations.md, values comments, setting description
