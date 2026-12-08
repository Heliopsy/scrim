## 1. Control plane

- [x] 1.1 `openai-compatible` kind: `upstream` required, `http://` only toward loopback or private addresses, optional `api-key`, other fields refused
- [x] 1.2 Route: OpenAI codec at `/<name>`, no hosts, `no_chain`, bearer auth only with `api-key`
- [x] 1.3 `ProviderRoutes` names each `openai-compatible` route for `scrim run`
- [x] 1.4 Unit tests for validation and the route

## 2. Data plane

- [x] 2.1 `Route.no_chain` in the boundary schema, regenerated code
- [x] 2.2 A `no_chain` route takes no chain, a session's included; tests

## 3. scrim run

- [x] 3.1 OpenCode preset: a provider per `openai-compatible` route, enabled, `-m <name>/<model>` accepted
- [x] 3.2 Unit tests, including the user's provider definition kept by the merge

## 4. Docs

- [x] 4.1 docs/providers/README.md, docs/run.md, `just config-docs`
