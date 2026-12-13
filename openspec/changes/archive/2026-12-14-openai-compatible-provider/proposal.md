## Why

A self-hosted model server (llama-server, Ollama, vLLM) speaks the OpenAI API at an origin of its
own, usually plain http on loopback or a private address. scrim has no route for one, so OpenCode
under `scrim run` cannot use it: the preset keeps OpenCode to the providers scrim serves, and a
custom OpenAI-compatible provider is switched off. A launcher that writes such a provider to the
file `OPENCODE_CONFIG` names fails with `ProviderModelNotFoundError`.

## What Changes

- New `providers` kind `openai-compatible`: `upstream` is required and may be `http://` only toward
  `localhost` or a loopback, private or link-local address; `api-key` (a store reference, sent as a
  bearer token) is optional; no other credential field, `region` or `resource`.
- The route is served at `/<name>` with OpenAI's wire handling. Without `api-key` the agent's own
  authentication passes through, as on the built-in `/openai` route; with one, scrim sends the key
  and drops the agent's. The route claims no forward-proxy host.
- The route is never chained, not even through a chain a session chose. The data plane gets a
  `Route.no_chain` field for it (a compatible addition to the boundary schema).
- `scrim run`: the endpoints name each `openai-compatible` route, and the OpenCode preset adds an
  OpenCode provider of the same name with `baseURL` on scrim's route and the session header, enables
  it (narrowed by the user's list as before) and accepts `-m <name>/<model>`. The user's provider
  definition (`npm`, `models`, `apiKey`) is kept: OpenCode merges it beneath
  `OPENCODE_CONFIG_CONTENT`.

## Impact

- Affected specs: llm-proxy (Cloud provider routes authenticate themselves, new Self-hosted
  OpenAI-compatible routes), interception (new OpenCode serves self-hosted OpenAI-compatible
  routes).
- Affected code: internal/daemon (providers, snapshot routes), internal/run (endpoints, OpenCode
  preset), proto/scrim/dataplane/v1 and the generated code, dataplane scrim-llm (route, chain
  choice) and scrim-dataplane (snapshot).
- Docs: docs/providers/README.md, docs/run.md, generated configuration reference and schema.
