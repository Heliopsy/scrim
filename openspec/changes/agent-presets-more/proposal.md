## Why

Agents without a preset fall back to `--agent generic`, which sets `ANTHROPIC_BASE_URL`,
`OPENAI_BASE_URL` and `GOOGLE_GEMINI_BASE_URL`. Goose reads `ANTHROPIC_HOST` and friends, Crush the
`*_API_ENDPOINT` variables of its provider catalog, Kilo Code `KILO_CONFIG_CONTENT`, so their model
requests never reach the base-URL listener; Kilo and Crush can also attach to a shared server
started with another environment. Aider loads `.env` files over its environment, so a project can
move its base URLs. Zed takes its model URLs only from its settings. claude-code-router (`ccr`)
starts Claude Code pointed at itself, so it would see and log requests before scrim redacts them.

SDK-based applications have the same gap: LangChain reads `OPENAI_API_BASE` and `ANTHROPIC_API_URL`
and LiteLLM `ANTHROPIC_API_BASE` before the variables scrim sets, and the Vercel AI SDK reads
`ANTHROPIC_BASE_URL` as ending in `/v1`, so under `scrim run` it posts to `/anthropic/messages`,
which scrim forwarded as an unknown path and the provider answered with 404.

## What Changes

- LLM proxy: on an Anthropic route whose upstream is a bare origin, `/messages` and
  `/messages/count_tokens` are handled and forwarded as `/v1/messages` and
  `/v1/messages/count_tokens`. Other routes and host-routed requests are unchanged.
- `scrim run` sets `ANTHROPIC_API_URL`, `ANTHROPIC_API_BASE` and `OPENAI_API_BASE` for every agent,
  replacing inherited values with a warning, and removes an inherited `GEMINI_API_BASE` (LiteLLM's
  Gemini path differs by version, so no value of scrim's works for all).
- New presets: `goose` (host variables, `OPENAI_CUSTOM_HEADERS` with the session header when the key
  is in the environment, `--with-extension` for `scrim mcp`, a warning for an unserved provider),
  `crush` (endpoint variables under both names, `CRUSH_CLIENT_SERVER=false`, a warning for a
  `base_url` in the global `crush.json`), `kilo` (the OpenCode preset's configuration in
  `KILO_CONFIG_CONTENT`, the Kilo Gateway left out, `KILO_NO_DAEMON=1`), `aider` (`--set-env` for
  each base URL, applied after Aider's `.env` files) and `zed` (a warning only).
- `scrim run -- ccr ...` is refused, with the chain recipe in docs/run.md.
- docs/frameworks.md: recipes for LangChain, the Vercel AI SDK, the OpenAI Agents SDK, PydanticAI,
  CrewAI, Mastra and LiteLLM.

## Impact

- `dataplane/crates/scrim-llm` (route path), `internal/run` (environment, presets, refusal),
  `internal/cli` (help text), docs.
- The OpenCode preset is unchanged; the Kilo preset uses a copy of its configuration logic
  parameterised by the agent's names.
