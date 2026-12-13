## ADDED Requirements

### Requirement: OpenCode serves self-hosted OpenAI-compatible routes

For each `openai-compatible` provider route, the OpenCode preset SHALL add an OpenCode provider of
the same name whose base URL is that route on scrim's LLM proxy, with the session header, SHALL
enable it (narrowed by a list the user set, as for the other providers) and SHALL accept a model of
that provider. It SHALL set only the base URL and the header, keeping the user's provider
definition.

#### Scenario: Launcher with a custom provider

- **WHEN** scrim has an `openai-compatible` route `taichi`, and a launcher runs OpenCode under
  `scrim run` with a file named by `OPENCODE_CONFIG` that defines provider `taichi` (npm package,
  models, base URL on the server) and `-m taichi/<model>`
- **THEN** OpenCode starts, keeps the provider's package and models, and sends its requests to
  scrim's `/taichi` route instead of the server

#### Scenario: No route of that name

- **WHEN** scrim has no route named `taichi` and the user runs `scrim run -- opencode run -m taichi/m`
- **THEN** `scrim run` refuses, naming the `openai-compatible` provider to configure
