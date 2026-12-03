## Why

Gemini CLI works under `scrim run` only through the `generic` preset, and mostly not at all. Every
session sets `GOOGLE_GEMINI_BASE_URL`, which makes Gemini CLI pick its `gateway` auth type when its
settings name none, and `gemini -p` refuses that type ("Invalid auth method selected"). With Google
account sign-in selected, Gemini CLI talks to Code Assist (`cloudcode-pa.googleapis.com`) in a
request shape scrim's LLM proxy has no route for, so its model requests would leave as tool traffic
through the forward proxy. Its requests carry no session header, and `scrim mcp` is not registered.

## What Changes

- New `gemini` preset for `scrim run`, selected by the command name `gemini` or `--agent gemini`.
- Gemini CLI has no option or variable for an MCP server and skips system settings files root does
  not own, so the preset gives it a session home (`GEMINI_CLI_HOME=<session>/gemini`): `.gemini`
  there links every entry of the user's `~/.gemini` except `settings.json`, which is the user's
  settings with `security.auth.selectedType` and `enforcedType` set to `gemini-api-key` and
  `mcpServers.scrim` merged over them (`$SCRIM_...` references for the session variables, which
  Gemini CLI resolves when it loads the settings; its MCP environment drops names holding `TOKEN`).
  `~/.env` and `~/.agents` are linked too. The user's files are not changed.
- `GEMINI_CLI_CUSTOM_HEADERS` gets `x-scrim-session`, keeping the user's headers.
- `CODE_ASSIST_ENDPOINT` and `GOOGLE_VERTEX_BASE_URL` point at a path on the LLM base URL that is not
  a route, so Google account sign-in and Vertex AI requests selected by a workspace's settings or a
  project `.env` end at scrim with `404`. `scrim run` warns when the user's settings or environment
  select those modes, and says the session uses the API key.
- `scrim run` creates the session home's links (`Plan.Mirror`) and removes them with the session
  directory; it refuses to start the agent when it cannot create them (Windows without Developer
  Mode).
- No proxy route changes: the `/gemini` route already serves `generateContent`,
  `streamGenerateContent` and `countTokens`, the calls Gemini CLI makes on the Gemini API.
- End to end: `TestGeminiSession` under `scrim run`, with a policy rule that denies provider requests
  not made by the session. CI installs Gemini CLI at a pinned version next to the other agents and
  runs it in the open and proxy-only networks.

## Impact

- Affected specs: interception (Agent presets).
- Affected code: internal/run (gemini.go, env.go, run.go, presets.go, settings.go),
  internal/cli/run.go, test/e2e/session, test/e2e/docs, .github/workflows/ci.yaml, justfile.
- Docs: run.md, agent-tools.md, interception.md, leak-assurance.md, limitations.md, README.md,
  docs/README.md, configuration.md (run.mcp), the CLI reference.
