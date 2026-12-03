## 1. scrim run

- [x] 1.1 `gemini` preset: session home under `GEMINI_CLI_HOME` linking the user's `~/.gemini`, `~/.env` and `~/.agents`, with a merged `settings.json`
- [x] 1.2 Gemini API key auth type selected and enforced; `scrim mcp` registered with `$SCRIM_...` references; `mcp.allowed` and `mcp.excluded` adjusted
- [x] 1.3 Session header through `GEMINI_CLI_CUSTOM_HEADERS`, inherited headers kept
- [x] 1.4 Code Assist and Vertex AI endpoints pointed at an unserved path; warning when the user selects those modes
- [x] 1.5 Refuse settings that cannot be parsed
- [x] 1.6 Unit tests for the plan, the merge, the warning and the refusal; `TestRunGeminiHome` for the links and the cleanup

## 2. End to end and CI

- [x] 2.1 `TestGeminiSession` under `scrim run`, unidentified provider requests denied by policy, user settings unchanged
- [x] 2.2 e2e-agents job: Gemini CLI pinned, session in the open and proxy-only networks
- [x] 2.3 Docs command test: `gemini` stub

## 3. Docs

- [x] 3.1 run.md (Gemini CLI preset, tests, limitations), agent-tools.md, interception.md, leak-assurance.md, limitations.md, README.md, configuration.md, CLI reference
