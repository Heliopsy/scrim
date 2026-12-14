# Tasks

## 1. LLM proxy

- [x] 1.1 Anthropic `/messages` without the version forwarded at `/v1`; verify:
  `messages_without_api_version_reach_the_provider_at_v1` in `scrim-llm/tests/anthropic.rs`

## 2. Wrapper

- [x] 2.1 `ANTHROPIC_API_URL`, `ANTHROPIC_API_BASE`, `OPENAI_API_BASE` set, `GEMINI_API_BASE` removed; verify:
  `TestBuildSetsSDKBaseURLAliases`, `TestBuildRemovesInheritedGeminiAPIBase`, `TestSDKBaseURLForms` (e2e session)
- [x] 2.2 Presets `goose`, `crush`, `kilo`, `aider`, `zed`; verify: `TestGoosePreset`,
  `TestGooseWarnsAboutUnservedProvider`, `TestCrushPreset`, `TestKiloPreset`, `TestAiderPreset`, `TestZedPresetWarns`,
  `TestPresetSelection`
- [x] 2.3 `ccr` refused; verify: `TestRefusesRouterInFront`

## 3. Docs

- [x] 3.1 docs/run.md sections per preset, chain recipe for claude-code-router, docs/frameworks.md
- [x] 3.2 Live runs against the fake model; verify: `TestGooseSession`, `TestCrushSession`,
  `TestKiloSession`, `TestAiderSession` (e2e session, CI agent job)
