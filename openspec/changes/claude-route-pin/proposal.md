## Why

`scrim run` routes Claude Code through scrim by setting `ANTHROPIC_BASE_URL` in the agent's
environment. A launcher script started under `scrim run` can export its own `ANTHROPIC_BASE_URL`
(for example to a local compression proxy), and an `env` block in the user's
`~/.claude/settings.json` (caveman's installer writes one) replaces the inherited variable when
Claude Code starts. Either one sends prompts around scrim. Each launcher had to check
`SCRIM_SESSION_ID` to avoid it.

## What Changes

- The Claude Code preset writes `<session>/claude-settings.json` with scrim's base URLs
  (`ANTHROPIC_BASE_URL`, and the base URL variable of a served cloud provider mode) as `env`, and
  inserts `--settings=<file>` after the command. Claude Code applies the `env` of `--settings`
  over both the inherited environment and the user's settings files.
- A command that passes its own `--settings` gets a warning, since its `env` may replace scrim's.
- Docs: the launcher section of the workstation guide no longer asks launchers to check
  `SCRIM_SESSION_ID`.

## Impact

- `internal/run/presets.go`, `internal/run/env.go`, tests in `internal/run/env_test.go`.
- `docs/run.md`, `docs/deploy/workstation.md`.
