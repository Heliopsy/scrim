## 1. scrim run

- [x] 1.1 Claude preset writes `claude-settings.json` with scrim's base URLs and inserts `--settings=<file>`
- [x] 1.2 Warning when the command brings its own `--settings`
- [x] 1.3 Unit tests: the pinned file for the Anthropic API and each served cloud mode, the warning
- [x] 1.4 Checked against Claude Code 2.1.339: `--settings` env wins over an exported `ANTHROPIC_BASE_URL` and over `~/.claude/settings.json` env

## 2. Docs

- [x] 2.1 `docs/run.md` Claude Code table and print-env example, `docs/deploy/workstation.md` launchers
