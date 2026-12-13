## ADDED Requirements

### Requirement: Claude Code base URLs pinned

`scrim run` SHALL pass Claude Code a session-only `--settings` file whose `env` repeats scrim's base
URLs, so that a launcher script or the user's own settings cannot replace them. When the command
passes its own `--settings`, `scrim run` SHALL warn that its `env` may send prompts around scrim.

#### Scenario: Launcher replaces the base URL

- **WHEN** a user runs `scrim run --agent claude -- my-launcher` and the launcher exports its own
  `ANTHROPIC_BASE_URL` before it starts `claude "$@"`, or `~/.claude/settings.json` sets one in `env`
- **THEN** Claude Code still sends its requests to scrim's LLM proxy

#### Scenario: Command passes its own settings

- **WHEN** a user runs `scrim run -- claude --settings my-settings.json`
- **THEN** `scrim run` warns that Claude Code may take that file's `env` over scrim's
