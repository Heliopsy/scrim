## ADDED Requirements

### Requirement: PreToolUse hook

`scrim install --hooks` SHALL install a PreToolUse hook for every tool (matcher `*`) in Claude Code
and Codex, and a BeforeTool hook in Gemini CLI, with a timeout longer than the hook's own wait. The hook SHALL answer a denied call with
the agent's deny decision and the reason, and SHALL answer an allowed call with nothing, so the
agent's own permission settings still apply; it SHALL NOT answer `allow` or `ask`.

#### Scenario: Without the hook

- **WHEN** Claude Code runs a `git push` that an ask rule matches and the hook is not installed
- **THEN** the push runs and no approval is raised

#### Scenario: Gemini CLI

- **WHEN** Gemini CLI with the BeforeTool hook calls `run_shell_command` with a `git push` a deny
  rule matches
- **THEN** the push does not run and the model gets the rule's reason

#### Scenario: Allowed call

- **WHEN** scrim's rules allow a tool call
- **THEN** the hook writes no answer and the agent applies its own permission settings

### Requirement: PreToolUse hook failure behaviour

When scrim cannot decide a call (not running, configuration not loadable, the call cannot be
redacted), the hook SHALL let the call run with a warning, or deny it when installed with
`--fail-closed`; installed with `--fail-closed` for Claude Code it SHALL also set
`onFailure: "block"`. A call still undecided when the hook's wait ends SHALL be denied.

#### Scenario: scrim not running, default

- **WHEN** the hook cannot reach scrim
- **THEN** the call runs and the user sees that it was not checked

#### Scenario: scrim not running, fail closed

- **WHEN** the hook was installed with `--fail-closed` and cannot reach scrim
- **THEN** the call is denied with the reason

#### Scenario: Approval outlives the hook

- **WHEN** an approval is still pending when the hook's wait ends
- **THEN** the call is denied
