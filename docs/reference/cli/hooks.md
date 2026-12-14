# scrim hooks

<!-- Generated from the command tree by `just cli-docs`. Do not edit. -->

Global flags are listed in [the CLI reference](README.md#global-flags).

## scrim hooks

Agent hooks that decide tool calls, redact tool results and check prompts (installed by scrim install --hooks).

```text
scrim hooks [command]

Before each tool call the hook has scrim's rules decide the call (docs/approvals.md, tool-call approvals). After it, and
before each prompt, hooks-only interception, the weakest method: scrim sees tool results and prompts, never the model
traffic, and nothing restores placeholders. Install with `scrim install --hooks`, remove with `scrim uninstall --hooks`;
docs/interception.md (method 6).
```

| Subcommand | Description |
| --- | --- |
| [`scrim hooks run`](#scrim-hooks-run) | Handle one hook call: the agent's hook JSON on standard input, the answer on standard output |

## scrim hooks run

Handle one hook call: the agent's hook JSON on standard input, the answer on standard output.

```text
scrim hooks run --agent claude|codex|gemini --event PreToolUse|BeforeTool|PostToolUse|UserPromptSubmit [flags]

PreToolUse (Claude Code, Codex) and BeforeTool (Gemini CLI) send the tool name, MCP server, shell command and file path
to scrim's local API, which redacts them and decides the call with the policy rules (op tool.call), waiting for an
approval when a rule asks. A denied call is blocked with the reason; an allowed one gets no answer, so the agent's own
permissions still apply. When scrim cannot decide, the call goes ahead with a warning, or is denied with --fail-closed.
PostToolUse sends the tool result and UserPromptSubmit the prompt through the data plane's redactor and guard. Claude
Code gets the redacted tool result in place of the original; Codex gets the result blocked, with the redacted result as
the reason. A prompt holding a known value is blocked. When scrim cannot redact, the tool result is withheld and the
prompt blocked. Input that is not hook JSON exits 2.
```

Flags:

```text
      --agent string               the agent running the hook: claude, codex or gemini
      --event string               the hook event: PreToolUse, PostToolUse or UserPromptSubmit (Claude Code,
                                   Codex); BeforeTool (Gemini CLI)
      --fail-closed[=true|false]   PreToolUse and BeforeTool: deny a tool call scrim cannot decide (not running,
                                   cannot redact) instead of letting it run with a warning
      --plugin[=true|false]        run as the hook of scrim's agent plugin or extension: do nothing when scrim
                                   install --hooks installed scrim's own hook for the same agent and event, and
                                   for PostToolUse and UserPromptSubmit inside scrim run, which redacts on its own
                                   (docs/agent-plugins.md)
```
