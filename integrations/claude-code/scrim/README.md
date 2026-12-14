# scrim plugin for Claude Code

[scrim](https://github.com/heliopsy/scrim) keeps secret values out of what coding agents send to
model providers. This plugin adds scrim's hooks and MCP server to Claude Code: tool calls are checked
against scrim's tool rules before they run, tool results and prompts are redacted through scrim's
data plane before they enter the conversation, and the agent gets scrim's secret tools, which work
with references and placeholders and never return a value.

It needs the `scrim` binary on `PATH` and a running scrim (`scrim install --user`). Without the
binary the hooks let every call through and the session starts with a notice saying so.

```text
/plugin marketplace add heliopsy/scrim
/plugin install scrim@scrim
```

The hooks stand down where `scrim install --hooks` installed the same hook, and the redaction hooks
and MCP tools stand down under `scrim run`, so nothing runs twice. Details, Codex and Gemini CLI:
[docs/agent-plugins.md](https://github.com/heliopsy/scrim/blob/main/docs/agent-plugins.md).

Licence: AGPL-3.0-only, as scrim.
