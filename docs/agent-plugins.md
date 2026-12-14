# Agent plugins: Claude Code, Codex and Gemini CLI

scrim ships a plugin for Claude Code and Codex and an extension for Gemini CLI. Each one adds scrim's
agent hooks ([interception.md](interception.md#6-hooks-only)) and scrim's MCP server
([agent-tools.md](agent-tools.md)) to the agent, without editing the agent's settings files:

| Agent | Hooks | MCP server | Context |
| --- | --- | --- | --- |
| Claude Code | `PreToolUse`, `PostToolUse`, `UserPromptSubmit` | `scrim mcp --plugin` | a `scrim` skill |
| Codex | `PreToolUse`, `PostToolUse`, `UserPromptSubmit` | `scrim mcp --plugin` | a `scrim` skill |
| Gemini CLI | `BeforeTool` | `scrim mcp --plugin` | `GEMINI.md` |

A plugin is the hooks-only method plus the tools: it checks tool calls against scrim's tool rules
([approvals.md](approvals.md#tool-call-approvals)), redacts tool results and prompts (Claude Code and
Codex), and gives the agent scrim's secret tools. It does not send the model traffic through scrim.
For that, start the agent with `scrim run` ([run.md](run.md)); the plugin can stay installed and
works with it (see [Next to scrim install and scrim run](#next-to-scrim-install-and-scrim-run)).

## Before you install

The plugins hold configuration and a small shell script, not scrim itself. You need:

- the `scrim` binary on `PATH` ([install.md](install.md)), of the release that added `--plugin` to
  `scrim hooks run` and `scrim mcp`, or later;
- a running scrim for the hooks and tools to talk to: the user service (`scrim install --user`), the
  system service, or `scrim proxy`;
- a POSIX `sh` (Linux and macOS; on Windows, Claude Code with Git Bash).

When `scrim` is missing, nothing is blocked: the hooks do nothing and let every call through, the
MCP server fails to start, and the first hook of the session prints a notice that says so and links
here. The same notice names a `scrim` that is too old for the plugin.

## Claude Code

The marketplace is this repository (`.claude-plugin/marketplace.json`), the plugin is
`integrations/claude-code/scrim`. In a Claude Code session:

```text
/plugin marketplace add heliopsy/scrim
/plugin install scrim@scrim
```

From a shell, the same is `claude plugin marketplace add heliopsy/scrim` and
`claude plugin install scrim@scrim`. Claude Code 2.1.275 or later also takes the one-step form
`/plugin install scrim --marketplace heliopsy/scrim`. Claude Code loads hooks when a session
starts, so start a new session after installing. Claude Code names the plugin's MCP tools
`mcp__plugin_scrim_scrim__<tool>`, so a tool rule that singles out scrim's own tools matches
`tool.server == "plugin_scrim_scrim"`.

The hooks are the ones `scrim install --hooks` writes, with two differences: the plugin never sets
`onFailure: "block"`, so a user who installs the plugin without the binary is not locked out of
every prompt, and there is no `--fail-closed`. Use `scrim install --hooks --fail-closed` when a
tool call scrim cannot decide must be denied.

## Codex

Codex reads `.agents/plugins/marketplace.json`, which lists `integrations/codex/scrim`. That file
comes before `.claude-plugin/marketplace.json` in Codex's lookup, so Codex installs its own plugin,
whose hooks run with `--agent codex`, and never the Claude Code one.

```text
codex plugin marketplace add heliopsy/scrim
codex plugin add scrim@scrim
```

The Codex desktop app installs it from its Plugins directory once the marketplace is added. Codex
runs a plugin's hooks only after you review and trust them in `/hooks`; an update that changes the
hook files asks again. `codex exec` runs the trusted hooks too, but prints only each hook's name and
status, not its message, so the notice about a missing `scrim` binary shows in the interactive
Codex only. Codex starts MCP servers with a reduced environment, so the plugin's server
passes through `XDG_RUNTIME_DIR`, `SCRIM_API_SOCKET`, `SCRIM_CONFIG` and `SCRIM_SESSION_ID`, which
`scrim mcp` needs to find scrim's socket.

## Gemini CLI

Gemini CLI installs an extension from a GitHub repository whose root holds `gemini-extension.json`,
and lists in its gallery the repositories that carry the `gemini-cli-extension` topic. The
extension's source is `integrations/gemini-extension` in this repository; it is published from
its own repository, `heliopsy/scrim-gemini`, which holds that directory at its root:

```text
gemini extensions install https://github.com/heliopsy/scrim-gemini
```

To try it from a checkout instead: `gemini extensions link integrations/gemini-extension`.

Gemini CLI gets the tool-call hook (`BeforeTool`) only, as with `scrim install --hooks`: its tool
results and prompts are not redacted by hooks. Run it under `scrim run gemini` for that.

Gemini CLI never passes a variable whose name contains `TOKEN` (or `SECRET`, `KEY`, `AUTH` and a
few more) to an extension's MCP server, and an extension cannot ask for one through its `settings`.
So the extension declares no settings and does not depend on `SCRIM_SESSION_TOKEN`:

- Outside `scrim run`, `scrim mcp` and the hook identify themselves to scrim by their peer
  credentials, as the local user ([identity.md](identity.md)).
- Under `scrim run gemini`, the session's `settings.json` defines its own `scrim` MCP server with the
  token passed by reference, and Gemini CLI uses a `settings.json` server over an extension's server
  of the same name, so the session's server is the one that runs.
- The `BeforeTool` hook gets the token only while Gemini CLI's environment variable redaction is
  off (its default). With it on, a session's tool calls are decided as the local user
  ([interception.md](interception.md#what-the-agents-offer)).

### Publishing the extension

The owner of the `heliopsy` organisation does this once:

1. Create the public repository `heliopsy/scrim-gemini` and add the `gemini-cli-extension` topic.
2. Copy `integrations/gemini-extension/` to its root, add `LICENSE` (AGPL-3.0, as scrim), and tag a
   release whose tag matches `version` in `gemini-extension.json`. Attach no assets, or one generic
   archive with `gemini-extension.json` at its root: Gemini CLI picks a release asset named for the
   platform, then a single asset, then the source archive.
3. Each later scrim release: copy the directory again and tag the same version. release-please keeps
   `version` in `gemini-extension.json` in step with scrim's releases.

The gallery crawls daily; nothing has to be submitted.

## Next to scrim install and scrim run

The plugins run `scrim hooks run --plugin` and `scrim mcp --plugin`. `--plugin` makes each one stand
down where another copy of scrim already does the work, so no call is handled twice:

| Situation | Plugin hooks | Plugin MCP server |
| --- | --- | --- |
| plugin only | run | serves scrim's tools |
| `scrim install --hooks` (or `--project`) also installed | do nothing on every event scrim's installed hook covers | serves scrim's tools |
| under `scrim run` | the tool-call hook runs; `PostToolUse` and `UserPromptSubmit` do nothing, since the session redacts every request | serves no tools: the session registers its own `scrim` server |

A hook finds scrim's installed hooks by reading the files `scrim install --hooks` writes and looking
for a handler whose command ends with `# scrim-hook`: `settings.json` in `$CLAUDE_CONFIG_DIR` or
`~/.claude` and, for the project in `$CLAUDE_PROJECT_DIR`, `.claude/settings.local.json`;
`hooks.json` in `$CODEX_HOME` or `~/.codex`; `.gemini/settings.json` in `$GEMINI_CLI_HOME` or `~`.
A hook knows it runs under `scrim run` from `SCRIM_SESSION_ID`, which `scrim run` sets for the agent.
`scrim run` installs no hooks of its own and decides tool calls only through a hook, so the tool-call
hook keeps running there.

With both a plugin and `scrim install --hooks`, the installed hooks win. Remove one of the two to
keep a single source: `scrim uninstall --hooks`, or uninstall the plugin.

## Checks

`test/agentplugins` checks the plugin files on every pull request, offline: each manifest and
marketplace file parses and has the fields its agent requires, the marketplace entries point at the
plugin directories, each hook command runs `scripts/scrim-hook` with the right agent and an event
scrim handles, the script turns that into a `scrim hooks run` and `scrim mcp` command line that the
real command tree accepts, and a session without `scrim` on `PATH` is not blocked. Claude Code's own
validator runs with `claude plugin validate --strict integrations/claude-code/scrim`.

`TestAgentPlugins` in `test/e2e/session` (the "Agent CLIs end-to-end" CI job, or
`just e2e-session`) installs the three from this checkout into an empty `HOME` and runs real Claude
Code, Codex and Gemini CLI sessions against a fake model and a running scrim. Without `scrim` on
`PATH` the session completes and Claude Code and Gemini CLI show the notice. Outside `scrim run` a
tool rule denies one command, and in Claude Code and Codex the PostToolUse hook redacts the tool
result; Gemini CLI's tool results are redacted only under `scrim run`, by scrim's proxy. Under
`scrim run` the tool rule still applies and the audit log holds no hook redaction. With `scrim install --hooks` as
well, the audit log holds as many tool-call decisions and redactions as with the plugin alone. The
Codex sessions pass `--dangerously-bypass-hook-trust`, since trusting hooks in `/hooks` needs a
terminal.
