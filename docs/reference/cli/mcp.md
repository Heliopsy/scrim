# scrim mcp

<!-- Generated from the command tree by `just cli-docs`. Do not edit. -->

Global flags are listed in [the CLI reference](README.md#global-flags).

## scrim mcp

Serve the agent tools over MCP (stdio).

```text
scrim mcp [flags]
scrim mcp [command]

Serves secrets_list, secret_request, secret_gen, secret_capture, secret_ask_human, approval_status, grants_list,
secret_exec, database_list and database_query over MCP on standard input and output. Each call goes to the local scrim
API with this process's identity: its peer credentials, and SCRIM_SESSION_TOKEN when it runs inside scrim run.

Register it with an agent, for example: claude mcp add scrim -- scrim mcp
```

| Subcommand | Description |
| --- | --- |
| [`scrim mcp bridge`](#scrim-mcp-bridge) | Relay stdio to a brokered MCP server scrim runs outside the session |

Flags:

```text
      --plugin[=true|false]   run as the MCP server of scrim's agent plugin or extension: inside scrim run, which
                              registers its own scrim server, offer no tools (docs/agent-plugins.md)
```

## scrim mcp bridge

Relay stdio to a brokered MCP server scrim runs outside the session.

```text
scrim mcp bridge <name>

Connects standard input and output to the MCP server mcp.servers.<name>, which scrim starts outside the scrim run
session with the secrets, display and network its configuration gives it. Every message from the server is redacted and
every tool call goes through the server's tool lists and scrim's policy. Only configured servers can be started, with
their configured command and arguments.

scrim run registers one bridge per configured server with the agent; it is not meant to be run by hand.
```
