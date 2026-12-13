## ADDED Requirements

### Requirement: Brokered MCP servers start outside the session

An MCP server configured under `mcp.servers.<name>` SHALL be started by the daemon, outside the
agent's session, when that session's bridge connects: as scrim's own user (`as: scrim`) or
`exec.user` (`as: exec-user`), never as root. Secret references in `env` and `args` SHALL be
resolved by scrim, and their values SHALL be in the redaction set before the server starts.

#### Scenario: Server that needs a token

- **WHEN** `mcp.servers.tix` has `env: {TIX_TOKEN: {secret: "bao://kv/agents/tix#token"}}` and the
  agent's bridge connects
- **THEN** the server runs outside the session with `TIX_TOKEN` set to the value, and the agent's
  process never holds it

### Requirement: Brokered server environment

A brokered server's environment SHALL be built from nothing but `PATH` (`exec.path`), `HOME`,
`LANG`, the user's name, the configured variables, the display variables of the session's
`scrim run` when `display` is true, and scrim's forward proxy and CA unless `network` is `direct`.

#### Scenario: Nothing inherited

- **WHEN** a brokered server starts
- **THEN** its environment holds no other variable of scrim's or the agent's environment

#### Scenario: Through scrim's proxy

- **WHEN** a server has no `network` setting
- **THEN** its `HTTPS_PROXY` is scrim's forward proxy with the session's credentials and its trust
  variables name a bundle with scrim's CA

### Requirement: Brokered server decisions and audit

Each store secret a brokered server receives SHALL be decided as `op == "exec"` with `tool.name`
`mcp:<name>`, allowed by the configuration unless a rule denies or asks. Each start SHALL be audited
as `mcp.server` with the references, never a value.

#### Scenario: Rule denies a secret

- **WHEN** a rule denies `op == "exec"` for the server's store secret
- **THEN** the server does not start and the bridge reports the denial

### Requirement: Brokered server lifetime

One process SHALL run per session and server. It SHALL be killed with its process group when its
bridge disconnects, when a new bridge for the same server replaces it, when the session ends and
when scrim exits, and its values SHALL leave the redaction set.

#### Scenario: Session ends

- **WHEN** the session that started a server ends
- **THEN** the server's process group is killed and its values leave the redaction set

#### Scenario: Agent restarts its MCP client

- **WHEN** a second bridge for the same server connects in the same session
- **THEN** the first server is stopped and the second bridge gets a new one

### Requirement: MCP bridge starts configured servers only

`scrim mcp bridge <name>` SHALL relay standard input and output to the server over the local agent
API socket, authenticated by the session token. The request SHALL name a configured server and
nothing else: an unconfigured name SHALL be refused, and nothing in the request SHALL change the
server's command, arguments or environment. Callers without a session SHALL be refused.

#### Scenario: Unconfigured server

- **WHEN** a process in the session runs `scrim mcp bridge sh`
- **THEN** the bridge exits with an error saying no such server is configured, and nothing starts

### Requirement: Bridge output is redacted

Every message from a brokered server SHALL pass the data plane's redactor and guard, then the exec
broker's own check for the values the server was started with, before the agent receives it. A
message that cannot be redacted, is too large to redact or still holds a value SHALL be withheld: a
response SHALL become a JSON-RPC error with its id, any other message SHALL be dropped.

#### Scenario: Token in a tool result

- **WHEN** a brokered server's tool result contains the token it was started with
- **THEN** the agent and the model see its placeholder

#### Scenario: Redactor down

- **WHEN** the data plane cannot redact a response
- **THEN** the agent receives a JSON-RPC error for that request id, never the response

### Requirement: Bridge binary content

Binary content from a brokered server (image and audio `data`, resource `blob`) SHALL be checked
decoded and as base64 for the values the server was started with. A part that holds one SHALL be
replaced by a text part saying it was withheld; other parts SHALL pass unchanged.

#### Scenario: Screenshot holding a value

- **WHEN** an image part's bytes contain a value the server was started with
- **THEN** the agent receives a text part saying the image was withheld, and the other parts as sent

### Requirement: Bridge tool lists

A `tools/call` SHALL be refused, without reaching the server, when its tool matches `deny-tools` or
no `allow-tools` glob (default `*`), with a tool error naming the reason. Such tools SHALL be removed
from `tools/list` results. JSON-RPC batches from the agent SHALL be refused.

#### Scenario: Deny list

- **WHEN** `deny-tools: [task_delete]` and the agent calls `task_delete`
- **THEN** the agent receives a tool error naming `deny-tools`, and the server never sees the call

### Requirement: Bridge tool calls are decided by policy

Every other `tools/call` SHALL be decided as `op == "mcp.tool"` with `tool.name` `<server>/<tool>`:
allowed unless a rule denies or asks, and for a tool matching `ask-tools` held for an approval unless
a rule denies it. Other messages SHALL keep flowing while a call waits.

#### Scenario: Ask list

- **WHEN** `ask-tools: [browser_*]` and the agent calls `browser_click`
- **THEN** the call waits for a person's approval and reaches the server only once approved

#### Scenario: Rule denies a tool

- **WHEN** a rule denies `op == "mcp.tool" && tool.name == "tix/task_delete"`
- **THEN** the agent receives a tool error and the server never sees the call

### Requirement: Brokered server environment is not readable from the session

A process in the session's own user namespace or of another user SHALL NOT be able to read a
brokered server's `/proc/<pid>/environ`. A same-user process sharing the server's user namespace
can; `scrim run` SHALL warn when a server runs as the agent's own user and the session shares its
user namespace, and the documentation SHALL say so.

#### Scenario: Namespace view

- **WHEN** scrim runs as the agent's user, the session runs in the namespace view and a process in it
  opens `/proc/<server pid>/environ`
- **THEN** the open fails

#### Scenario: Separate user

- **WHEN** the server runs with `as: exec-user` and a process of the agent's user opens its
  `/proc/<pid>/environ`
- **THEN** the open fails

#### Scenario: Home mirror

- **WHEN** scrim runs as the agent's user and the session uses the home mirror
- **THEN** `scrim run` warns that the session can read the server's environment, naming the server
