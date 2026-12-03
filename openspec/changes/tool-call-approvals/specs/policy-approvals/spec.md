## ADDED Requirements

### Requirement: Agent tool calls are decided by tool rules

scrim SHALL decide an agent's own tool call, sent by its PreToolUse hook before the tool runs, as
the operation `tool.call`, with `tool.name`, `tool.server` (the MCP server of an
`mcp__<server>__<tool>` name), `tool.input.command` (a shell tool's command) and `tool.input.path`
(a file tool's path).

#### Scenario: MCP tool call attributes

- **WHEN** Claude Code calls `mcp__github__create_issue`
- **THEN** rules see `tool.name` `mcp__github__create_issue` and `tool.server` `github`

### Requirement: Only tool rules decide tool calls

A tool call SHALL be evaluated only against tool rules, the rules whose condition contains the
string literal `"tool.call"`. Every other rule, including rules without an `op` test and the
built-in rules, SHALL be skipped for a tool call and SHALL keep its meaning for other operations.
When no tool rule matches, the call SHALL be allowed with rule `default`, whatever `default` and
`policy.default` say, and the hook SHALL give no answer.

#### Scenario: No tool rules

- **WHEN** the hook is installed, `policy.default` is deny and no tool rule exists
- **THEN** every tool call runs, the hook answers nothing, and the decision is audited with rule
  `default`

#### Scenario: Broad secret rule

- **WHEN** an op-less rule denies the agent `claude`, or asks for everything it does
- **THEN** its tool calls are not denied or held, and its secret use still is

#### Scenario: Tool rule for the same agent

- **WHEN** a rule `op == "tool.call" && agent.id == "claude"` asks
- **THEN** that agent's tool calls are held for an approval

### Requirement: Tool rules deny, allow or ask

A deny rule SHALL refuse a tool call, an allow rule SHALL let it run, and an ask rule SHALL hold it
until an approval settles: approved runs, denied or timed out is refused. An approval SHALL release
only the call it was raised for and SHALL create no grant. While break-glass is engaged a call no
rule stops SHALL run and an ask SHALL be refused.

#### Scenario: Break-glass and tool calls

- **WHEN** break-glass is engaged
- **THEN** a tool call no rule matches runs, a deny rule still denies, and an ask rule is refused
  without an approval

#### Scenario: Ask on git push

- **WHEN** an ask rule matches `tool.input.command` of a `git push` and an operator approves the
  approval through the admin API
- **THEN** the call is held until the approval, then runs, and the next push asks again

#### Scenario: Denied call

- **WHEN** a deny rule matches a tool call, or its approval is denied
- **THEN** the agent does not run the tool and the model receives the rule name and reason

#### Scenario: MCP server rule

- **WHEN** a rule tests `tool.server == "billing"` and the agent calls `mcp__billing__refund`
- **THEN** the rule matches

### Requirement: Tool calls are redacted before they are decided

The control plane SHALL pass the tool name, MCP server, command and path of a tool call through the
data plane's redactor and guard before building the policy request, so rules, approvals, audit
entries and notifications hold placeholders and never a known value. A tool call that cannot be
redacted SHALL NOT be decided.

#### Scenario: Secret in a command

- **WHEN** a held tool call's command holds a known value
- **THEN** the approval record, the audit entries and the notification hold its placeholder and not
  the value

#### Scenario: Redaction unavailable

- **WHEN** the data plane cannot redact a tool call
- **THEN** no approval or decision is recorded and the hook applies its failure behaviour

### Requirement: Tool call callers

A tool call SHALL be decided as the `scrim run` session whose token the hook presents; without a
token, as the agent identity the local user is mapped to, or as an unknown caller when the user is
mapped to none. An unknown caller SHALL be decided, not refused. A session token scrim refuses SHALL
deny the call. No route reachable by the agent SHALL decide an approval.

#### Scenario: Unknown caller

- **WHEN** an unmapped local user's hook sends a tool call and a rule denies `!agent.known`
- **THEN** the call is denied by that rule

#### Scenario: Refused session

- **WHEN** the hook presents the token of a session that has ended
- **THEN** the call is denied
