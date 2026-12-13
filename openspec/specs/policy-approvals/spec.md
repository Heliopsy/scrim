# policy-approvals Specification

## Purpose
Decides whether each use, request or creation of a secret is allowed, denied or needs a human, runs
the approval flow and just-in-time grants, and records every decision in an audit log without values.

## Requirements

### Requirement: Rules over request attributes

The system SHALL evaluate expression-based rules over the agent identity, secret reference, store,
provider, destination host, method and path, tool or command, and time. Each rule SHALL yield allow,
deny or ask. Rules SHALL be evaluated before anything is forwarded, injected, stored or granted.

#### Scenario: Writes to an API need approval

- **WHEN** a rule says ask for non-GET requests to `api.github.com` using `bao://kv/agents/github`
- **THEN** a GET is injected immediately and a POST waits for approval

#### Scenario: Rule refers to the agent

- **WHEN** a rule allows `bao://kv/prod/*` only for agents in namespace `deploy`
- **THEN** an agent in namespace `agents` is denied

### Requirement: Rule evaluation order and default decision

The system SHALL apply a documented, deterministic order to rules (deny over ask over allow when
several match) and SHALL apply a configurable default decision when no rule matches. The shipped
default SHALL be deny.

#### Scenario: No rule matches

- **WHEN** a request matches no rule and no default is configured
- **THEN** it is denied

#### Scenario: Deny and allow both match

- **WHEN** one rule allows and another denies the same request
- **THEN** the request is denied

### Requirement: Rule errors only tighten decisions

When a rule cannot be evaluated for a request (for example it reads an agent label the agent does
not have), the system SHALL treat a deny or ask rule as matching and an allow rule as not matching,
and SHALL record the error with the decision.

#### Scenario: Allow rule reads a missing label

- **WHEN** the only rule allows agents whose label `team` is `infra` and an agent without a `team`
  label makes a request
- **THEN** the default decision applies and the decision records the rule error

#### Scenario: Deny rule reads a missing label

- **WHEN** a rule denies agents whose label `team` is not `infra` and an agent without a `team`
  label makes a request
- **THEN** the request is denied

### Requirement: Data-plane decisions equal control-plane decisions

The data plane SHALL decide a request locally only when its decision and deciding rule are certain
to equal the control plane's full evaluation, and SHALL send every other request to the control
plane. A rule part the data plane cannot evaluate SHALL cause a control-plane call only when it could
change the outcome. While break-glass deny-all is engaged the data plane SHALL deny without
evaluating rules.

#### Scenario: Time-based rule does not slow unrelated requests

- **WHEN** a deny rule applies only to `store.write` at night and an agent sends an injection that a
  simple allow rule covers
- **THEN** the data plane allows it without calling the control plane

#### Scenario: Time-based rule could decide

- **WHEN** the same night-time deny rule exists and an agent makes a `store.write`
- **THEN** the data plane asks the control plane, which evaluates the time and decides

#### Scenario: Conformance vectors

- **WHEN** the data plane evaluates every vector in `internal/policy/testdata/conformance.json`
- **THEN** each outcome, deciding rule and reason to ask equals the Go reference evaluator's

### Requirement: Provider requests are not stopped by the default

A provider request (`op` `llm.forward`) SHALL be refused only by a deny rule that matches it, or by
an ask rule or a rule the data plane cannot evaluate whose control-plane answer is not an allow. The
default decision SHALL NOT refuse provider requests, and break-glass deny-all SHALL NOT stop them,
since redaction applies to them whatever the rules say.

#### Scenario: Default deny and no forward rule

- **WHEN** the policy default is deny and no rule mentions `llm.forward`
- **THEN** provider requests are redacted and forwarded

#### Scenario: Break-glass during a session

- **WHEN** break-glass deny-all is engaged
- **THEN** provider requests are still redacted and forwarded, and no placeholder is restored or credential injected

#### Scenario: Control plane answers a provider ask

- **WHEN** the data plane asks about a provider request because a residual deny rule could match, and the control plane's full evaluation finds no rule matches
- **THEN** the control plane answers allow, since the default does not refuse provider requests

### Requirement: Asks are bounded

An operation the data plane sends to the control plane SHALL be held at most for the approval
timeout the snapshot carries, and SHALL be denied when no allow answer arrives in time or the
control plane's ask stream is not connected. The snapshot SHALL carry `approvals.timeout`, or the
longest per-rule approval timeout when a rule sets a longer one; each approval SHALL still expire
at its own rule's timeout.

#### Scenario: Rule with a longer approval timeout

- **WHEN** `approvals.timeout` is 2m and an ask rule sets `approval.timeout: 10m`
- **THEN** the snapshot's ask timeout is 10m, and an approval raised by another rule still expires after 2m

#### Scenario: Ask stream down

- **WHEN** the control plane's ask stream is closed and a request needs an ask
- **THEN** the request is denied at once

### Requirement: Rules only restrict restore

Restoring a placeholder into a response (`op` `restore`) SHALL be decided by the tool policy, and a
deny or ask rule that matches, could match or errors on the restore SHALL keep the placeholder. Allow
rules and the default decision SHALL NOT grant a restore the tool policy does not, and an ask SHALL
keep the placeholder rather than hold the response.

#### Scenario: Deny rule on restore

- **WHEN** a rule denies `op == "restore"` for references under `bao://kv/prod/` and a read tool call carries a placeholder of such a value
- **THEN** the tool receives the placeholder unresolved

#### Scenario: Default deny

- **WHEN** the policy default is deny and no rule matches a restore of a display value into a read tool
- **THEN** the value is restored

### Requirement: Restore request attributes

A restore request SHALL carry the tool name, the value's reference, catalog name, store, class and
labels, and the agent identity where the listener knows it. A rule condition on a field the data
plane does not have, including the labels of a value the snapshot carries none for, SHALL keep the
placeholder.

#### Scenario: Rule on an unknown agent

- **WHEN** a rule denies unknown callers and the listener cannot establish the agent's identity for a restore
- **THEN** the placeholder stays

#### Scenario: Rule on a store label

- **WHEN** a rule denies `op == "restore"` for values whose `secret.labels` hold `vaultwarden.collection.Prod`,
  and a model reply carries placeholders of two display values, one in that collection and one not
- **THEN** the data plane restores the value outside the collection and keeps the other's placeholder

#### Scenario: Value without labels

- **WHEN** a rule on `secret.labels` exists and the snapshot carries no labels for a value (an older control plane)
- **THEN** the data plane treats the labels as unknown and keeps the placeholder

### Requirement: Store labels in rules

Every request that names a secret (`store.write`, `secret.gen`, `store.read`, grants, `inject` and
`restore`) SHALL carry the secret's labels as `secret.labels` (secret-stores "Store-native metadata
labels"). A write or generate to an item that does not exist yet SHALL see the labels it would get.
`scrim policy eval` SHALL accept secret labels (`--label key=value`).

#### Scenario: Writes into a collection need approval

- **WHEN** a rule asks for `op in ["store.write", "secret.gen"]` when `"vaultwarden.collection.Prod" in secret.labels`
- **THEN** an agent's write to a Vaultwarden item in collection Prod waits for approval and a write elsewhere does not

#### Scenario: Write to an existing item scrim never loaded

- **WHEN** a rule asks for writes when `"vaultwarden.collection.Prod" in secret.labels`, and an agent overwrites an item in Prod that is in no redaction set
- **THEN** scrim looks the item's labels up in the store without keeping a value and the write waits for approval

#### Scenario: New item in a governed place

- **WHEN** a rule asks for writes whose `secret.labels["store.container"]` is `prod`, and an agent creates `bao://prod/new-token`, which does not exist yet
- **THEN** the write waits for approval

### Requirement: Unknown labels fail closed

When the store cannot answer a label lookup for a secret a request names, the system SHALL treat
`secret.labels` as unknown: a rule whose outcome depends on them SHALL count as erroring (deny and
ask match, allow does not), and the decision's audit entry SHALL name the failure. A lookup that
finds no such secret SHALL label the request as a new item instead.

#### Scenario: Store down during a governed write

- **WHEN** a rule asks for writes into collection Prod and the store fails the label lookup for the target
- **THEN** the write waits for approval and the audit entry records that the labels were unknown

### Requirement: Data plane decides on the same labels

The control plane SHALL send each value's labels that a policy condition reads to the data plane in
the snapshot, so `inject` and `restore` are decided on the labels the control plane would use, and
SHALL evaluate a data plane ask on its own labels for the secret, not on labels the ask carries.
A snapshot whose policy reads no labels SHALL carry none.

#### Scenario: Only the labels rules read

- **WHEN** the only label condition is `"vaultwarden.collection.Prod" in secret.labels`
- **THEN** each value in the snapshot carries at most that one label, and with no label condition none

#### Scenario: Injection governed by an organisation

- **WHEN** a rule denies `inject` of credentials whose `secret.labels["vaultwarden.org"]` is `Acme` toward hosts outside `*.acme.example`
- **THEN** the data plane refuses such an injection without asking the control plane

#### Scenario: Ask carries forged labels

- **WHEN** the data plane asks about an injection and the ask's request carries labels that differ from the control plane's for that secret
- **THEN** the control plane decides on its own labels

### Requirement: Invalid rules fail closed

The system SHALL validate rules when configuration loads. A configuration with an invalid rule SHALL
be rejected; on reload, scrim SHALL keep the previous valid rules and report the error.

#### Scenario: Typo in a rule on reload

- **WHEN** a reloaded configuration contains a rule that does not compile
- **THEN** the previous rules stay in force and the error is logged and exposed in health status

### Requirement: Ask creates a pending approval

The system SHALL turn an ask decision into a pending approval holding the agent identity, reference,
destination or tool, and reason, and SHALL hold the operation until a decision arrives. When the
approval timeout elapses without a decision, the operation SHALL be denied.

#### Scenario: Nobody answers

- **WHEN** an approval is not answered within its timeout
- **THEN** the held operation fails as denied and the approval is marked expired

### Requirement: Notifiers

The system SHALL deliver approval requests through one or more configured notifiers: ntfy with action
buttons, Telegram, Slack, a generic signed webhook using submit-then-poll, the terminal
(`scrim approve` / `scrim deny`) and optionally tix. A notifier failure SHALL NOT approve anything.

#### Scenario: Two notifiers configured

- **WHEN** ntfy and Telegram are both configured
- **THEN** the request appears on both, and the first decision received settles it

#### Scenario: Notifier unreachable

- **WHEN** every configured notifier fails to deliver
- **THEN** the approval stays pending until timeout and is then denied

### Requirement: Notifier plugins

The system SHALL deliver approval requests through notifier plugins configured in `notify.plugins`
under the plugin contract (docs/plugins.md, design D17), with the request summary and decision links
and no value. A plugin failure SHALL fail that delivery with an error naming the plugin and holding
no decision link, and SHALL NOT approve anything.

#### Scenario: Notifier plugin delivers

- **WHEN** a notifier plugin is configured and an approval is raised
- **THEN** the plugin receives the agent, action, reference, rule, reason, expiry and both decision
  links

#### Scenario: Notifier plugin fails

- **WHEN** a notifier plugin exits or does not answer within its timeout
- **THEN** that delivery fails with an error naming the plugin, the other notifiers still deliver,
  and the plugin is started again for the next request

### Requirement: Approval messages contain no values

The system SHALL include in an approval request the agent identity, reference, destination, method,
tool, reason and a request summary, and SHALL NOT include any secret value or unredacted request body.

#### Scenario: Approval for a request with a secret in its body

- **WHEN** an approval is raised for a request whose body contains a secret
- **THEN** the notification shows the placeholder, not the value

### Requirement: Single-use, signed decisions

The system SHALL bind each approve or deny action to one pending approval through a signed,
single-use token with an expiry. A replayed, forged, expired or mismatched token SHALL be rejected.

#### Scenario: Button tapped twice

- **WHEN** an approve button is used a second time
- **THEN** the second use is rejected and changes nothing

#### Scenario: Token for another approval

- **WHEN** a decision token issued for approval A is submitted for approval B
- **THEN** it is rejected

#### Scenario: Opening a link does not decide

- **WHEN** a decision link is opened with GET, for example by a link preview
- **THEN** a confirmation page is shown and the approval stays pending until the page is submitted

#### Scenario: Expired link

- **WHEN** a decision link is used after its approval's timeout
- **THEN** it is rejected and the approval is expired

### Requirement: Generic webhook protocol

The system SHALL offer a webhook notifier that posts a signed approval request to a configured URL and
accepts the decision either in the response or later through a signed callback or poll, within the
approval timeout. The request and response format SHALL be compatible with nono's approval webhook
protocol v1 (submit-then-poll). A decision received through the webhook SHALL settle the approval
through the same single-use token check as any other decision link.

#### Scenario: External approver decides later

- **WHEN** the webhook receiver acknowledges and posts a signed decision a minute later
- **THEN** the pending approval is settled by that decision

#### Scenario: Receiver answers with an error

- **WHEN** the webhook receiver answers a poll with an error status or a redirect
- **THEN** the approval is not settled by it and stays pending until another notifier decides or it
  expires as denied

#### Scenario: Approval service shared with nono

- **WHEN** the webhook URL points at an approval service implementing nono's approval webhook
  protocol v1
- **THEN** it receives the request as an `endpoint` approval with the destination host, method and
  path, and its granted or denied answer settles the approval

### Requirement: Just-in-time grants

The system SHALL create a grant when an approval is approved or a request is allowed with a duration.
A grant SHALL carry the agent identity, reference, scope (destinations, tools), expiry and an optional
use count, and SHALL let matching operations through without a new approval until it ends.

#### Scenario: Grant covers repeated calls

- **WHEN** an agent holds a 30-minute grant for `bao://kv/agents/hetzner` toward `api.hetzner.cloud`
- **THEN** calls within 30 minutes proceed without asking

#### Scenario: Use count exhausted

- **WHEN** a grant with one use has been used
- **THEN** the next matching operation is evaluated as if no grant existed

#### Scenario: Approval for one operation only

- **WHEN** an ask rule with grant scope `once` is approved
- **THEN** the held operation proceeds, no grant is created, and the next matching operation asks
  again

### Requirement: Grant limits and revocation

The system SHALL enforce a configurable maximum grant duration per rule, SHALL let an operator revoke
a grant at once, and SHALL stop honouring an expired or revoked grant on every replica within a
bounded, documented delay. With a shared state backend that delay SHALL be zero: grants are read on
every use, so expiry and revocation take effect on the next request.

#### Scenario: Revoked grant on another replica

- **WHEN** an operator revokes a grant on one replica
- **THEN** requests reaching any other replica stop using it within the documented delay

#### Scenario: Approver asks for too long

- **WHEN** an approver approves with a duration longer than the rule's maximum
- **THEN** the grant is created with the maximum and the result says it was capped

#### Scenario: Grant expires between two requests

- **WHEN** a grant expires after one request and before the next
- **THEN** the next request is evaluated as if no grant existed

### Requirement: Durability of approvals and grants

The system SHALL persist pending approvals and grants in the configured state backend so they survive
a restart. With the memory backend, a restart SHALL drop them, denying held operations rather than
approving them.

#### Scenario: Restart with SQLite

- **WHEN** scrim restarts while a grant is active and the state backend is SQLite
- **THEN** the grant is still honoured until its expiry

#### Scenario: Restart with memory state

- **WHEN** scrim restarts with the memory backend
- **THEN** previous grants are gone and pending operations end as denied

### Requirement: Audit log

The system SHALL record an audit entry for every decision, approval, grant, revocation, store write,
generation, capture and credential injection, holding identity, reference, destination, decision,
outcome and time, and never a value.

#### Scenario: Injection is audited

- **WHEN** a credential is injected toward its bound host
- **THEN** the audit log records the agent, reference, host, method and decision

### Requirement: Querying the audit log

The system SHALL let operators query the audit log by agent, reference, decision, time range and
outcome through the CLI and the admin API, with machine-readable output.

#### Scenario: Last hour of asks for one agent

- **WHEN** an operator queries asks for agent `claude-laptop` in the last hour
- **THEN** only matching entries are returned, newest first

#### Scenario: Paging through a long log

- **WHEN** a query matches more entries than its limit
- **THEN** the result names a cursor, and the same query with that cursor returns the next older entries without repeating any

### Requirement: Audit entry written with its change

An audit entry recorded through the state backend SHALL be written in the same transaction as the
state change it records. A failure between the two writes SHALL leave neither, and a change that
comes without an audit entry SHALL be refused.

#### Scenario: Connection lost before the audit write

- **WHEN** the database connection is lost after a grant is written and before its audit entry is
- **THEN** neither the grant nor the entry exists afterwards and the operation reports an error

### Requirement: Break-glass deny-all

The system SHALL provide a switch, available through the CLI, the admin API and configuration, that
denies every injection, grant and approval at once while redaction continues. Turning it off SHALL
need an explicit operator action.

#### Scenario: Deny-all engaged

- **WHEN** an operator engages deny-all
- **THEN** all pending approvals are denied, grants stop being honoured, and provider redaction keeps
  working

#### Scenario: Restart while engaged

- **WHEN** scrim restarts with a durable state backend while deny-all is engaged
- **THEN** deny-all is still engaged until an operator releases it

#### Scenario: Engaged in configuration

- **WHEN** `policy.deny-all` is set in configuration and an operator runs `scrim deny-all off`
- **THEN** the command is refused and names the setting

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

### Requirement: Egress decisions

The system SHALL decide a watched value toward a host its binding does not name as the operation
`egress` (`secret.*`, `dest.*`, caller), and an unreadable connection to a public address as
`egress.raw` (`dest.host`, `secret.ref` `connection://<host>:<port>`, caller). A deny rule SHALL refuse, an allow rule SHALL let
it through, and with no matching rule the system SHALL ask, whatever `policy.default` says.
Break-glass deny-all SHALL refuse both without asking.

#### Scenario: No rule

- **WHEN** no rule names `egress` and `policy.default` is `allow`
- **THEN** a watched value toward an unbound host is held for an approval

#### Scenario: Allow rule

- **WHEN** a rule `op == "egress" && dest.host == "paste.example"` allows
- **THEN** the request is sent without an approval

#### Scenario: Break-glass

- **WHEN** break-glass deny-all is on
- **THEN** every `egress` and `egress.raw` operation is refused without an approval

### Requirement: Allow once, always or deny

Approving an `egress` or `egress.raw` approval SHALL release the held operation only. Approving it
with "always" SHALL also create a grant for the caller's agent identity with scope `host` and no
expiry or use limit, on `value://<fingerprint>` (an HMAC of the value with the placeholder key) and
the host for `egress`, and on `connection://<host>:<port>` for `egress.raw`. `grants.max-ttl` SHALL
NOT shorten it, and no grant SHALL contain a value.

#### Scenario: Once

- **WHEN** an `egress` approval is approved without "always"
- **THEN** the held request is sent and the next one with the same value and host asks again

#### Scenario: Always across sessions

- **WHEN** an `egress` approval for a value toward `paste.example` is approved with "always"
- **THEN** `scrim grants list` shows a grant on `value://<fingerprint>` toward `paste.example` with no
  expiry
- **AND** a later session of the same agent identity sends the same value there without asking,
  until the grant is revoked

#### Scenario: Rotated value

- **WHEN** the value changes in `.env`
- **THEN** its fingerprint differs and the next request with it toward `paste.example` asks

### Requirement: Desktop notifier

The system SHALL offer a `desktop` notifier that sends each approval as a freedesktop notification
on the daemon's session bus with the actions "Allow once", "Always" and "Deny", and settles the
approval when one is invoked. With `notify.desktop.enabled: auto` (the default) it SHALL be on when
the daemon runs as a user other than root with a notification server on its session bus. A
delivery failure SHALL NOT approve anything.

#### Scenario: No notifier configured

- **WHEN** a user-level daemon with no notifier configured raises an `egress` approval for a session
  with a closed network
- **THEN** a desktop notification shows the reference, the host and the three actions
- **AND** choosing "Deny" refuses the held request

#### Scenario: No session bus

- **WHEN** the daemon runs as a system service
- **THEN** the desktop notifier is off and the approval is delivered to the other notifiers

### Requirement: Desktop actions only where a session cannot press them

The desktop notifier SHALL offer actions only for approvals of a `scrim run` session started with
a closed network, which cannot reach the session bus; every other approval SHALL get the text and
the `scrim approve` commands only. An action SHALL be accepted only from the bus name that owns
`org.freedesktop.Notifications`.

#### Scenario: Session with an open network

- **WHEN** the approval belongs to a session started with `run.network: open`
- **THEN** the notification shows the `scrim approve` commands and no actions

#### Scenario: Another bus client sends the action

- **WHEN** a process on the session bus other than the notification server emits `ActionInvoked`
  for the notification
- **THEN** the approval stays pending

### Requirement: Session approvals listed to the session's root only

The local API SHALL list a session's pending approvals only to that session's root process, the
`scrim run` that started it, which reports them as the `run-quiet-terminal` change's "Session
approvals while the agent owns the terminal" says.

#### Scenario: Agent lists approvals

- **WHEN** a process of the session calls the session approvals endpoint with the session token
- **THEN** it is refused

### Requirement: Always grants apply to later sessions

An "always" answer to an `egress` or `egress.raw` approval SHALL leave a stored grant that covers
the request, and that grant SHALL stay usable for every later session of the same agent identity,
across restarts of scrim, until it is revoked.

#### Scenario: Connection allowed always from a later session

- **WHEN** an `egress.raw` approval for `connection://git.example.org:2222` is approved with
  "always" and the session ends
- **THEN** `scrim grants list` shows an active grant on `connection://git.example.org:2222` that
  never expires
- **AND** a connection to `git.example.org:2222` from a new `scrim run` session of the same user
  goes through without an approval, also after scrim restarts, until `scrim grants revoke` ends the
  grant

### Requirement: Always never degrades to allow once

When an "always" answer cannot leave a grant that covers the request (no known agent identity, no
reference, or a grant the state backend does not keep usable), scrim SHALL refuse the answer with
the reason and leave the approval pending. It SHALL NOT settle the approval as allow-once.

#### Scenario: No grant can be left

- **WHEN** an `egress` approval for a request without a known agent identity is approved with
  "always"
- **THEN** the answer is refused with an error that says no grant can be left and why
- **AND** the approval is still pending, and can be allowed once or denied

### Requirement: Session approvals while the agent owns the terminal

`scrim run` SHALL NOT print an approval raised for its session into the agent's terminal while the
agent runs. The local API SHALL return with a minted session the names of the daemon's notifiers
that show approvals outside a terminal. When those include the desktop notifier, the desktop
notification SHALL be the only prompt.

#### Scenario: Desktop notifier

- **WHEN** a program in a session whose daemon has a desktop notifier triggers an `egress.raw`
  approval while the agent runs
- **THEN** a desktop notification shows it
- **AND** nothing about it is written to the terminal `scrim run` was started from, before, during
  or after the agent's run

### Requirement: Session approvals without a desktop notifier

When the daemon names no desktop notifier, or does not name its notifiers, `scrim run` SHALL print
before the agent starts one line saying that no desktop notification shows approvals and how to
answer them from another terminal, and SHALL list after the agent exits the approvals asked while it
ran.

#### Scenario: No desktop notifier

- **WHEN** the daemon has no desktop notifier and a program in the session triggers an approval
- **THEN** `scrim run` prints before the agent starts how to answer approvals from another terminal
- **AND** nothing is written to the terminal while the agent runs
- **AND** after the agent exits `scrim run` lists the approval's ID and what it was asked for

### Requirement: Terminal notifier writes to the log stream

The terminal notifier SHALL write to the control plane's log stream, which for a daemon `scrim run`
starts in its own process is that daemon's log file, never the agent's terminal.

#### Scenario: Daemon started by scrim run

- **WHEN** `scrim run` starts the daemon in its own process and an approval is raised
- **THEN** the terminal notifier's lines go to `run-daemon.log` and not to the agent's terminal

### Requirement: Identical requests share one approval

Egress requests (`egress`, `egress.raw`) that wait for an approval at the same time and ask the
same question (same agent and session, action, reference, grant reference, destination and rule)
SHALL wait on one pending approval with one notification. A request that joins a pending approval
SHALL NOT count against `ratelimit.approvals`. Allowing the approval once SHALL release every
request waiting on it. Requests of other actions SHALL each get their own approval.

#### Scenario: Parallel connections to one host

- **WHEN** a session opens five connections to `github.com:22` at once and no rule or grant
  allows them
- **THEN** one approval is pending and one notification is sent
- **AND** allowing it once lets all five connections through

#### Scenario: Another port is another approval

- **WHEN** one connection to `github.com:22` and one to `github.com:443` wait at the same time
- **THEN** each has its own approval

### Requirement: An approval nobody waits on is abandoned

When every request waiting on a pending approval has gone away, scrim SHALL mark the approval
expired by `scrim:abandoned`, record an `approval.abandoned` audit entry and withdraw its
notifications, so that a later decision is refused instead of appearing to release something.

#### Scenario: Client gives up

- **WHEN** the only connection waiting on an approval is closed by its client
- **THEN** the approval is no longer pending, its notification is closed
- **AND** `scrim approve <id>` answers that it was already decided

### Requirement: The data plane withdraws asks nobody waits for

The data plane SHALL withdraw an ask (`AskRequest.withdraw`) when the request waiting on it goes
away or its deadline passes, but only to a control plane that said it understands withdrawals
(`HelloRequest.ask_withdraw`). A raw connection waiting for a decision SHALL stop waiting when its
client closes it. The control plane SHALL stop waiting on a withdrawn ask's behalf.

#### Scenario: Older control plane

- **WHEN** the control plane's Hello does not set `ask_withdraw` and a waiting request goes away
- **THEN** the data plane sends no withdrawal

#### Scenario: Raw connection closed while waiting

- **WHEN** a connection to `github.com:22` waits for a decision and its client closes it
- **THEN** the data plane withdraws the ask and records the refusal

### Requirement: Refused approval requests are announced

When `ratelimit.approvals` refuses an agent's request for an approval, scrim SHALL tell the human
through every notifier that can show a notice, naming the limit and how to stop the requests, at
most once every 10 minutes per agent. The default limit SHALL suit interactive use: a burst of 30
and 300 per hour.

#### Scenario: Burst exhausted

- **WHEN** an agent's approval requests exceed `ratelimit.approvals.burst`
- **THEN** the next request is refused without an approval and one desktop notification says that
  the agent's approval requests are being refused by `ratelimit.approvals`
- **AND** further refusals within 10 minutes show nothing more

### Requirement: A settled approval's notification is closed

When an approval leaves pending by any channel (a button, `scrim approve`, a decision link, the
admin API, break-glass, expiry or abandonment), every notifier that can take a request back SHALL
be told, and the desktop notifier SHALL close the notifications it showed for that approval.
Desktop notifications SHALL use normal urgency, not critical.

#### Scenario: Approved from the terminal

- **WHEN** a desktop notification with buttons is showing and the approval is approved with
  `scrim approve`
- **THEN** the notification is closed

### Requirement: A failed button press is shown

When a desktop button press cannot settle its approval, the desktop notifier SHALL show why. When
Always cannot leave a grant, the approval stays pending and the notification SHALL be shown again
with the reason and the buttons that still work (Allow once, Deny). A press on an approval that
expired or was already decided SHALL show a short notice without buttons.

#### Scenario: Always refused

- **WHEN** Always is pressed on an approval for which no lasting grant can be left
- **THEN** a notification with the reason and Allow once and Deny buttons is shown
- **AND** pressing Allow once allows the request

#### Scenario: Pressed too late

- **WHEN** a button is pressed after the approval expired
- **THEN** a notice says the approval expired before the answer arrived

### Requirement: Refusals name the approval and a next step

A request refused after an approval (denied, timed out, abandoned) or by the approvals rate limit
SHALL tell the agent the approval id, if one was created, and one line on what to do next. The
control plane SHALL send both in `AskAnswer.approval_id` and `AskAnswer.hint`; the tool proxy's
403 `egress_denied` body SHALL carry them as `error.approval_id` and `error.hint`. Neither SHALL
contain a value.

#### Scenario: Approval timed out

- **WHEN** a request carrying a session value waits on an approval that times out
- **THEN** the agent gets 403 `egress_denied` whose body names the approval id
- **AND** a hint naming `scrim approvals watch` and `scrim approve --latest`

### Requirement: Approval timeout below agent tool timeouts

`approvals.timeout` SHALL default to 90 seconds, below the two minutes agent shell tools commonly
wait for a command (Claude Code's `BASH_DEFAULT_TIMEOUT_MS`), so that an answer given late still
reaches the waiting command.

#### Scenario: Default

- **WHEN** neither `approvals.timeout` nor a rule's `approval.timeout` is set
- **THEN** an approval expires 90 seconds after it was created

### Requirement: Deciding the latest approval

`scrim approve --latest [--always]` and `scrim deny --latest` SHALL decide the newest pending
approval of the caller's own `scrim run` sessions (sessions bound to the user the admin socket's
peer runs as) and print which approval they decided.

#### Scenario: Latest

- **WHEN** two approvals of the caller's session and a newer one of another user's session are
  pending, and the caller runs `scrim approve --latest`
- **THEN** the newer of the caller's two approvals is approved and named in the output
- **AND** the other user's approval stays pending

### Requirement: Answering approvals from a terminal

`scrim approvals watch` SHALL show each new pending approval of the caller's own sessions and ask
for the answer in its own terminal: allow once, always (egress only), deny or skip. With
`--no-prompt`, or once its input ends, it SHALL only print the approvals and their commands.

#### Scenario: Watch

- **WHEN** `scrim approvals watch` runs in a second terminal and a session asks for an approval
- **THEN** the approval is shown with a prompt, and typing `a` approves it always

### Requirement: Labels of scrim's own references

A reference whose scheme is `connection` or `project` and names no configured store SHALL NOT be a
failed label lookup. A connection SHALL have no labels; a project value SHALL have the labels its
reference gives it, the same ones the snapshot carries for it.

#### Scenario: Raw connection under a label rule

- **WHEN** a deny rule reads `secret.labels` and a session opens a raw connection to `connection://203.0.113.10:22`
- **THEN** the deny rule does not match, no error is logged and the audit entry records no label failure

#### Scenario: Project value egress

- **WHEN** a rule allows `egress` when `secret.labels["store.name"] == "project"` and a project value is seen toward an unbound host
- **THEN** the rule matches and no error is logged

### Requirement: Pending approvals end with a single-process daemon

With a single-process state backend (`sqlite`, `memory`), a starting daemon SHALL expire every
approval still pending from before it started, since the operation waiting on it ended with the
previous process. The expiry SHALL be audited like a deadline expiry, and a later answer to such an
approval SHALL be refused as already decided. With a shared state backend (`postgres`) pending
approvals SHALL stay answerable until their deadline, because another replica may hold the request.

#### Scenario: Pending approvals do not outlive a single-process restart

- **WHEN** the scrim daemon restarts on the SQLite backend while an approval is pending
- **THEN** the new daemon marks that approval expired when it starts, and the audit log records
  `approval.expired` for it with `cause=restart`
- **AND** an approval the new daemon creates stays pending
- **AND** approving the expired approval afterwards is refused as already decided

#### Scenario: Restart with a shared backend

- **WHEN** a scrim replica restarts on the PostgreSQL backend while an approval is pending
- **THEN** the approval is still pending after the restart and can be approved or denied until its
  deadline
