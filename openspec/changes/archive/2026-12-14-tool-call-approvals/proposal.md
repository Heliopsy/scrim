## Why

scrim's approvals cover secret use only: injection, store writes, generation and ssh signatures. A
user asked for the same flow on the agent's own tool calls: a `git push` to a protected branch, an
`rm -rf`, a `kubectl apply` or an MCP tool of a sensitive server should wait for a human on the phone,
with the timeout, notifiers and audit trail scrim already has. `scrim install --hooks` already puts
scrim's hooks into Claude Code and Codex, but only after a tool runs (PostToolUse) and before a
prompt is sent.

## What Changes

- New operation `tool.call`. A PreToolUse hook (`scrim hooks run --event PreToolUse`), installed by
  `scrim install --hooks` for Claude Code and Codex, and a BeforeTool hook for Gemini CLI, send the tool name, the MCP server of an
  `mcp__<server>__<tool>` tool, a shell tool's command and a file tool's path to the local API
  (`POST /v1/tool-calls`) before the tool runs.
- The control plane redacts those fields through the data plane before it decides, so the policy
  request, the approval, the audit entry and notifications hold placeholders, never a known value.
  A call that cannot be redacted is not decided.
- Rules see `tool.server`, `tool.input.command` and `tool.input.path`. Only tool rules, whose
  condition contains `"tool.call"`, decide tool calls; every other rule, op-less ones included, keeps
  its 1.x meaning and never touches a tool call. No matching tool rule lets the call run under the
  agent's own permissions, whatever `policy.default` says, so the hook without tool rules changes
  nothing (design.md). A deny
  rule refuses the call, an ask rule holds it through the approval engine, an allow rule lets it
  run. Approving releases that one call; no grant is created. Break-glass leaves calls the rules let
  through alone and refuses asks.
- The hook answers in the agent's protocol: `permissionDecision: "deny"` with the reason (Gemini
  CLI: `decision: "deny"`); nothing for an allowed call, so the agent's own permissions still apply.
- `scrim install --hooks` knows Gemini CLI (`~/.gemini/settings.json`) and installs only its
  BeforeTool hook there.
- The caller is the `scrim run` session when the hook has `SCRIM_SESSION_TOKEN`, otherwise the
  local user's mapped agent identity, or an unknown caller (decided, not refused). A refused session
  token denies the call.
- When scrim cannot decide, the call runs with a warning; `scrim install --hooks --fail-closed`
  makes the PreToolUse hook deny instead and, for Claude Code, block when the hook cannot run. A
  call still pending when the hook's wait ends (10 minutes) is denied.
- `scrim policy eval` takes `--tool-server`, `--tool-input-command` and `--tool-input-path`.
- No route the agent can reach decides an approval: tool-call approvals are settled through the
  admin API and decision links only.
- Not covered: OpenCode, which has no command hooks.

## Impact

- Affected specs: policy-approvals, interception.
- Affected code: internal/policy (action, request and rule view), internal/gate (`tool.call`
  decisions), internal/toolcall (new: redaction and decision), internal/localapi (route and
  client), internal/agenthooks (PreToolUse), internal/install and internal/cli (hook install,
  `--fail-closed`, `policy eval` flags), internal/notify, internal/approval (view), internal/daemon
  (wiring).
- Users: `scrim install --hooks` adds a PreToolUse hook; existing installs show as changed in
  `scrim status` until it is run again. Every tool call of a hooked agent is audited as a decision.
  A rule without an `op` condition now also applies to tool calls.
