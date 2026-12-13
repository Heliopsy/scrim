# Tasks

## 1. Policy and decisions

- [x] 1.1 `tool.call` action, `Request.ToolServer` and `Request.ToolInput`, rule view `tool.server`,
  `tool.input.command`, `tool.input.path`; verify: `TestToolCallRules`, `TestDocsExamplesCompile`
- [x] 1.2 Gate: the default never stops a tool call, deny and ask rules do, break-glass refuses
  asks only; verify: `TestToolCallDefaultAllows`, `TestToolCallAskWaitsForApproval`,
  `TestToolCallBreakGlass`
- [x] 1.3 `scrim policy eval --tool-server --tool-input-command --tool-input-path`; no data plane
  result for tool calls, which the data plane never decides
- [x] 1.4 Only tool rules (condition contains `"tool.call"`) decide tool calls; no match allows
  under every default; op-less secret rules never touch them (design.md); verify:
  `TestOnlyToolRulesDecideToolCalls`, `TestToolCallsUntouchedBySecretRules`, `TestNoToolRulesNoAnswer`

## 2. Redaction and the local API

- [x] 2.1 internal/toolcall redacts the call through the data plane before deciding; a call that
  cannot be redacted is not decided; verify: `TestSecretInCommandIsRedactedEverywhere`,
  `TestRedactionFailureDecidesNothing`
- [x] 2.2 `POST /v1/tool-calls` decides unknown callers instead of refusing them, refuses refused
  session tokens, holds asks up to 10 minutes; verify: `TestUnknownCallerIsDecided`,
  `TestToolCallHookRealDataPlane`
- [x] 2.3 Approval view, notification fields and webhook command carry the redacted call; verify:
  `TestSecretInCommandIsRedactedEverywhere`

## 3. Hook and install

- [x] 3.1 `scrim hooks run --event PreToolUse [--fail-closed]`: deny with reason, nothing on allow,
  fail open with a warning or closed; verify: `TestPreToolUse*`, `TestSummarise`
- [x] 3.2 `scrim install --hooks [--fail-closed]` adds PreToolUse (matcher `*`, 660 s, Claude
  `onFailure: "block"` when fail closed); verify: `TestPreToolUseHook`, `TestHooksInstallAndUninstall`
- [x] 3.3 Claude Code end-to-end under `scrim run`: fails without the hook, approve and deny with
  it; verify: `TestClaudeCodeToolApprovals` (Agent CLIs end-to-end job)
- [x] 3.4 Gemini CLI BeforeTool hook in `~/.gemini/settings.json` (only that hook, timeout in
  milliseconds, MCP server from `mcp_context`); verify: `TestGeminiBeforeTool`,
  `TestHooksInstallAndUninstall`, `TestGeminiToolCallDenied`

## 4. Docs

- [x] 4.1 docs/approvals.md "Tool-call approvals", docs/policy.md `tool.call` attributes and
  examples, docs/interception.md hooks, docs/limitations.md, CLI reference (`just cli-docs`)
