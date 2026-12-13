## Context

Tool calls (`tool.call`) share the rule file with secret use. The shipped `policy.default` is deny,
and existing rule files hold op-less rules written for secrets (`!agent.known` deny, an `ask` on
everything an identity does). Evaluated against tool calls, either would deny or hold every Bash,
Read and Edit call as soon as a user installs the hook, which the feature must not do.

## Decisions

### D1: Tool rules are the rules whose condition contains "tool.call"

A rule decides tool calls only when its CEL condition holds the string literal `"tool.call"`, found
statically at compile time. Alternatives considered:

- Any `tool.*` attribute: `tool.name` and `tool.command` already exist for `mcp.tool`, `exec` and
  `database.auth`, so an op-less rule on `tool.name` written for those would start matching tool
  calls. Rejected.
- A separate `tools:` section in the rule file: a second rule language entry point, and a rule could
  no longer combine tool and secret conditions under one name. Rejected as more structure than the
  problem needs.

The literal is what users write anyway (`op == "tool.call"`, `op in [...]`), it is visible in the
rule, and it cannot appear by accident in a 1.x rule, since the operation did not exist. A rule
with `op != "tool.call"` contains the literal but is false for every tool call, so it changes
nothing.

### D2: No matching tool rule means no answer, not a new default setting

When no tool rule matches, the call is allowed with rule `default` and the hook writes nothing, so
the agent's own permissions apply. A `policy.tool-default` setting (default `allow`) was considered.
Its only other useful value, `deny`, would deny every tool the operator did not list, and `ask`
would page a human for every `ls`; both are better written as an explicit tool rule
(`op == "tool.call"` with no other condition), which also names itself in audit. One setting fewer,
and without tool rules nothing changes under every `policy.default`.
