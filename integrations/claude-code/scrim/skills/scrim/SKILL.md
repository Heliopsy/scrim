---
name: scrim
description: How to work with secrets when scrim protects this session. Use when a task needs an API key, token, password or other credential, when a tool result shows a scrim placeholder, or when scrim refuses a tool call.
---

# Working with scrim

scrim keeps secret values away from the model. You never see a secret value: secrets are named by
references such as `bao://kv/agents/github` and appear in text as placeholders, which scrim swaps for
the real value only where the value is used.

- Use the scrim MCP tools: `secrets_list` to find secrets, `secret_request` for time-limited access
  (poll `approval_status` while it is pending), `secret_gen` to create a password or key,
  `secret_capture` to store a token a command prints without seeing it, `secret_ask_human` when only a
  person has the value, and `secret_exec` to run an allowed command that needs a secret.
- Never ask the user to paste a secret into the chat, and never put a secret value in a tool argument.
- A placeholder in a tool result stands for a value scrim redacted. Use the placeholder as it is; do
  not try to recover the value.
- A tool call refused with a scrim rule's reason was refused by the user's policy: do not retry it in
  another form.
- If the scrim tools are missing or fail, the scrim binary is not installed or not running; tell the
  user to see <https://github.com/heliopsy/scrim/blob/main/docs/agent-plugins.md>.
