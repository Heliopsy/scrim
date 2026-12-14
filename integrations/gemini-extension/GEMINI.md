# scrim

scrim keeps secret values away from the model. You never see a secret value: secrets are named by
references such as `bao://kv/agents/github` and appear in text as placeholders, which scrim swaps for
the real value only where the value is used.

- Use the scrim tools: `secrets_list` to find secrets, `secret_request` for time-limited access (poll
  `approval_status` while it is pending), `secret_gen` to create a password or key, `secret_capture` to
  store a token a command prints without seeing it, `secret_ask_human` when only a person has the
  value, and `secret_exec` to run an allowed command that needs a secret.
- Never ask the user to paste a secret into the chat, and never put a secret value in a tool argument.
- A tool call refused with a scrim rule's reason was refused by the user's policy: do not retry it in
  another form.
