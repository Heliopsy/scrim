# scrim approvals

<!-- Generated from the command tree by `just cli-docs`. Do not edit. -->

Global flags are listed in [the CLI reference](README.md#global-flags).

## scrim approvals

List and inspect approvals.

```text
scrim approvals [command]
```

| Subcommand | Description |
| --- | --- |
| [`scrim approvals list`](#scrim-approvals-list) | List approvals (pending by default) |
| [`scrim approvals show`](#scrim-approvals-show) | Show one approval |
| [`scrim approvals watch`](#scrim-approvals-watch) | Show new pending approvals as they come and answer them here |

## scrim approvals list

List approvals (pending by default).

```text
scrim approvals list [flags]
```

Flags:

```text
      --agent string        only approvals of this agent
      --json[=true|false]   print JSON
      --status string       pending, approved, denied, expired or all (default "pending")
```

## scrim approvals show

Show one approval.

```text
scrim approvals show <approval-id>
```

## scrim approvals watch

Show new pending approvals as they come and answer them here.

```text
scrim approvals watch [flags]

Shows each new pending approval of your own scrim run sessions and asks for the answer: y allows it once, a allows it
always (egress only), n denies it, s or an empty line skips it. Run it in a terminal of its own, not the agent's. With
--no-prompt, or when its input ends, it only prints the approvals and the commands that decide them. It runs until
interrupted.
```

Flags:

```text
      --all[=true|false]         every pending approval, not only those of your own scrim run sessions
      --interval duration        how often to look for new approvals (default 1s)
      --no-prompt[=true|false]   print the approvals without asking for answers
```
