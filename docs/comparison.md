# How scrim compares

Each project as its own documentation described it on 8 December 2026 (fnox on 14 December 2026).
✓ means documented, ◐ means partly (the cell says how), ✗ means the documentation rules it out, and –
means it is not documented, which is not proof that it is missing.

| | scrim | [OneCLI](https://github.com/onecli/onecli) | [Infisical Agent Vault](https://infisical.com/docs/documentation/platform/agent-vault/overview) | [fnox](https://github.com/jdx/fnox) | [veil](https://github.com/lemonadesaltbagel/veil) | [tokenizer](https://github.com/superfly/tokenizer) | [Claude Code sandbox](https://code.claude.com/docs/en/sandboxing) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Redacts secrets from requests to the model | ✓ | – | – | ✗ bodies never rewritten | ✓ secrets and personal data | ✗ | – |
| Encoded forms and a second, independent check | ✓ | – | – | – | ✓ | – | – |
| Restores values into tool calls, per tool | ✓ | – | – | – | ✓ | – | – |
| Injects credentials at a proxy | ✓ | ✓ | ✓ | ✓ secrets or short-lived leases, echoed values redacted from responses | ◐ cloud model calls only | ✓ | ✓ experimental TLS termination |
| Credentials bound to destination hosts | ✓ | ✓ | ✓ | ✓ | – | ✓ | ✓ |
| Uses your existing secret stores | ✓ 17 kinds and plugins | ◐ own vault, Bitwarden, 1Password | ✗ Infisical only | ✓ many | ◐ own vault and five references | ✗ client-sealed | ✗ local env and files |
| Agent tools that never return a value | ✓ MCP and CLI | ◐ CLI | ◐ CLI | ◐ MCP `exec` redacts output; the default `get_secret` returns the value outside `fnox proxy run` | ◐ read-only database MCP | – | ✗ |
| Policy with human approval per use | ✓ | ✓ | ◐ hooks | ◐ static rules | ◐ restore policy | ◐ host rules | ◐ network prompts |
| Audit log without values | ✓ | ✓ | ✓ | ✓ | ◐ request capture | – | – |
| Hides credential files from the agent | ✓ Linux, macOS | ✗ | – | ✓ in its sandbox | ✗ | – | ✓ shell commands only |
| SSH without the agent holding keys | ✓ per-signature policy | – | ◐ proxy logs in | – | ✗ | – | ✗ |
| Databases without the password | ✓ auth proxy and query tool | – | ✓ | – | ◐ read-only queries | – | ✗ |
| Runs on | workstation, server, Kubernetes | cloud, Docker, Kubernetes | cloud or self-hosted | workstation, CI | workstation, CI | server | workstation |
| License | AGPL-3.0 | Apache-2.0 | MIT outside `ee/` | MIT | Apache-2.0 | Apache-2.0 | runtime Apache-2.0 |

scrim does both halves, redaction toward the model and injection at the network edge, with one
policy and audit path across stores and agents. veil is the closest on redaction, and its per-tool
restore policy is where scrim's restore policy for display values comes from. OneCLI, Infisical
Agent Vault, fnox and tokenizer inject credentials but leave whatever the agent reads on its way to
the model. [LiteLLM](https://docs.litellm.ai/docs/proxy/guardrails/secret_detection) has a
secret-redaction guardrail in its enterprise tier, for any LLM traffic rather than coding agents.
