# Features

Everything scrim does, by area. The [README](../README.md) has the short version and the
quick start.

## At a glance

| Area | What scrim does | Notes |
| --- | --- | --- |
| Redaction | Replaces every known secret value in requests to the model with a placeholder, in raw, JSON-escaped, base64, hex and URL-encoded forms | Fails closed: an error refuses the request |
| Independent guard | Scans the exact outgoing bytes again with separate code, decoding more transforms (look-alike Unicode, spelled-out values, split values) | Repairs or refuses |
| Credential injection | Puts the real value back only on HTTPS requests to the hosts a credential is bound to | Any other host is refused and audited |
| Model providers | Anthropic, OpenAI (Chat Completions, Responses), Gemini; Amazon Bedrock, Claude Platform on AWS, Microsoft Foundry, Google Vertex AI; self-hosted OpenAI-compatible servers | Cloud routes are signed by scrim after redaction |
| Secret stores | OpenBao, Vault, Infisical, Doppler, 1Password, Bitwarden, Vaultwarden, AWS, Google and Azure secret managers, Kubernetes, SOPS, keyring, env, files | Plus out-of-process plugins; scrim keeps no secrets of its own |
| Agent sessions | `scrim run -- claude`, `codex`, `opencode` or `gemini`: routing, MCP registration and a session token in one command | Works with launcher scripts |
| Filesystem view | The agent cannot read credential files, scrim's own files or other projects' `.env` files | Linux (mount namespace), macOS (Seatbelt) |
| Project and shell secrets | Values in `.env` files and secret-looking environment variables are redacted from the model and asked about before they leave for an unbound host; programs read the real values | Placeholders instead: `run.project-overlay`, `run.environment-placeholders` |
| Provider keys | The agent's own API key or OAuth token stays in scrim; the agent gets a per-session placeholder | |
| SSH | ssh and git sign through scrim's ssh-agent with your keys or keys from a store; private key files show only their public half | Each signature decided by policy and audited |
| Databases | PostgreSQL and MySQL auth proxies and a read-only query tool | The agent never holds the password |
| Agent tools | MCP server and CLI: list, request, generate, capture and ask a person for secrets | No tool takes or returns a value |
| Policy and approvals | CEL rules (`allow`, `deny`, `ask`), approvals by desktop notification, ntfy, webhook or terminal, time-limited grants, break-glass | Default is deny |
| Tool-call rules | Deny or hold an agent's tool calls for approval | Claude Code, Codex, Gemini CLI hooks |
| Audit | One log of decisions, approvals, grants, writes and injections, exported to OTLP, Loki or Kafka | Metadata only, never values |
| Deployment | Workstation, systemd, Quadlet, containers, Helm chart with sidecar and central modes, transparent nftables or eBPF interception | Linux, macOS, Windows (subset); amd64 and arm64 |
| Assurance | Leak suite, end-to-end matrix, fuzzing and latency budget gate every release; results published with it | Signed releases, SBOMs, SLSA provenance, reproducible Linux builds |

Details for each area follow below.

## Redaction

- Exact matching of known values on the raw request bytes, including their JSON-escaped, base64
  (standard and URL-safe, all three alignments), hex and URL-encoded forms.
- Deterministic placeholders with a versioned key. Placeholders made before a key rotation keep
  resolving.
- An independent guard over the exact outgoing bytes that decodes transforms the redactor does not
  attempt, then repairs or refuses. By default it also reads look-alike Unicode, values spelled out
  as NATO, digit and symbol words, and pieces of a value spread over one request; base85 and
  compressed data are read when `redaction.guard.enable` names them.
- Fail closed: a redaction or guard error refuses the request. There is no unredacted fallback.
- Unknown request fields are redacted by default. Thinking blocks, signatures and encrypted
  reasoning pass byte-identical; a thinking block that holds a value is dropped from an earlier
  turn and refuses the request in the current one ([limitations.md](limitations.md#redaction)).
- Fallback detectors (pattern rules and entropy) for secrets no store knows about.
- Streaming restore that holds back at most one placeholder length per content block.
- Per-tool restore policy with escaping for shell, interpreter strings, SQL, JSON and YAML, and no
  restore where the output would itself become code.
- Anthropic Messages, OpenAI Chat Completions, OpenAI Responses and the Gemini API, streamed and
  not, as built-in routes. Amazon Bedrock (InvokeModel, Converse and Bedrock API keys), Claude
  Platform on AWS, Microsoft Foundry and Google Vertex AI as cloud routes that scrim signs or
  authenticates after redaction ([providers](providers/README.md)).
- Capture mode, which writes each request exactly as it left for the provider.
- Chaining through a context-compression proxy, with redaction first.
- Images, PDFs and other attachments are decoded and scanned, metadata and document text included,
  under `redaction.binary`. A PDF that holds a secret is sent as its extracted text with the secret
  replaced, and any other attachment that holds one is replaced by a note; the request is refused
  only where the API has no text block to put there (text in pixels is not read, see
  [limitations.md](limitations.md#redaction)). Attachments referenced by
  URL are fetched by scrim, scanned and sent inline (`redaction.remote-attachments`).

## Credential injection

- Each credential is bound to hosts. A placeholder sent toward any other host is refused and
  audited.
- An HTTPS tool proxy with its own CA. It substitutes in URLs, headers, cookies, forms, JSON and
  multipart bodies, handles compressed bodies and fixes lengths and digests after substitution.
- Three placeholder kinds: generated ones, declared ones (`SCRIM_GITHUB_TOKEN`) for hand-written
  config files, and reference placeholders (`{{scrim:bao://kv/agents/github#token}}`).
- Tool API responses are redacted before the agent sees them, streamed and compressed ones
  included.
- Response capture rules: a token an API returns is written to a store and the agent gets a
  placeholder.

## Stores

scrim brokers the stores you run and keeps no secrets of its own. Agents never talk to a store
directly, so write-only access, approvals and grants behave the same on every store.

| Store | Kind | read | list | watch | write |
| --- | --- | --- | --- | --- | --- |
| OpenBao, and Vault-compatible KV v2 | `openbao` | yes | yes | yes | yes |
| HashiCorp Vault, KV v1 and v2 (plus dynamic secrets per grant) | `vault` | yes | yes | yes | yes |
| Infisical | `infisical` | yes | yes | yes | yes |
| Doppler | `doppler` | yes | yes | yes | yes |
| 1Password, through Connect | `onepassword` | yes | yes | yes | yes |
| Bitwarden Secrets Manager | `bws` | yes | yes | yes | yes |
| Vaultwarden, and Bitwarden-compatible servers | `vaultwarden` | yes | yes | yes | yes |
| AWS Secrets Manager | `awssm` | yes | yes | yes | yes |
| AWS SSM Parameter Store | `ssm` | yes | yes | yes | yes |
| Google Secret Manager | `gcpsm` | yes | yes | yes | yes, unless read-only |
| Azure Key Vault | `azkv` | yes | yes | yes | yes, unless read-only |
| Kubernetes Secrets | `kubernetes` | yes | yes | yes | opt-in |
| SOPS-encrypted files | `sops` | yes | yes | yes | with `writable: true` |
| OS keyring (Secret Service, Keychain) | `keyring` | yes | yes | no | no |
| Environment variables | `env` | yes | yes | no | no |
| Files (raw, dotenv, JSON) | `file` | yes | yes | yes | no |
| Memory (tests, throwaway runs) | `memory` | yes | yes | yes | yes |
| Anything else, as an out-of-process plugin | `plugin` | (1) | (1) | (1) | (1) |

(1) What the plugin declares. Store and notifier plugins speak a versioned protocol; the public Go
SDK is [`pkg/plugin`](../pkg/plugin) and [plugins.md](plugins.md) has the contract.

scrim generates secrets itself and then writes them, so `secret_gen` works on any writable store.
When a store becomes unreachable, scrim keeps redacting with the last known values and refuses
injection once a value is older than the staleness limit. References, adapter settings and outage
behaviour are in [stores](stores/README.md). The optional
[secret catalog](catalog.md) adds logical names, host bindings, per-environment references
and bulk prefix mapping.

## Agent tools

- An MCP server (`scrim mcp`) and matching CLI commands (`scrim secret ...`), under the same policy
  and audit.
- `secrets_list`, `secret_request`, `secret_gen`, `secret_capture`, `secret_ask_human`,
  `secret_exec`, `database_list`, `database_query`, `approval_status` and `grants_list`. No tool
  takes a value as an argument and no result contains one.
- `secret_ask_human` opens a local entry page where a person types the value. The agent only
  learns whether it was stored.
- `scrim secret put <ref> --stdin` stores a value from a pipe without echoing it.
- Both talk to the local agent API, which the daemon serves (`scrim proxy`, a service from
  `scrim install`, or the daemon `scrim run` starts for its session). Register the MCP server with
  `claude mcp add scrim -- scrim mcp`; [agent-tools.md](agent-tools.md) covers Codex,
  OpenCode and Gemini CLI.
- The caller's identity comes from Unix socket peer credentials, the session token `scrim run`
  mints or a Kubernetes service account token, never from a tool argument. scrim can also issue
  its own identity tokens and log in to a store as each agent by token exchange, so a store's own
  access rules apply per agent ([identity.md](identity.md)).

## Other ways agents use secrets

- An ssh-agent with keys from stores: every signature is a policy decision with an audit entry,
  and the agent never holds the key ([ssh-agent.md](ssh-agent.md)).
- PostgreSQL and MySQL auth proxies and a read-only database tool: the agent connects without a
  password and scrim logs in with the one from the store ([databases.md](databases.md)).
- An exec broker that runs allow-listed commands as another user with a secret in their
  environment and redacts their output ([exec-broker.md](exec-broker.md)).
- An edge forwarder for agent pods that talk to a central scrim: ssh-agent, database ports and the
  agent API over TLS with the pod's token ([edge-forwarder.md](edge-forwarder.md)).

## Agent sessions (`scrim run`)

- One command per agent: `scrim run -- claude`, `codex`, `opencode` or `gemini` points the agent at
  scrim, registers its MCP server and mints a session token for that one process tree
  ([run.md](run.md)).
- A filesystem view: the agent and everything it starts cannot read credential files, scrim's own
  files or other projects' `.env` files (a mount namespace on Linux, a Seatbelt profile on macOS).
- No configuration needed: values in the project's `.env` and other config files are redacted at
  any length, weak ones such as `postgres` included. Programs in the session read the real files;
  with `run.project-overlay: true` (Linux) they are shown with placeholders, read-only.
- A value goes back in on HTTPS requests to the host it is bound to, and the session's own tool
  calls get its project values back, so paths, folder names and the project's commands keep working.
- Stand-ins for what the view hides: git and ssh sign through scrim's ssh-agent with your own keys,
  MCP servers that need a secret or a display run outside the session and are bridged in, and the
  agent's provider key can stay in scrim with a per-session placeholder in its place.
- Tool-call rules: with scrim's hooks installed, a rule can deny an agent's tool call or hold it
  for a person's approval, for Claude Code, Codex and Gemini CLI.

## Policy and approvals

- Rules in [CEL](https://cel.dev) over operation, agent, secret, provider, destination and tool,
  deciding `allow`, `deny` or `ask`. The default is `deny`.
- `ask` notifies through a desktop notification, ntfy (with Approve and Deny buttons), a signed
  webhook, the terminal (`scrim approve`) or a notifier plugin. Decision links are signed and
  single-use, and no answer within the timeout counts as a denial.
- Just-in-time grants with a ttl, a maximum ttl, a scope and a use count, listed and revoked from
  the CLI.
- A break-glass switch, `scrim deny-all on`, that refuses every path at once.
- One audit log of decisions, approvals, grants, store writes and injections, written in the same
  transaction as the change it records (`scrim audit log`). It holds metadata, never values.

## Deployment

- One file per platform: the Go control plane with the Rust data plane embedded and run as a
  separate child process. Linux, macOS and Windows, amd64 and arm64 (Windows runs a subset,
  see [install.md](install.md#windows)).
- Distroless, non-root, multi-arch images: `ghcr.io/heliopsy/scrim` and
  `ghcr.io/heliopsy/scrim-dataplane`.
- Every interception mode in the table below, from `scrim run` for one process to transparent
  nftables or eBPF redirection and Kubernetes injection.
- `scrim install` for a user unit, a hardened system unit or Quadlet; a Helm chart at
  `oci://ghcr.io/heliopsy/charts/scrim` with central and sidecar modes and Kyverno injection.
- State in memory, SQLite or PostgreSQL, with Valkey or NATS events across replicas. Audit to the
  database and to OTLP, Loki or Kafka. Prometheus metrics, OTLP traces and health endpoints, all
  free of secret values.
- `scrim status` reports active protections, stores and every weakened setting. `scrim doctor`
  checks the setup and suggests a fix for each problem.

## Assurance

- `scrim audit run` brings a fake provider, a leak checker written independently of the redactor
  and the guard, a bypass matrix of transforms (case changes, reversal, rot13, hex dumps, spacing,
  truncation and more) and a corpus of realistic agent sessions. You can run it against your own
  setup.
- An end-to-end matrix runs the same gate through every interception mode, store and provider
  route with the real proxy and data plane.
- The leak suite, the end-to-end matrix, fuzzing and the latency budget are release gates. Each
  release publishes their results as signed release files
  ([leak-assurance.md](leak-assurance.md#published-results)).
- Releases are signed with keyless cosign and carry SPDX SBOMs and SLSA build provenance. Linux
  binaries are static and can be rebuilt byte for byte from the tag.

## Interception modes

| Mode | How the agent reaches scrim |
| --- | --- |
| Wrapper | `scrim run -- <agent>` sets everything for one process |
| Base URL | the agent's provider base URL points at scrim |
| Forward proxy | `HTTPS_PROXY` with TLS interception, provider and tool traffic on one listener |
| Transparent (nftables) | redirect per UID or cgroup, direct egress denied (`scrim install --system --transparent`) |
| Managed agent settings | the agent's managed settings pin the endpoint to scrim (`scrim install --managed-settings`) |
| Kubernetes injection | injection by label, with a NetworkPolicy (Helm chart and Kyverno) |
| Transparent (eBPF) | cgroup connect hooks, privileged loader (`scrim install --system --ebpf`, or `scrim ebpf attach`) |
| DNS override | provider hostnames resolve to scrim (`scrim install --system --dns`) |
| Agent hooks | the agent's hooks call scrim; reported as partial protection (`scrim install --hooks`) |

The wrapper, base URL and forward proxy modes rely on the agent using the settings it is given. The
transparent, managed and Kubernetes modes enforce them.

Setup, coverage, gaps and CA trust for each method: [interception.md](interception.md).

## Configuration

Every setting has one dotted key, settable in the config file, as a `SCRIM_*` environment variable
(`approvals.timeout` is `SCRIM_APPROVALS_TIMEOUT`) and, where it makes sense, as a flag. A flag
beats the environment, which beats the config file, the profile and the default. The file is
versioned YAML (`apiVersion: scrim.dev/v1`) with includes and a published
[JSON Schema](../schema/config-v1.json). Secret-valued settings take references (`env:NAME`,
`file:/path`, `cred:NAME` for a systemd credential, or a store reference) instead of literals.

```sh test
scrim config validate           # check files, environment and flags without starting anything
scrim config show --effective   # every setting, its value and where it came from
```

Changes are reloaded without a restart, applied whole or rejected whole. A setting that weakens a
security invariant is named for what it weakens and reported at start-up and in `scrim status`.
[configuration.md](configuration.md) lists every setting.
