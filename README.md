<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/scrim-dark.svg">
    <img src="scrim.svg" alt="scrim" height="80">
  </picture>
</h1>

<p align="center">
  Keeps secret values away from LLM providers while your AI agents keep working.
</p>

<!-- Badge lines are long; wrapping them helps nobody. -->
<!-- markdownlint-disable MD013 -->
<p align="center">
  <a href="https://github.com/heliopsy/scrim/actions/workflows/ci.yaml"><img src="https://github.com/heliopsy/scrim/actions/workflows/ci.yaml/badge.svg" alt="CI"></a>
  <a href="https://github.com/heliopsy/scrim/actions/workflows/openspec.yaml"><img src="https://github.com/heliopsy/scrim/actions/workflows/openspec.yaml/badge.svg" alt="OpenSpec"></a>
  <a href="https://github.com/heliopsy/scrim/actions/workflows/codeql.yaml"><img src="https://github.com/heliopsy/scrim/actions/workflows/codeql.yaml/badge.svg" alt="CodeQL"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/Heliopsy/scrim"><img src="https://api.scorecard.dev/projects/github.com/Heliopsy/scrim/badge" alt="OpenSSF Scorecard"></a>
  <a href="https://github.com/heliopsy/scrim/releases/latest"><img src="https://img.shields.io/github/v/release/heliopsy/scrim?include_prereleases&sort=semver" alt="Latest release"></a>
  <a href="CONTRIBUTORS.md"><img src="https://img.shields.io/github/contributors/heliopsy/scrim" alt="Contributors"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/security-policy-blue.svg" alt="Security policy"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue.svg" alt="License: AGPL-3.0"></a>
</p>
<!-- markdownlint-enable MD013 -->

scrim sits between your AI coding agent and the model provider. Every secret it knows is replaced
with a placeholder before a request leaves your machine, and the real value goes back in only
where it belongs: in the agent's own commands, or on requests to the API the secret is for. The
agent keeps working; Anthropic, OpenAI or Google never see your passwords and keys.

## Quick start

1. Install scrim: download a release and check its signature as in
   [docs/install.md](docs/install.md); later, `scrim update` installs a new release after checking
   the same signature. On Ubuntu 23.10 and later, also run
   `sudo "$(command -v scrim)" install --apparmor` once
   ([why](docs/install.md#ubuntu-apparmor-and-the-namespace-view)).
2. Go to your project and start your agent through scrim:

<!-- docs-test: skip: needs each agent CLI installed; docs/getting-started.md runs scrim run under test -->

```sh
cd ~/code/my-project
scrim run claude                      # Claude Code
scrim run codex                       # Codex
scrim run opencode                    # OpenCode
scrim run gemini                      # Gemini CLI
scrim run --agent generic -- cmd ...  # anything else
```

That is all. There is no config file to write and nothing in your project to change. scrim finds
the secrets in the project's `.env` and config files and in your shell environment, and says so
when the session starts:

```text
scrim run: 3 secret values in project files are redacted for this session
```

Every value under a secret-looking key is redacted, whatever its length or strength, weak
development passwords such as `postgres` included. Your agent's own settings are not touched, and
if scrim cannot protect the session the agent does not start. `scrim doctor` checks the setup.

## What the agent and the model see

The agent runs `cat .env`, and the file holds `GITHUB_TOKEN=ghp_...`. The model receives:

```text
GITHUB_TOKEN=⟦scrim:github:5f2a9c0d1e7b⟧
```

and answers with a command that uses the placeholder:

<!-- docs-test: skip: an agent's request as scrim sees it, sent to api.github.com -->

```sh
curl -H "Authorization: Bearer ⟦scrim:github:5f2a9c0d1e7b⟧" https://api.github.com/user
```

The command works: scrim puts the real token in because `api.github.com` is where it belongs, and
refuses to send it anywhere else. A placeholder is the same in every session, so the model can
refer to it later. A path or folder name that happens to contain a secret (`eltpostgres` when the
password is `postgres`) is given back to the agent's tools intact.

## How it works

```mermaid
flowchart LR
  agent["Agent<br>Claude Code, Codex,<br>API clients, CLI tools"]

  subgraph scrim["scrim (one binary)"]
    direction TB
    subgraph dp["Data plane (Rust)"]
      red["Redactor"] --> guard["Independent guard"]
      rest["Restorer"]
      tp["Tool proxy"]
    end
    cp["Control plane (Go)<br>policy, grants, audit,<br>MCP server and CLI"]
  end

  stores[("Secret stores<br>OpenBao, Vault, cloud,<br>password managers, files")]
  approvers["Approvers<br>ntfy, webhook,<br>terminal, plugins"]
  provider["LLM provider APIs"]
  toolapis["Tool APIs<br>api.github.com, ..."]

  agent -- "model request" --> red
  guard -- "placeholders only" --> provider
  provider -- "response" --> rest
  rest -- "restored under tool policy" --> agent
  agent -- "HTTPS with placeholders" --> tp
  tp -- "real credential, bound hosts only" --> toolapis
  toolapis -- "response, redacted" --> tp
  agent -. "MCP / CLI: names and references" .-> cp
  stores -- "values, in memory" --> cp
  cp -- "dictionary and policy snapshot" --> dp
  cp -- "ask" --> approvers
  approvers -- "approve or deny" --> cp
  classDef agent fill:#7dd3fc,stroke:#0369a1,stroke-width:1.5px,color:#082f49
  classDef dplane fill:#a5b4fc,stroke:#4338ca,stroke-width:1.5px,color:#1e1b4b
  classDef cplane fill:#d8b4fe,stroke:#7e22ce,stroke-width:1.5px,color:#3b0764
  classDef store fill:#fcd34d,stroke:#b45309,stroke-width:1.5px,color:#451a03
  classDef ext fill:#cbd5e1,stroke:#475569,stroke-width:1.5px,color:#0f172a
  classDef human fill:#86efac,stroke:#15803d,stroke-width:1.5px,color:#052e16
  classDef zone fill:#94a3b81a,stroke:#64748b,stroke-width:1px,stroke-dasharray:4 3
  classDef dpzone fill:#6366f11f,stroke:#6366f1,stroke-width:1.5px
  class agent agent
  class red,guard,rest,tp dplane
  class cp cplane
  class stores store
  class provider,toolapis ext
  class approvers human
  class scrim zone
  class dp dpzone
  linkStyle 6,9,10 stroke:#d97706,stroke-width:2.5px
```

Colours: blue is the agent, indigo the scrim data plane, purple the control plane, amber the secret
stores, green people and notifiers, grey the provider and tool APIs. Amber edges carry real secret values.

Every request to the model passes two independent checks, a redactor and a separate guard, and a
request that cannot be cleaned is refused, never sent as is. [docs/architecture.md](docs/architecture.md)
explains the parts.

## Platforms

| | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Secrets removed from everything sent to the model | yes | yes | yes |
| Programs read the real `.env` and environment, the model never sees the values | yes | yes | yes |
| A value sent through scrim's proxy to a host it is not bound to is asked about | yes | yes | yes |
| Programs that ignore the proxy, other protocols and DNS go through scrim too; `systemd-run --user` and D-Bus do not reach outside the session | yes, with unprivileged user namespaces | no | no |
| Stricter mode: `.env` files shown with placeholders (`run.project-overlay: true`) | yes | no: the files are hidden from the agent | no: it reads the real file |
| Credential files (`~/.ssh`, cloud CLI keys) hidden from the agent | yes | yes | no |

Details per platform: [docs/run.md](docs/run.md) and [docs/install.md](docs/install.md#windows).

## Using your secrets with an API

A value from `.env` goes back in on its own toward the host scrim can tell it belongs to (the
`ACME_API_URL` next to `ACME_API_KEY`, `api.github.com` for `GITHUB_TOKEN`). Everywhere else the
request is refused until you say where it may go. One entry in `~/.config/scrim/config.yaml` covers
every value in a project's `.env`:

```yaml
catalog:
  entries:
    my-project:
      ref: project://.env              # every key in the project's .env
      hosts: ["*.example.com", api.partner.test]   # or ["*"] for every host
```

Restart the session (`scrim run claude` again) to apply it. The value is put in wherever the
placeholder stands: header, query string or body, so uploads and form posts work too. `["*"]` is
convenient for values you would give any service anyway; the host list is what stops a prompt
injection from sending your value to a stranger's server, so keep it short for anything that
matters. [docs/catalog.md](docs/catalog.md) has every option.

## Good to know

- Programs the agent starts read the real `.env` and environment, so `psql` with the password from
  `.env` works. The model never sees the values, and when a program sends one through scrim's proxy
  to a host it is not bound to, scrim asks first: a desktop notification (with Allow and Deny
  buttons for sessions on the scrim network), or from another terminal `scrim approvals watch` or
  `scrim approve --latest [--always]` and `scrim deny --latest`. `scrim run` writes nothing into the
  agent's terminal while it runs ([docs/run.md](docs/run.md#real-values-and-egress)). On Linux
  every connection and DNS query of the session goes through scrim, including programs that ignore
  `HTTPS_PROXY`; a connection scrim cannot read is asked about when it goes to a public address.
  `systemd-run --user` and D-Bus do not reach outside the session, and rootless podman runs inside
  it ([docs/run.md](docs/run.md#the-scrim-network)). On macOS and Windows only traffic through scrim's
  proxy is checked; `run.project-overlay: true` keeps the values out of the session instead.
- scrim protects what is sent to the model, not the agent's local transcript and history files.
- Secrets that are in neither your project files, your environment nor a configured store are
  caught only if a [detector](docs/configuration.md#fallback-detectors) recognises their format.
- Upgrading from 2.x: programs in a session now get the real values, and scrim checks where they
  go. Three settings bring back the 2.x behaviour ([docs/upgrading.md](docs/upgrading.md)).

The full list is in [docs/limitations.md](docs/limitations.md) and the guarantees in
[docs/security-model.md](docs/security-model.md).

## Going further

| You want to | Read |
| --- | --- |
| Use secrets from Vault, OpenBao, 1Password, AWS, Infisical and 12 more stores | [docs/getting-started.md](docs/getting-started.md), [docs/stores](docs/stores/README.md) |
| Let the agent use a database or SSH without holding the password or key | [docs/databases.md](docs/databases.md), [docs/ssh-agent.md](docs/ssh-agent.md) |
| Require a person's approval before a secret is used | [docs/policy.md](docs/policy.md), [docs/approvals.md](docs/approvals.md) |
| Give agents tools to request or create secrets without seeing them | [docs/agent-tools.md](docs/agent-tools.md) |
| Use scrim with an LLM gateway or context proxy (Headroom, Portkey, ContextForge, LiteLLM) | [docs/gateways.md](docs/gateways.md) |
| Add scrim's hooks and tools to Claude Code, Codex or Gemini CLI as a plugin (`/plugin install scrim --marketplace heliopsy/scrim`) | [docs/agent-plugins.md](docs/agent-plugins.md) |
| Run scrim as a service, in containers or on Kubernetes | [docs/deploy](docs/deploy/README.md), [docs/kubernetes.md](docs/kubernetes.md) |
| Check for yourself what the provider received | [docs/getting-started.md](docs/getting-started.md#4-check-what-the-provider-saw), [docs/leak-assurance.md](docs/leak-assurance.md) |
| Understand a refused request (HTTP 422) | [docs/troubleshooting.md](docs/troubleshooting.md) |
| See everything scrim does | [docs/features.md](docs/features.md) |
| Compare scrim with similar tools | [docs/comparison.md](docs/comparison.md) |
| Know the speed cost | [docs/performance.md](docs/performance.md) |

Every page is listed in [docs/README.md](docs/README.md); every setting is in
[docs/configuration.md](docs/configuration.md). [CHANGELOG.md](CHANGELOG.md) lists what each release
added.

## Building from source

You need Go (version in `go.mod`), Rust (version in `dataplane/rust-toolchain.toml`) and
[just](https://github.com/casey/just).

<!-- docs-test: skip: builds scrim from a clone; CI runs just check on every change -->

```sh
just build        # bin/scrim with the data plane embedded
just test         # Rust and Go tests
just check        # everything CI checks
```

## Contributing

Behaviour changes start in [`openspec/`](openspec/): the spec is updated first. Read
[CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md) before writing code. Contributions are
accepted under the [Contributor License Agreement](CLA.md). Never put a real secret in an issue, a
pull request or a test fixture. Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

Everyone who helped is in [CONTRIBUTORS.md](CONTRIBUTORS.md). The [Code of Conduct](CODE_OF_CONDUCT.md)
applies in all project spaces.

## License

[GNU Affero General Public License v3.0](LICENSE).
