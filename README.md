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
  <a href="https://scorecard.dev/viewer/?uri=github.com/Heliopsy/scrim"><img src="https://api.scorecard.dev/projects/github.com/Heliopsy/scrim/badge" alt="OpenSSF Scorecard"></a>
  <a href="https://github.com/heliopsy/scrim/releases/latest"><img src="https://img.shields.io/github/v/release/heliopsy/scrim?include_prereleases&sort=semver" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue.svg" alt="License: AGPL-3.0"></a>
</p>
<!-- markdownlint-enable MD013 -->

scrim sits between your AI coding agent and the model provider. Every secret it knows is replaced
with a placeholder before a request leaves your machine, and the real value goes back in only
where it belongs: in the agent's own commands, or on requests to the API the secret is for. The
agent keeps working; Anthropic, OpenAI or Google never see your passwords and keys.

## Quick start

1. Install scrim: download a release and check its signature as in
   [docs/install.md](docs/install.md). On Ubuntu 23.10 and later, also run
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
the secrets in the project's `.env` and config files and in your shell environment, and lists them
when the session starts:

```text
scrim run: 3 secret values in project files are redacted for this session
scrim run: eltpostgres/.env: shown with placeholders, read-only
scrim run:   API_KEY (line 1): unbound, injected nowhere
scrim run:   DB_PASSWORD (line 2): unbound, injected nowhere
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

Behind this are two independent checks on every request (a redactor and a separate guard), and a
request that cannot be cleaned is refused, never sent as is. [docs/architecture.md](docs/architecture.md)
explains the parts.

## Platforms

| | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Secrets removed from everything sent to the model | yes | yes | yes |
| Agent reads `.env` files with placeholders in them | yes | no: the files are hidden from the agent | no: it reads the real file, values are still redacted |
| Credential files (`~/.ssh`, cloud CLI keys) hidden from the agent | yes | yes | no |

Details per platform: [docs/run.md](docs/run.md) and [docs/install.md](docs/install.md#windows).

## Good to know

- Programs the agent starts get placeholders too. A tool that logs in itself, such as `psql` with
  the password from `.env`, fails inside the session. Give the agent the database through scrim's
  [database proxy](docs/databases.md), have scrim run the command with the
  [exec broker](docs/exec-broker.md), or run it yourself in your own terminal.
- scrim protects what is sent to the model, not the agent's local transcript and history files.
- Secrets that are in neither your project files, your environment nor a configured store are
  caught only if a [detector](docs/configuration.md#fallback-detectors) recognises their format.

The full list is in [docs/limitations.md](docs/limitations.md) and the guarantees in
[docs/security-model.md](docs/security-model.md).

## Going further

| You want to | Read |
| --- | --- |
| Use secrets from Vault, OpenBao, 1Password, AWS, Infisical and 12 more stores | [docs/getting-started.md](docs/getting-started.md), [docs/stores](docs/stores/README.md) |
| Let the agent use a database or SSH without holding the password or key | [docs/databases.md](docs/databases.md), [docs/ssh-agent.md](docs/ssh-agent.md) |
| Require a person's approval before a secret is used | [docs/policy.md](docs/policy.md), [docs/approvals.md](docs/approvals.md) |
| Give agents tools to request or create secrets without seeing them | [docs/agent-tools.md](docs/agent-tools.md) |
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

## License

[GNU Affero General Public License v3.0](LICENSE).
