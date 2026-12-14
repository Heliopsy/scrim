# scrim documentation

User documentation for scrim. The [project README](../README.md) explains what scrim does and how
to start. The behaviour contract, with every requirement and scenario, is the OpenSpec specs in
[`openspec/specs`](../openspec/specs/), plus the changes in [`openspec/changes`](../openspec/changes/)
that are implemented but not archived yet.

## Design

| Page | Covers |
| --- | --- |
| [features.md](features.md) | Everything scrim does, by area, with the interception modes and how configuration works |
| [security-model.md](security-model.md) | The invariants, what scrim trusts and what it does not protect |
| [comparison.md](comparison.md) | scrim next to OneCLI, Infisical Agent Vault, fnox, veil, tokenizer and the Claude Code sandbox |
| [architecture.md](architecture.md) | Components, the data plane boundary, request, tool, approval and snapshot flows, trust boundaries and deployments, with diagrams |
| [interception.md](interception.md) | The seven ways agent traffic reaches scrim, managed settings as enforcement, CA trust per runtime, choosing and combining methods, verifying |

## Getting started

| Page | Covers |
| --- | --- |
| [getting-started.md](getting-started.md) | A first configuration: redact a store's secrets, inject one toward its API, check what the provider received |
| [install.md](install.md) | Release archives, signature and provenance checks, container images, reproducible builds |
| [running.md](running.md) | `scrim proxy`: the daemon, its listeners and sockets, snapshots, capture mode, shutdown, a systemd unit |
| [kubernetes.md](kubernetes.md) | The Helm chart: central and sidecar modes, Kyverno injection, NetworkPolicy, CA and keys, identity, scaling, monitoring, troubleshooting |
| [helm-values.md](helm-values.md) | Every Helm chart value (generated from values.yaml); the schema is [helm-values.schema.json](helm-values.schema.json) |
| [service.md](service.md) | `scrim install` and `scrim uninstall`: user unit, hardened system unit, Quadlet, upgrade, logs, the VM test |
| [configuration.md](configuration.md) | Config files, `SCRIM_*` environment variables, flags, precedence, profiles, reload and every setting |
| [detection.md](detection.md) | Fallback detectors for secrets no store holds, and importing gitleaks and betterleaks rule files |
| [upgrading.md](upgrading.md) | Upgrading from 1.x to 2.0: what behaves differently, who notices, and the setting that restores the old behaviour |

## Deployment

Worked examples with tested files in [`deploy/examples`](../deploy/examples/), and a table of which
way fits which situation: [deploy/README.md](deploy/README.md).

| Page | Covers |
| --- | --- |
| [deploy/workstation.md](deploy/workstation.md) | Signed binary install, config, CA trust, `scrim run` for Claude Code, Codex, OpenCode and Gemini CLI with provider keys, project `.env` files, SSH, MCP servers and tool rules |
| [deploy/vm.md](deploy/vm.md) | `scrim install`, plain systemd units, cloud-init user data, the Ansible role |
| [deploy/containers.md](deploy/containers.md) | Rootless `podman run`, Quadlet, `podman kube play`, compose |
| [deploy/kubernetes.md](deploy/kubernetes.md) | Raw manifests, Kustomize base with dev, staging and prod overlays |
| [deploy/helm.md](deploy/helm.md) | Helm values for central and sidecar mode, PostgreSQL, injection, NetworkPolicy |
| [deploy/flux.md](deploy/flux.md) | Flux sources, HelmRelease, Kustomizations, image automation, signature checks, staged rollout |
| [deploy/argocd.md](deploy/argocd.md) | Argo CD Applications, ApplicationSet, sync waves, Image Updater |
| [deploy/gitops-secrets.md](deploy/gitops-secrets.md) | Which credential goes where; SOPS with age, External Secrets with OpenBao |
| [deploy/renovate.md](deploy/renovate.md) | Renovate configuration for scrim versions |

## Secrets

| Page | Covers |
| --- | --- |
| [stores/README.md](stores/README.md) | Store adapters, the capability matrix, references, freshness and outages |
| [stores/openbao.md](stores/openbao.md) | OpenBao and Vault-compatible KV v2 |
| [stores/vault.md](stores/vault.md) | HashiCorp Vault: KV v1 and v2, namespaces, dynamic secrets leased per grant |
| [stores/infisical.md](stores/infisical.md) | Infisical |
| [stores/gcp.md](stores/gcp.md) | Google Secret Manager, workload identity |
| [stores/azure.md](stores/azure.md) | Azure Key Vault, workload identity |
| [stores/onepassword.md](stores/onepassword.md) | 1Password through a Connect server |
| [stores/vaultwarden.md](stores/vaultwarden.md) | Vaultwarden and Bitwarden-compatible servers, client-side decryption |
| [stores/aws.md](stores/aws.md) | AWS Secrets Manager and SSM Parameter Store, ambient identity |
| [stores/doppler.md](stores/doppler.md) | Doppler |
| [stores/bws.md](stores/bws.md) | Bitwarden Secrets Manager |
| [stores/kubernetes.md](stores/kubernetes.md) | Kubernetes Secrets, opt-in writes |
| [stores/sops.md](stores/sops.md) | SOPS-encrypted files |
| [stores/keyring.md](stores/keyring.md) | The OS keyring: Secret Service, Keychain |
| [stores/local.md](stores/local.md) | Environment variables and files |
| [plugins.md](plugins.md) | Store and notifier plugins: the contract, configuration, binary checks, failure handling, the Go SDK and examples |
| [catalog.md](catalog.md) | Logical names, host bindings, declared placeholders, profiles and bulk mapping |
| [ca.md](ca.md) | The tool proxy's interception CA: where it lives, rotation, export, per-user trust install and uninstall |

## Agents

| Page | Covers |
| --- | --- |
| [cli-tools.md](cli-tools.md) | Tool profiles: gh, git, kubectl, aws, terraform and other CLIs with placeholder credentials |
| [run.md](run.md) | `scrim run`: what it sets for Claude Code, Codex, OpenCode, Gemini CLI, Goose, Crush, Kilo Code, Aider and other agents, failing closed, signals |
| [frameworks.md](frameworks.md) | LangChain, the Vercel AI SDK, the OpenAI Agents SDK, PydanticAI, CrewAI, Mastra and LiteLLM through scrim: base URL variables and the session header |
| [ssh-agent.md](ssh-agent.md) | scrim's ssh-agent: keys from stores, a policy decision and audit entry per signature, approvals, git over SSH |
| [edge-forwarder.md](edge-forwarder.md) | Agent pods with a central scrim: ssh-agent, database ports and the agent API forwarded over TLS with the pod's token |
| [providers/README.md](providers/README.md) | Cloud provider routes: Bedrock, Claude Platform on AWS, Foundry and Vertex, authenticated by scrim after redaction |
| [agent-tools.md](agent-tools.md) | The MCP server, `scrim secret` commands, the human entry page and the MCP directory listings (official MCP Registry, Glama) |
| [gateways.md](gateways.md) | scrim with LLM gateways and context proxies: the guardrail endpoint for LiteLLM, Portkey and agentgateway, Headroom chained behind scrim, calling `/v1/redact` from a gateway, fail-closed settings |
| [agent-plugins.md](agent-plugins.md) | The Claude Code and Codex plugins and the Gemini CLI extension: install, what they add, how they defer to `scrim install --hooks` and `scrim run` |
| [databases.md](databases.md) | PostgreSQL and MySQL auth proxies and the read-only database tool |
| [exec-broker.md](exec-broker.md) | `secret_exec` and `scrim exec`: allowed commands run as another user with a secret, output redacted |
| [identity.md](identity.md) | How scrim knows which agent is calling (peer credentials, session tokens, Kubernetes service accounts), scrim as identity provider, per-agent store identity by token exchange, and the redaction identity |

## Policy

| Page | Covers |
| --- | --- |
| [policy.md](policy.md) | CEL rules, the variables a rule can see, checking and evaluating rule files |
| [approvals.md](approvals.md) | Approvals, decision links, notifiers, just-in-time grants and break-glass |

## Operations and assurance

| Page | Covers |
| --- | --- |
| [state-and-observability.md](state-and-observability.md) | State backends, the audit log, metrics, traces, health, `scrim status` and `scrim doctor` |
| [monitoring.md](monitoring.md) | Prometheus metrics behind `metrics.enabled`, every metric, alert runbooks, the Grafana dashboard, scrape config and endpoint security |
| [leak-assurance.md](leak-assurance.md) | The leak suite, the bypass matrix, the end-to-end matrix, running it yourself and the results each release publishes |
| [performance.md](performance.md) | The pull request performance gate (work and interleaved time against the base), the latency report each release publishes against the targets, and how to read and reproduce the numbers |
| [troubleshooting.md](troubleshooting.md) | Troubleshooting a 422: what a guard refusal says, and what to do for each reason |
| [limitations.md](limitations.md) | What scrim does not protect against: redaction gaps, implementation limits, identity trade-offs and what the tests do not cover |

Security issues go through [SECURITY.md](../SECURITY.md), not public issues.
