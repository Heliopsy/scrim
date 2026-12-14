# scrim with kubernetes-sigs/agent-sandbox

Agent pods made by [agent-sandbox](https://github.com/kubernetes-sigs/agent-sandbox) (v1.0.14,
API `extensions.agents.x-k8s.io/v1beta1`) that send their model and tool traffic through a central
scrim. The sandbox controller needs no extra rights and never sees a credential: scrim keeps the
real values, the agent holds placeholders.

| File | Object | What it does |
| --- | --- | --- |
| `sandboxtemplate.yaml` | SandboxTemplate `scrim-agent` | the pod: `envFrom` the `scrim-agent-env` ConfigMap, the `scrim-ca` mount with `scrim-exec`, the projected identity token, label `scrim.dev/inject: central`; a template NetworkPolicy that allows scrim's ports 9790 and 9791 and DNS only; claim env refused |
| `sandboxwarmpool.yaml` | SandboxWarmPool `scrim-agent` | two pods of the template kept ready |
| `sandboxclaim.yaml` | SandboxClaim `reviewer` | one session, adopted from the pool |
| `kustomization.yaml` | | puts all three in namespace `agents` |

Everything scrim needs is in the template, not the claim: a warm pool starts its pods before a
claim exists, and `envVarsInjectionPolicy: Disallowed` keeps a claim from overriding the base URL
or proxy variables.

## Before you apply it

- The scrim chart installed as release `scrim` in namespace `scrim`, central mode, with `agents`
  in `agents.namespaces` and `kyverno.enabled: false` (or true: the policies then inject the same
  values again). See [docs/kubernetes.md](../../../../docs/kubernetes.md#without-kyverno); the
  chart creates `scrim-agent-env` and `scrim-ca` in `agents`. Another release name changes both
  ConfigMap names and the `app.kubernetes.io/instance` label in the template.
- agent-sandbox v1.0.14 with its extensions (`sandbox.yaml` and `extensions.yaml` from the
  release).
- A CNI that enforces NetworkPolicy. Without it the template's policy and the chart's are ignored
  and the pod can reach the internet directly.
- `ghcr.io/example/agent:1` replaced by your agent image. It needs `/bin/sh` for `scrim-exec`.

```sh
kubectl --context <ctx> apply -k deploy/examples/kubernetes/agent-sandbox
kubectl --context <ctx> -n agents get sandboxclaim reviewer
```

Run work through the launcher, which reads the token and puts it into the proxy variables:

```sh
kubectl --context <ctx> -n agents exec <pod> -- /etc/scrim/trust/scrim-exec claude -p "review the open pull requests"
```

Check that the policy holds: from the pod, a direct connection must fail and one through scrim
must not.

```sh
kubectl --context <ctx> -n agents exec <pod> -- curl -m 5 --noproxy '*' https://api.anthropic.com
kubectl --context <ctx> -n agents exec <pod> -- /etc/scrim/trust/scrim-exec curl -sS -o /dev/null -w '%{http_code}\n' https://api.github.com
```

## Seccomp

The template sets `seccompProfile: RuntimeDefault`. containerd's default profile is derived from
Docker's and refuses the user and mount namespaces `scrim run` uses, so `scrim run` started inside
the sandbox refuses to start, or with `run.allow-degraded` falls back to the home mirror and the open
network (it says so). Central mode is not
affected: the agent pod runs no scrim of its own and needs only the environment, the CA and the
NetworkPolicy.

## Checked in CI

`scripts/deploy-examples/check.sh` runs `kustomize build` on this directory and kubeconform
`-strict` on the result, against JSON schemas generated from agent-sandbox's own CRDs at the
version `scripts/deploy-examples/tools.env` pins (`AGENT_SANDBOX_VERSION`, sha256 of each CRD file).
Nothing is applied to a cluster.
