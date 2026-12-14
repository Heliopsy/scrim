# Kubernetes

scrim runs in Kubernetes from the Helm chart in [`deploy/helm/scrim`](../deploy/helm/scrim). Agent
pods are configured to use it by a label, without changing their images, and NetworkPolicies keep
them from reaching model providers or tool APIs except through scrim. This is interception method 5
([interception.md](interception.md#5-kubernetes-transparent)).

Spec: `openspec/specs/deployment` (Helm chart, network policy, agent pod injection)
and `specs/interception` (Kubernetes injection), design D8, D9 and D11.

## Two modes

| | Central | Sidecar |
| --- | --- | --- |
| What runs | a Deployment of `scrim proxy` behind a Service | a full `scrim proxy` inside each agent pod, on loopback |
| Agent pod label | `scrim.dev/inject: central` | `scrim.dev/inject: sidecar` |
| Agents reach scrim at | `http://<fullname>.<namespace>.svc:9790` and `:9791` | `http://127.0.0.1:9790` and `:9791` |
| Secret values live in | the scrim pods only | every agent pod's scrim container |
| Store login and CA key | scrim's service account (or credentials in scrim's namespace) | the agent pod's service account (or credentials copied into every agent namespace); the CA key copied into every agent namespace |
| State and events | memory and local (one replica) or PostgreSQL (several) | memory and local, per pod |
| Approvals and grants | shared across replicas with PostgreSQL | per pod; lost when the pod goes |
| What keeps the agent from going around scrim | NetworkPolicy: the pod reaches scrim and DNS only | the egress guard (nftables in the pod) plus NetworkPolicy |
| Needs | a CNI that enforces NetworkPolicy | the same, and `NET_ADMIN` for the guard's init container |

`<fullname>` in object names on this page is the release name followed by `-scrim`, or the release
name alone when it already contains `scrim` (`fullnameOverride` replaces both). The release `scrim`
installed below names its objects `scrim`, `scrim-proxy`, `scrim-issuer` and so on.

Central is the default and the one to start with. The value dictionary, the CA key and the store
credentials stay in one place, the agent pods hold nothing secret, and NetworkPolicy alone enforces
the path. Sidecar mode suits clusters that do not want a shared service in the request path, or
agent pods that must keep working when the central scrim is unreachable, at the cost of spreading
values and credentials over every agent pod.

### Why the sidecar is a full `scrim proxy`

Design D11 publishes the data plane on its own (`ghcr.io/heliopsy/scrim-dataplane`) for sidecars
that need it without a control plane per pod. That needs a network transport between a sidecar
data plane and a remote control plane: the data plane inherits its one socket from the control
plane that starts it, and no remote transport, authentication or snapshot delivery over the network
is specified. Until it is, the sidecar runs the release `scrim` image, so the pod has its own
control plane and data plane over the inherited socket exactly as on a laptop. The cost is a second
process and the stores' credentials in every agent namespace; nothing new is trusted over the
network.

### Why the sidecar needs the egress guard

A NetworkPolicy applies to the whole pod. The in-pod scrim has to reach providers, stores and tool
hosts, so the pod's policy must allow them, and then the agent container can reach them too: every
container of a pod shares one network namespace. The egress guard is an init container that installs
an nftables table in that namespace: loopback, replies and DNS pass, and new outbound connections
pass only from UID 65532, the user the scrim container runs as. Everything else is rejected. The
agent's own containers must therefore not run as UID 65532 and must not have `NET_ADMIN` (they
could flush the table). The guard's image is yours to choose (`sidecar.egressGuard.image`, any image
with `sh` and `nft`); the chart refuses sidecar mode without one unless you turn the guard off and
accept that agents can bypass scrim toward whatever the pod's policy allows.

The guard's container runs as root with only `NET_ADMIN` and exits before the agent starts. Pod
Security Admission `baseline` and `restricted` refuse `NET_ADMIN`, so agent namespaces in sidecar
mode need `privileged`, or an exemption for that init container.

## Install

From the registry (each release from the first one with the chart), verifying the keyless
signature first:

```sh
cosign verify ghcr.io/heliopsy/charts/scrim:<version> \
  --certificate-identity-regexp '^https://github\.com/Heliopsy/scrim/\.github/workflows/release\.yaml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
helm --kube-context <ctx> install scrim oci://ghcr.io/heliopsy/charts/scrim --version <version> \
  -n scrim --create-namespace -f values.yaml
helm --kube-context <ctx> test scrim -n scrim
```

The SBOM (`cosign verify-attestation --type spdxjson`) and the SLSA provenance (`gh attestation
verify oci://ghcr.io/heliopsy/charts/scrim@<digest> --repo Heliopsy/scrim`) are attached to the
same digest. With Flux, start from `deploy/helm/scrim/examples/flux`: an OCIRepository that
verifies the signature by its workflow identity, and a HelmRelease. Every value is described in
[helm-values.md](helm-values.md).

Requirements: Kubernetes 1.29 or later, a CNI that enforces NetworkPolicy (Calico, Cilium, Antrea,
kube-network-policies; kindnet only from kind 0.24 on, plain flannel never), Kyverno 1.17 or
later for injection by label ([Kyverno versions](#kyverno-versions)), and PostgreSQL for more than
one replica. From a checkout instead of the registry:

```sh
kubectl --context <ctx> create namespace scrim
helm --kube-context <ctx> install scrim deploy/helm/scrim -n scrim -f values.yaml
```

A minimal `values.yaml` for central mode with OpenBao (scrim logs in with its own service account,
so no store credential exists in the cluster), two agent namespaces, Kyverno and NetworkPolicy:

```yaml
storeAuth:
  serviceAccountToken: {enabled: true, audience: openbao}
config:
  stores:
    bao:
      kind: openbao
      address: https://bao.example.com:8200
      auth:
        method: kubernetes
        kubernetes: {role: scrim, token-file: /var/run/secrets/scrim/store-token}
      redact: ["bao://kv/agents/*"]
  catalog:
    entries:
      github:
        ref: bao://kv/agents/github#token
        hosts: [api.github.com]
        placeholder: SCRIM_GITHUB_TOKEN
        inject: ["header:Authorization"]
agents:
  namespaces: [agents, ci]
kyverno:
  enabled: true
networkPolicy:
  enabled: true
  scrimEgress:
    - ports: [{port: 443, protocol: TCP}]           # providers, GitHub, OpenBao
```

The OpenBao role `scrim` binds scrim's service account (`<fullname>-proxy`, so `scrim-proxy`
in namespace `scrim` here) with audience `openbao`
([stores/openbao.md](stores/openbao.md#kubernetes-auth)); in sidecar mode it must also bind the
agent pods' service accounts, since each in-pod scrim logs in as its pod. Infisical works the same
way with `auth.method: kubernetes-auth`.

`config` takes scrim's configuration file as it is; the chart adds `apiVersion` and `kind`. Secret
values never go into values: settings that hold a credential take a `file:` reference to a Secret
mounted with `secretMounts` (or `env:` with `central.extraEnv` and `secretKeyRef`), and the chart refuses a
literal in the credential fields of `config.stores` and in `config.identity.store-credentials`.
Every value is listed in [helm-values.md](helm-values.md).

Every store needs `redact` targets that match at least one secret when scrim first loads it. A target
that matches nothing (a misspelt path or pattern) stops scrim at start-up with an error naming it, so
the pod goes into CrashLoopBackOff instead of running with redaction that protects nothing. Set
`redaction.allow-empty-targets: true` in `config` only for a store that is legitimately empty at
first; status then reports the target as degraded. The chart's default `config` has no store and so
redacts nothing until you add one.

### What the chart sets

These settings are written to a second file, `chart.yaml`, read after yours, so they win:

| Setting | Central | Sidecar |
| --- | --- | --- |
| `profile` | `k8s` | `k8s` |
| `proxy.listen`, `proxy.forward-listen` | `0.0.0.0:9790`, `0.0.0.0:9791` | `127.0.0.1:9790`, `127.0.0.1:9791` |
| `metrics.listen` | `0.0.0.0:9792` (health for the probes; `/metrics` only with `metrics.enabled`) | the same |
| `metrics.enabled`, `metrics.path`, `metrics.auth.token`, `metrics.allow-unauthenticated-remote` | from `metrics` | the same |
| `identity.kubernetes.*` | from `identity.kubernetes`; scrim's own API token is the pod's mounted service account | the same, with the pod's API token from a projected volume only the scrim container mounts |
| `identity.issuer.*` | from `identity.issuer` ([Identity issuer](#identity-issuer)); listener on `0.0.0.0:9795` | not set: the issuer runs in central scrim only |
| `identity.client-certificates.*`, `proxy.tls-listen`, `proxy.forward-tls-listen`, `tool-proxy.tls-listen` | from `identity.clientCertificates` ([Client certificates](#client-certificates)) | not set |
| `network.upstream-proxy.*` | from `upstreamProxy` ([Upstream proxy](#upstream-proxy)) | the same, the password Secret under the same name in the agent namespace |
| `api.socket`, `admin.url` | `/run/scrim/api.sock`, `unix:/run/scrim/admin.sock` (or TCP with `admin.tcp`) | the same, Unix only |
| `state.backend`, `events.backend` | `postgres` and the `events.backend` value (default `postgres`; `valkey` or `nats`) with `postgres.enabled` (the DSN from the Secret slot `postgres`), else `memory` and `local` | `memory`, `local` |
| `deployment.replicas` | `central.replicaCount`, or `central.autoscaling.maxReplicas` with the HPA | `1` |
| `tool-proxy.ca.cert-file`, `tool-proxy.ca.key` | the CA Secret | its copy in the agent namespace |
| `redaction.placeholder-keys` | the key Secret | its copy |
| `approvals.signing-key` | the Secret slot `approvals`, in `chart-defaults.yaml` so a key in your configuration wins ([Approvals signing key](#approvals-signing-key)) | not set |
| `dataplane.upstream-ca-file` | from `upstreamCA` | the same ConfigMap name in the agent namespace |
| `policy.rules-file` | from `policyRules` | the same |
| `log.level`, `log.format` | from `log` | the same |

The container runs as UID 65532 with a read-only root filesystem, no capabilities, no privilege
escalation and the RuntimeDefault seccomp profile. State, sockets and temporary files are
`emptyDir` volumes. The data plane runs from memory (`memfd`), as on a laptop. It cannot lock its
memory without `CAP_IPC_LOCK` and an unlimited memlock limit, so it logs a warning that values may
be swapped; nodes without swap, the Kubernetes default, do not swap.

### The CA

The tool proxy signs a leaf certificate for each host it intercepts with scrim's CA, and agents
trust that CA. Every replica and sidecar must use the same one, so the chart never lets scrim
generate its own per pod:

- `ca.create: true` (default): Helm generates an Ed25519 CA, valid for `ca.validityDays` (730
  days), on the first install into the Secret `<fullname>-ca`, marked
  `helm.sh/resource-policy: keep`, and reads it back with `lookup` on every upgrade. Flux's
  helm-controller installs and upgrades with cluster access, so `lookup` works there
  ([deploy/flux.md](deploy/flux.md)). Argo CD, kustomize's `helmCharts` and anything else that
  renders with `helm template` have no `lookup`: they would generate a new CA on every render. Use
  `ca.existingSecret` with those ([deploy/argocd.md](deploy/argocd.md)).
- `ca.existingSecret`: a `kubernetes.io/tls` Secret with `tls.crt` and a PKCS#8 `tls.key`, for
  example from cert-manager with `privateKey.encoding: PKCS8` and `isCA: true`. Set
  `ca.certificate` to the public PEM when rendering without cluster access. scrim never rotates an
  operator CA ([ca.md](ca.md#bringing-your-own-ca)).

The certificate is published as the ConfigMap `scrim-ca` (`ca.configMapName`) in the release
namespace and in every agent namespace, with `scrim-ca.pem` (the CA) and `ca-bundle.pem` (the CA
plus `ca.extraTrustedCerts`). The bundle has no public roots: an agent pod reaches only scrim, so
every TLS connection it makes ends at a scrim leaf. Add the CAs of cluster services you let agents
reach directly to `ca.extraTrustedCerts`.

In sidecar mode the CA key leaves scrim's namespace: every agent namespace holds a copy of the CA
Secret (`sidecar.caSecretName`, written by the chart with `ca.create`), and each in-pod scrim
mounts it. Anyone who can read Secrets in an agent namespace can then sign certificates every agent
there trusts. Central mode keeps the key in the release namespace.

#### CA expiry and rotation

The chart hands its CA to scrim as an operator CA (`tool-proxy.ca.cert-file` and
`tool-proxy.ca.key`), so neither Helm nor scrim ever rotates it, whether it was generated or comes
from `ca.existingSecret`. The rotation and overlap in [ca.md](ca.md#rotation) apply to a CA scrim
generates in its own directory, which the chart never uses. A generated chart CA expires
`ca.validityDays` (730) days after the first install:

- From `tool-proxy.ca.rotate-before` (30 days) before the end, scrim logs a warning once a day.
- No leaf it signs outlives the CA, so once the CA has expired agents refuse every intercepted
  connection, and a scrim pod that starts after that point exits with
  `ca: the interception CA in /etc/scrim/ca/tls.crt expired at ...` (CrashLoopBackOff).

Check the end date in the release namespace:

```sh
kubectl --context <ctx> -n scrim get secret <fullname>-ca -o jsonpath='{.data.tls\.crt}' \
  | base64 -d | openssl x509 -noout -enddate
```

Rotating is a cut-over with no overlap: agents started before the new CA reaches them fail TLS
toward intercepted hosts until they restart. Plan it for a quiet moment:

1. Replace the CA. With `ca.create`, delete the Secret `<fullname>-ca`; the next render generates a
   new one. With `ca.existingSecret`, put the new certificate and key in that Secret (and the new
   PEM in `ca.certificate`, if you set it); in sidecar mode also in the `sidecar.caSecretName`
   Secret you keep in each agent namespace.
2. `helm upgrade` with the same values. It writes the new CA, the `scrim-ca` ConfigMaps in every
   agent namespace and, with `ca.create` in sidecar mode, the CA copies there.
3. Restart central scrim (`kubectl rollout restart deployment/<fullname>`): it reads an operator CA
   only at start-up, and the Deployment does not roll when a Secret changes.
4. Restart the agent workloads. Kubelet updates the mounted `scrim-ca` files, but runtimes read
   their trust when the process starts, and each sidecar reads the CA when it starts.

A cert-manager `Certificate` that renews the Secret behind `ca.existingSecret` does not change
this: the renewal reaches scrim and the agents only through steps 2 to 4. The edge CA
(`edge.ca.validityDays`, also 730 days) is handed over the same way and is never rotated either.
Rotate it with the same steps on `<fullname>-edge-ca`, then restart the agent pods so their
forwarders load it.

### Placeholder keys

Placeholders are an HMAC of the value, so every replica and sidecar needs the same keys, or a
conversation started on one replica stops matching on another. The chart generates a 64-byte key
into `<fullname>-placeholder-keys` the same way as the CA, or takes `placeholderKeys.existingSecret`
with the key versions listed in `placeholderKeys.keys` (highest is current; keep older versions
while conversations made with them may continue).

### Approvals signing key

Decision links are signed with `approvals.signing-key`, and a link works only on a replica with
the same key ([approvals.md](approvals.md#decision-links)). Unless `config.approvals.signing-key`
is set, the chart supplies the key from the Secret slot `approvals` (key `signing-key`, at least 32
bytes):

- By default the chart generates 64 hex characters into the Secret `<fullname>-approvals` on the
  first install, marked `helm.sh/resource-policy: keep`, and reads it back with `lookup` on every
  upgrade, like the CA.
- `secrets.existing.approvals` names a Secret you manage (`secrets.keys.approvals.signing-key`
  renames the key), and `secrets.externalSecrets.data.approvals` renders an ExternalSecret.

The chart mounts the slot at `/run/secrets/scrim/approvals` and writes the reference in
`chart-defaults.yaml`, a file scrim reads before your configuration, so a key set in an
`existingConfigMap` still wins. Setting `config.approvals.signing-key` and the slot together is
refused. Sidecars keep a random key per pod: each is its own single replica.

`helm template` has no `lookup`, so Argo CD, kustomize's `helmCharts` and other tools that render
with it get a new key at every render. Each sync then rewrites the Secret, the Secret shows as
changed on every comparison, and a replica that starts after a sync signs with a different key
from one that started before it, so links fail across replicas again. Use
`secrets.existing.approvals` or an ExternalSecret with those tools
([deploy/argocd.md](deploy/argocd.md)).

### Upstream trust

The data plane trusts the system and Mozilla roots for providers and tool hosts. A tool host with a
private CA, or a proxy that inspects TLS on the way out, needs its CA added: put a PEM bundle in a
ConfigMap and set `upstreamCA.configMap` and `upstreamCA.key`. The chart mounts it and sets
`dataplane.upstream-ca-file`, which the control plane passes to the data plane once, when it starts
it. In sidecar mode the ConfigMap must exist under the same name in each agent
namespace.

### Upstream proxy

On a cluster that reaches the internet only through an HTTP proxy, set `upstreamProxy.url`. The
chart writes `network.upstream-proxy` ([configuration.md](configuration.md#upstream-proxy)) for
central scrim and the sidecars, so scrim's own connections to providers, tool hosts, stores,
notifiers, audit sinks, databases, Valkey, NATS and the Kubernetes API go through it as `CONNECT`
tunnels, after redaction, with TLS to the destination inside the tunnel, unless `noProxy` names
them:

```yaml
upstreamProxy:
  url: http://proxy.corp.example:3128
  noProxy: [10.0.0.0/8, bao.internal]
  username: scrim
secrets:
  existing:
    upstream-proxy: corp-proxy    # Secret with the key `password`
upstreamCA:
  configMap: corp-roots           # only for a proxy that re-signs TLS
```

- `inClusterDirect` (on) adds `.svc` and `.<global.clusterDomain>` to `noProxy`, so in-cluster
  stores, sinks, databases, Valkey and NATS are reached directly, and has TokenReview call the API
  server as `https://kubernetes.default.svc` (rather than the `KUBERNETES_SERVICE_HOST` address),
  which `.svc` covers. Add Service or pod CIDRs to `noProxy` for destinations given by address.
- The password comes from the Secret slot `upstream-proxy` (key `password`), never from values. In
  sidecar mode the slot must be `secrets.existing.upstream-proxy`, a Secret that exists under that
  name in every agent namespace; the Kyverno policy mounts it into the scrim container only.
- `url: direct` turns off a proxy scrim would otherwise take from `HTTPS_PROXY` in its environment.
  With `url` empty the chart sets nothing.
- The NetworkPolicies must let scrim reach the proxy: `networkPolicy.scrimEgress` (central) and
  `networkPolicy.sidecarEgress`. Their default allows port 443 only; a proxy on 3128 needs a rule.

## Agent pods

### With Kyverno

Label the pod, nothing else:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: reviewer
  namespace: agents
  labels:
    scrim.dev/inject: central        # or sidecar
spec:
  containers:
    - name: agent
      image: ghcr.io/example/agent:1
```

`kyverno.enabled` installs two Kyverno MutatingPolicies, `<fullname>-<namespace>-inject-central`
and `-inject-sidecar` (one per enabled mode), and a ValidatingPolicy,
`<fullname>-<namespace>-require-prepared-namespace`. They select pods by the label in their
object selector, so the API server sends Kyverno labelled pods only. They mutate Pods only, at
creation: controllers are left as written, so a Deployment in Git does not drift (an object selector
also turns off Kyverno's generated variants for Deployments, Jobs and the other pod controllers).
Every container of a labelled pod gets:

| Variable | Central value | Sidecar value |
| --- | --- | --- |
| `ANTHROPIC_BASE_URL` | `http://<svc>:9790/anthropic` | `http://127.0.0.1:9790/anthropic` |
| `OPENAI_BASE_URL` | `http://<svc>:9790/openai/v1` | `http://127.0.0.1:9790/openai/v1` |
| `HTTPS_PROXY`, `https_proxy`, `HTTP_PROXY`, `http_proxy` | `http://<svc>:9791` | `http://127.0.0.1:9791` |
| `NO_PROXY`, `no_proxy` | loopback, the scrim Service names, `agents.noProxy` | loopback, `agents.noProxy` |
| `NODE_EXTRA_CA_CERTS` | `/etc/scrim/trust/scrim-ca.pem` | the same |
| `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `AWS_CA_BUNDLE`, `PIP_CERT`, `NPM_CONFIG_CAFILE`, `CARGO_HTTP_CAINFO`, `DENO_CERT`, `CODEX_CA_CERTIFICATE` | `/etc/scrim/trust/ca-bundle.pem` | the same |
| `SCRIM_K8S_TOKEN_FILE` (with `identity.kubernetes.enabled`) | `identity.kubernetes.tokenPath` | the same |

`<svc>` is `<fullname>.<namespace>.svc.<global.clusterDomain>`. These are the variables `scrim run`
sets for an agent on a laptop (`internal/run`), with the Service in place of loopback. The `scrim-ca`
ConfigMap is mounted at `agents.trustPath` (`/etc/scrim/trust`), with the `scrim-exec` launcher when
identity is on, and the projected identity token at `identity.kubernetes.tokenPath`
([Identity](#identity)). An injected variable replaces one of the same name in the pod spec, an
injected mount one at the same path, an injected volume one of the same name. In sidecar mode the
policy also adds the egress guard and the scrim container as a native sidecar (an init container
with `restartPolicy: Always`), whose startup probe waits for `/readyz`, so the agent starts only
once its scrim is ready. Both go in front of the pod's own init containers, so no init container of
the agent runs before the guard.

A labelled pod in a namespace not listed in `agents.namespaces`, or with a label value other than
`central` or `sidecar` (for the modes enabled), is refused: its CA, environment and NetworkPolicies
would be missing. With `kyverno.failurePolicy: Fail` (default) labelled pods are refused while
Kyverno is down, rather than started unconfigured.

MCP registration is not injected. `scrim mcp` talks to the agent API over a Unix socket; with
`edge.enabled` the edge forwarder serves that socket in the pod ([Edge forwarder](#edge-forwarder)).

### Edge forwarder

`edge.enabled` adds `scrim edge` to pods labelled `central` as a native sidecar. It serves
`SSH_AUTH_SOCK`, loopback ports for the databases in `edge.databases` and the agent API at
`SCRIM_API_SOCKET` (the exec broker, the database tool and the other agent tools) in the pod, and
carries every connection to central scrim's edge listener (port `edge.port`, 9794) over TLS 1.3 with
the pod's projected identity token. Keys, database passwords and exec secrets stay in central scrim;
the forwarder holds nothing secret and refuses connections while central scrim cannot be reached. It
needs `identity.kubernetes.enabled`. Values, policy examples, the channel and failure behaviour are in
[edge-forwarder.md](edge-forwarder.md). Commands sent to the exec broker this way run inside the
central scrim container, as scrim's own user and with the programs of its image; read
[exec-broker.md](exec-broker.md#central-scrim-in-kubernetes) before allowing any.

### Kyverno versions

The policies use the `policies.kyverno.io/v1` API, served from Kyverno 1.17 on. The CI end-to-end
test runs them on the Kyverno the repository pins (`test/k8s/e2e.sh`, Kyverno 1.20 now); run it
with `SCRIM_K8S_KYVERNO_CHART=3.7.2` for Kyverno 1.17, the oldest the chart supports.

| Kyverno | Chart 0.2.0 and earlier (`kyverno.io/v1` ClusterPolicy) | This chart (`policies.kyverno.io/v1`) |
| --- | --- | --- |
| 1.13 to 1.16 | yes | no: the API is missing, the install fails on the unknown kinds |
| 1.17 to 1.19 | yes | yes |
| 1.20 and later | no: Kyverno neither creates, updates nor runs a ClusterPolicy | yes |

There is no setting that renders the old ClusterPolicy: on Kyverno 1.16 or older, stay on chart
0.2.0 or upgrade Kyverno first. To move an installation of chart 0.2.0 to Kyverno 1.20, keep this
order:

1. On Kyverno 1.17 to 1.19, upgrade the scrim chart. Helm creates the new policies and deletes the
   ClusterPolicy `<fullname>-<namespace>-inject`. While both exist for the moment of the
   upgrade a pod may be patched by both; they add the same values, so the pod is the same.
2. Check that no ClusterPolicy is left (`kubectl get clusterpolicies`), then upgrade Kyverno to
   1.20. Its chart refuses to install or upgrade while a `kyverno.io` policy remains
   (`upgrade.acknowledgeLegacyPoliciesNotEnforced` overrides that, but a ClusterPolicy left behind
   is no longer enforced: labelled pods would start unconfigured).

The image signature example ([deploy/examples/kyverno](../deploy/examples/kyverno/verify-scrim-images.yaml))
is an ImageValidatingPolicy. Use it on Kyverno 1.20 or later: there it refuses an unsigned scrim
image and rewrites a verified tag to its digest. Kyverno 1.17.2 checks the signature and refuses
an unsigned image too, but admits the tag unchanged (no digest pinning, `verifyDigest` not
enforced); 1.18 and 1.19 are not tested.

### Without Kyverno

The chart writes the same environment into a ConfigMap in each agent namespace,
`<fullname>-agent-env` (and `-agent-env-sidecar`). Reference it and mount the CA yourself:

```yaml
spec:
  containers:
    - name: agent
      image: ghcr.io/example/agent:1
      envFrom:
        - configMapRef:
            name: scrim-agent-env       # <fullname>-agent-env
      volumeMounts:
        - name: scrim-trust
          mountPath: /etc/scrim/trust
          readOnly: true
        - name: scrim-identity
          mountPath: /var/run/secrets/scrim
          readOnly: true
  volumes:
    - name: scrim-trust
      configMap:
        name: scrim-ca
        items:
          - {key: scrim-ca.pem, path: scrim-ca.pem}
          - {key: ca-bundle.pem, path: ca-bundle.pem}
          - {key: scrim-exec, path: scrim-exec, mode: 0555}
    - name: scrim-identity
      projected:
        defaultMode: 0444
        sources:
          - serviceAccountToken: {audience: scrim, expirationSeconds: 3600, path: token}
```

Keep the `scrim.dev/inject: central` label so the NetworkPolicy applies. `env` entries in the
container win over `envFrom`, so remove any `ANTHROPIC_BASE_URL` or proxy variables the spec already
sets. Sidecar mode without Kyverno means copying the sidecar and guard containers into your pod
spec: `helm template --set kyverno.enabled=true --show-only templates/kyverno.yaml` prints them, as
JSON, in the `initContainers` and `volumes` variables of the `-inject-sidecar` MutatingPolicy.

### agent-sandbox

[kubernetes-sigs/agent-sandbox](https://github.com/kubernetes-sigs/agent-sandbox) pods use central
mode the same way. [deploy/examples/kubernetes/agent-sandbox](../deploy/examples/kubernetes/agent-sandbox/README.md)
has a SandboxTemplate whose pod takes `envFrom` the `scrim-agent-env` ConfigMap, mounts the CA,
`scrim-exec` and the identity token as above, and carries `scrim.dev/inject: central`, plus a
SandboxWarmPool and a SandboxClaim. The environment and the NetworkPolicy are in the template, since
a warm pool starts its pods before any claim exists, and `envVarsInjectionPolicy: Disallowed` keeps a
claim from replacing the base URL or proxy variables. The template's `networkPolicy` allows scrim's
ports 9790 and 9791 and DNS only: without that field the controller's default policy lets the pod
reach the public internet, around scrim.

Seccomp: containerd's `RuntimeDefault` profile, which the example sets, is derived from Docker's,
so `scrim run` started inside the sandbox should be expected to refuse to start, or with
`run.allow-degraded` to fall back to the home mirror and the open network
([install.md](install.md#containers-seccomp-and-the-namespace-view)). Central mode is
unaffected: the agent pod runs no scrim itself and needs only the environment, the CA and the
NetworkPolicy.

## NetworkPolicy

`networkPolicy.enabled` creates, for a CNI that enforces NetworkPolicy:

| Policy | Namespace | Selects | Allows |
| --- | --- | --- | --- |
| `<fullname>` | release | scrim pods | ingress to 9790 and 9791 (and `edge.port` with `edge.enabled`) from pods labelled `central` in `agents.namespaces`; to the metrics port from `networkPolicy.prometheus` when `metrics.enabled`; to the admin port from `networkPolicy.adminFrom` when `admin.tcp.enabled`; to the issuer port from `networkPolicy.issuerFrom` (every source when empty) when `identity.issuer.enabled`. Egress to DNS, the API server (`networkPolicy.apiServerEgress`, for TokenReview) and `networkPolicy.scrimEgress` |
| `<fullname>-agents-central` | each agent namespace | pods labelled `central` | egress to the scrim pods on 9790 and 9791 (and `edge.port` with `edge.enabled`), DNS and `networkPolicy.agentEgress` (empty by default). Nothing else |
| `<fullname>-agents-sidecar` | each agent namespace | pods labelled `sidecar` | egress to DNS, the API server (`networkPolicy.apiServerEgress`) and `networkPolicy.sidecarEgress` (what the in-pod scrim needs; the guard keeps the agent off it) |

`scrimEgress` and `sidecarEgress` default to TCP 443 anywhere, `apiServerEgress` to TCP 443 and
6443 anywhere: policies match the API server's endpoint, often port 6443 on the control plane nodes,
not the `kubernetes` Service port. Narrow them to your providers, stores,
tool hosts and PostgreSQL where your CNI supports it (CIDRs, or FQDN policies with Cilium or Calico
Enterprise as separate objects). DNS goes to `networkPolicy.dns` (kube-dns in kube-system by
default; change the selectors for NodeLocal DNSCache or another resolver).

The chart's policies select agent pods by `scrim.dev/inject`. The raw manifests and the kustomize
component in `deploy/examples/kubernetes` ([deploy/kubernetes.md](deploy/kubernetes.md)) select
`scrim.dev/agent: "true"` instead. They are separate installs: a pod labelled for one is not covered
by the other's policies.

A NetworkPolicy that the CNI does not enforce is silently ignored. Check before relying on it: from
a pod labelled `central`, `curl -m 5 --noproxy '*' https://api.anthropic.com` must fail.

The agent policies only restrict egress. Ingress to agent pods is left to you; in sidecar mode the
sidecar's health and metrics port (9792) is reachable on the pod IP.

## Identity

`identity.kubernetes.enabled` (on by default) identifies agent pods by their service account. The
chart turns on scrim's `identity.kubernetes` settings, gives scrim a ClusterRole that may only
create TokenReviews, and has the Kyverno policy add to every agent container a projected token for
`identity.kubernetes.audience` (`scrim`) at `identity.kubernetes.tokenPath`, the variable
`SCRIM_K8S_TOKEN_FILE` naming it, and the launcher `scrim-exec` in the trust mount
([identity.md](identity.md#kubernetes-service-accounts)).

An agent sends the token where scrim expects a caller's token (design D14): the password of the
proxy user `k8s` in `HTTPS_PROXY`, and `x-scrim-session` on the base URL. A pod's environment is
fixed when the container starts and cannot read a file, so `scrim-exec` does it: it reads the token,
sets the four proxy variables to `http://k8s:<token>@<host>:<port>`, adds `x-scrim-session: <token>`
to `ANTHROPIC_CUSTOM_HEADERS` (keeping headers already there, replacing a session header of its
own), sets `GIT_HTTP_PROXY_AUTHMETHOD=basic` so git sends the credentials with every CONNECT, and
runs the command:

```yaml
containers:
  - name: agent
    image: ghcr.io/example/agent:1
    command: [/etc/scrim/trust/scrim-exec, claude, -p, "review the open pull requests"]
```

It is POSIX `sh` with no other tools, so it works on a read-only root filesystem; the image needs
`/bin/sh`. Clients without a custom-header setting (Codex, curl) are identified on the forward proxy
only, which is where injection happens.

scrim verifies the token with TokenReview, caches it for `identity.kubernetes.cache-ttl`, and names
the agent after the `identity.kubernetes.agents` rule that maps its service account. An account no
rule maps is an unknown caller, and scrim logs a warning for it once;
`identity.kubernetes.unmapped: derive` names it `<namespace>/<service account>` instead. The built-in rule
`builtin.inject-bound` then injects credentials toward their bound hosts for that agent, and policy
rules can match `agent.id`, `agent.labels.namespace`, `agent.labels.service_account` and
`agent.labels.pod`. A process started without `scrim-exec`, or a pod without the label, is an
unknown caller: its provider requests are redacted as for anyone, and nothing is injected for it.
Every token scrim verifies joins the redaction set, so one that ends up in a tool result reaches the
provider as a placeholder.

`scrim-exec` reads the token when the command starts. The kubelet rotates the file, but the process
keeps the token it was started with, which stops working after
`identity.kubernetes.expirationSeconds` (one hour by default). Raise it for agents that run longer
in one process, or restart them.

In central mode the TokenReview binding is for scrim's own service account, and scrim uses the
token Kubernetes mounts for it. In sidecar mode each in-pod scrim runs as the agent pod's service
account: the binding names the group `system:serviceaccounts:<namespace>` of every agent namespace,
and the policy mounts a projected API token and the cluster CA into the scrim container only
(`/var/run/secrets/scrim/kube-api`). Either way the role allows creating TokenReviews and nothing
else. Set `identity.kubernetes.tokenReviewRBAC: false` to manage the binding yourself.

### Store identity

`storeAuth.serviceAccountToken` mounts a projected token with the store's audience into scrim (and
into each sidecar), for OpenBao `auth.method: kubernetes` or Infisical `kubernetes-auth` with
`auth.kubernetes.token-file` pointing at it; scrim reads the file again at every login. Per-agent
store checks with the calling pod's own token are scrim settings and go in `config`:

```yaml
config:
  identity:
    store-login:
      bao: "kubernetes role:{namespace}-{service_account}"
```

With that, every injection of a `bao` secret is also checked against the OpenBao role of the calling
pod ([identity.md](identity.md#store-identity-per-agent)). The agent token's audience
(`identity.kubernetes.audience`) must be one the role accepts.

### Identity issuer

`identity.issuer.enabled` makes central scrim an OpenID Connect issuer for its agents
([identity.md](identity.md#scrim-as-an-identity-provider)): it signs short-lived tokens for the
agents it has identified and presents them to stores that trust it, for the token exchange methods
of `config.identity.store-login` (`jwt`, `aws-web-identity`, `gcp-workload-identity`,
`azure-federated`, `infisical-oidc`, `doppler-oidc`). The agent never sees the token.

```yaml
identity:
  issuer:
    enabled: true
    url: https://scrim.example.com/idp     # the iss claim; no trailing slash
    tokenTTL: 10m
config:
  identity:
    store-login:
      bao: "jwt role:agent-{agent_slug} audience:openbao mount:jwt"
```

The chart runs the listener on `identity.issuer.port` (9795) on the pod IP and puts it on its own
Service, `<fullname>-issuer`, with that port only, so publishing it exposes nothing else. The
listener serves two public documents under the URL's path and answers 404 to everything else:
`<url>/.well-known/openid-configuration` and `<url>/.well-known/jwks.json`. Stores fetch them from
`url`, so `url` must reach that Service. Terminate TLS in front of it with an Ingress or a Gateway
route, for example:

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: scrim-issuer, namespace: scrim}
spec:
  ingressClassName: nginx
  tls: [{hosts: [scrim.example.com], secretName: scrim-example-com-tls}]
  rules:
    - host: scrim.example.com
      http:
        paths:
          - path: /idp/.well-known/
            pathType: Prefix
            backend: {service: {name: scrim-issuer, port: {name: issuer}}}
```

Route only the `.well-known` paths, and put no authentication in front of them: stores fetch them
anonymously. A store inside the cluster that cannot reach the public name can be given the
discovery URL directly (OpenBao's `oidc_discovery_url`), but the `iss` claim stays `url`, and
`bound_issuer` must match it. The chart refuses an `http://` URL unless
`identity.issuer.insecureHTTP` is set, a weakening scrim logs at start-up: a store that fetches
keys over plain http can be handed an attacker's keys.

With `networkPolicy.enabled` the issuer port is open to every source by default, since it serves
public keys only; `networkPolicy.issuerFrom` narrows it to the Ingress controller and the stores
that fetch the keys. `helm test` fetches both documents through the issuer Service.

#### Signing keys

Where the keys come from decides how many replicas can run:

| Keys | Values | Replicas | On a pod restart |
| --- | --- | --- | --- |
| Operator-managed | `signingKeys.existingSecret` (PKCS#8 PEM RSA keys, 2048 bits or more, under `signingKeys.key`) | any | nothing changes |
| Generated, `emptyDir` (default) | `keyStore.type: emptyDir` | one | a new pod has new keys; tokens signed by the old pod stop verifying |
| Generated, PVC | `keyStore.type: pvc`, `central.strategy.type: Recreate` | one | the keys and their rotation carry on |

Replicas behind one URL must publish the same JWKS, and generated keys are per pod, so the chart
refuses to render the issuer with more than one replica (`central.replicaCount`, the HPA or
`global.ha`) unless `signingKeys.existingSecret` is set. The first key in the Secret signs and all
are published; scrim never rotates them. To rotate, put the new key first and keep the old one
second, roll the Deployment, wait one `tokenTTL` plus the stores' JWKS cache time (scrim sends
`max-age=300`), then remove the old key and roll again. Create the Secret with your secret
tooling, never from values:

```yaml
identity:
  issuer:
    enabled: true
    url: https://scrim.example.com/idp
    signingKeys:
      existingSecret: scrim-issuer-keys    # key keys.pem: one or more "PRIVATE KEY" PEM blocks
```

Without `signingKeys.existingSecret`, scrim generates its keys and rotates them every
`rotateEvery`, publishing the next key a full period before it signs. They live in a directory
scrim creates with mode 0700 inside the `issuer-keys` volume (`/var/lib/scrim-issuer/keys`); scrim
refuses a key directory group or others can read, which is why it is one level below the volume
root.

- `emptyDir` (the default) lives as long as the pod: a container restart keeps the keys, but a
  rollout, a reschedule or an evicted pod starts with none. The new pod signs with a new key that
  no store has cached yet, and the old key is gone from the JWKS. A store
  that refetches the JWKS for the unknown key ID verifies new tokens at once; tokens signed before
  the restart stop verifying once the store's copy of the JWKS is refreshed. They live at most
  `tokenTTL`, and scrim mints a new one for the next login, so the cost is a login that fails
  within that window, not a lasting outage. A store that does not refetch on an unknown key ID
  refuses new tokens until its cache expires.
- `pvc` keeps the keys, so a restart changes nothing a store can see. The chart creates
  `<fullname>-issuer-keys` (`keyStore.size`, `storageClassName`, `accessModes`) or uses
  `keyStore.existingClaim`, and sets the pod's `fsGroupChangePolicy` to `OnRootMismatch` unless
  `central.podSecurityContext` sets one: a recursive group change on every mount would make the key
  files group-readable, and scrim would refuse them. scrim does not lock the directory, so two pods
  must never use it at once; the chart refuses a PVC unless `central.strategy.type` is `Recreate`,
  which takes the issuer, and scrim, down for the length of each rollout.

For more than one replica, or to avoid the downtime of `Recreate`, use operator-managed keys.

### Client certificates

Agents outside the cluster, or pods holding a SPIFFE SVID, can identify themselves with a client
certificate instead of a token ([identity.md](identity.md#client-certificates)).
`identity.clientCertificates.enabled` serves the LLM base URL, the forward proxy and the tool proxy again on TLS
listeners that require a certificate chaining to the CAs in `identity.clientCertificates.ca`:

```yaml
identity:
  clientCertificates:
    enabled: true
    ca: {configMap: agents-ca}                       # PEM bundle under ca.crt
    crls: {configMap: agents-crl, keys: [issuing.crl]}
    agents:
      builder: "spiffe:spiffe://example.org/agents/builder"
      ci: "cn:ci-runner-* scope:secrets:list"
    serverNames: [scrim.example.org]
    service: {type: LoadBalancer}
```

- The listeners are on `llmPort` (9796), `forwardPort` (9797) and `toolProxyPort` (9798) of the
  Service `<fullname>-mtls`, which carries nothing else, so it can be a LoadBalancer. Set
  `forwardPort` or `toolProxyPort` to 0 to leave that listener off. Put no TLS terminator in front
  of the Service: scrim must see the certificate (TLS passthrough only).
- Their certificate comes from scrim's CA, which agents already trust, for the Service's in-cluster
  names and `serverNames` (the names and addresses agents outside the cluster connect to). To
  present one from your own PKI instead, set `listenerCertificate.existingSecret` to a
  `kubernetes.io/tls` Secret, such as a cert-manager Certificate's; scrim reads it again every
  `refresh`, so a renewal is presented without restarting the pod.
- The trust anchors and CRLs are ConfigMaps (public data), read again every `refresh`. List each CRL
  key in `crls.keys`. `revocationScope: chain` checks intermediates as well as the client
  certificate. Without CRLs or OCSP revocation is not checked; issue certificates that live for
  hours.
- `ocsp.enabled` asks the issuer's OCSP responder about each certificate (`ocsp.responder`
  overrides the one the certificate names). The requests go from scrim's pod, through
  `upstreamProxy` when it is set; with `networkPolicy.enabled` the chart allows them with
  `networkPolicy.ocspEgress` (port 80 anywhere by default; narrow it, or empty it when the proxy
  carries them). `ocsp.unreachable: soft-fail` accepts a certificate when its responder gives no
  valid answer; the default `fail-closed` refuses it unless a current CRL covers it.
- With `edge.enabled`, the edge listener also accepts a forwarder that presents a certificate
  (`edge-forwarder.client-cert-file`) instead of the pod's token. The forwarder the chart injects
  always sends the token ([edge-forwarder.md](edge-forwarder.md#the-channel)).
- `networkPolicy.clientCertificatesFrom` narrows who may connect; empty allows every source, since
  every connection needs a valid certificate.

## Secrets the chart mounts

The credentials the chart itself wires in are Secret slots (the shared helpers of
`templates/_helpers.tpl`): `postgres` (key `dsn`), `admin` (key `token`, for `admin.tcp`),
`metrics` (key `token`), `valkey` (key `password`, with `valkey.auth`), `nats` (key `token` or
`password`, with `nats.auth`), `otlp` (key `token`, with `auditSinks.otlp.auth`), `loki` (key
`password`, with `auditSinks.loki.auth`), `kafka` (key `password`, with a SASL mechanism) and
`upstream-proxy` (key `password`, with `upstreamProxy`).
A slot's Secret is the one named in `secrets.existing.<slot>`, or an ExternalSecret the chart
renders from `secrets.externalSecrets.data.<slot>`, or, for `metrics` only, a Secret the chart
generates on first install and keeps (`helm.sh/resource-policy: keep`).
`secrets.keys.<slot>` renames the keys of an existing Secret. No value ever comes from values.yaml.
Store credentials are scrim settings and take `file:` references to `secretMounts`, or better none
at all with [store login](#store-identity).

## Scaling and state

One replica with in-memory state is the default: approvals and grants live in the pod and are lost
on restart (pending requests are denied, never allowed). For several replicas or the HPA, use
PostgreSQL. `postgres.enabled` sets `state.backend: postgres` and `events.backend` from the
`events.backend` value, by default `postgres` (LISTEN/NOTIFY on the same database, so an approval
decided on one replica reaches the request waiting on another), and the chart sets `deployment.replicas`, which makes
scrim itself refuse to start with more than one replica on anything else:

```yaml
postgres:
  enabled: true
secrets:
  existing:
    postgres: scrim-pg            # key dsn: postgres://user:pass@host/db?sslmode=verify-full
central:
  pdb: {minAvailable: 1, maxUnavailable: null}
  autoscaling:
    enabled: true
    minReplicas: 2
    maxReplicas: 10
```

`global.ha.enabled` is the shortcut: `global.ha.replicas` (2) replicas, a PDB that keeps one,
preferred anti-affinity on the node and a zone spread (ScheduleAnyway, so a single-zone cluster
still schedules). It needs `postgres.enabled` like any other replica count above one. The chart
refuses more than one replica, the HPA or `global.ha` without `postgres.enabled`, and an HPA with
`minReplicas` below 2. Replicas share the
CA, the placeholder keys and the approvals signing key through their Secrets, so any replica
produces and resolves the same placeholders and accepts the same decision links.

### Large deployments

Past a handful of replicas, three more choices scale separately (design D9):

- `events.backend: valkey` or `nats` moves the wake-ups between replicas off PostgreSQL. State stays
  in PostgreSQL, so `postgres.enabled` is still required; the events values are only read with it.
- `rateLimit.backend: valkey` shares one exact per-agent limit between replicas instead of one per
  replica. The limits themselves are scrim settings in `config.ratelimit` (`agent-api`, `approvals`,
  `asks`). It works without PostgreSQL too.
- `auditSinks` copies the audit log to an OpenTelemetry collector, Loki or Kafka, each with its own
  queue and backpressure policy ([state-and-observability.md](state-and-observability.md#external-audit-sinks)).

What three replicas on PostgreSQL with Valkey or NATS events sustain at 1,000 concurrent streams,
and the CPU and memory each replica used doing it, is measured by the proxy-level load test
([state-and-observability.md](state-and-observability.md#load-test)); size `resources` and the HPA
from those numbers and your own traffic.

```yaml
postgres:
  enabled: true
events:
  backend: valkey                 # or nats, with nats.servers
valkey:
  addresses: ["valkey-0.valkey:6379", "valkey-1.valkey:6379"]
  username: scrim
  auth: true                      # password from the Secret slot valkey
  tls: true
rateLimit:
  backend: valkey
config:
  ratelimit:
    agent-api: {rate: 1200, burst: 200}
auditSinks:
  loki:
    enabled: true
    url: http://loki-gateway.observability
    policy: drop                  # block refuses audited operations Loki cannot take in time
  kafka:
    enabled: true
    brokers: ["kafka-0.kafka:9093"]
    tls: true
    saslMechanism: scram-sha-512
    username: scrim               # password from the Secret slot kafka
secrets:
  existing:
    postgres: scrim-pg
    valkey: scrim-valkey
    kafka: scrim-kafka
```

The chart refuses `config.valkey`, `config.nats`, `config.ratelimit.backend` and `config.audit`
sinks (it sets them from these values), a Valkey or NATS backend without addresses, a sink without
its endpoint, and a credential whose Secret slot is not supplied. Valkey and NATS hold nothing but
empty wake-ups and hashed counters, so they need no persistence; Kafka should have the topic
created beforehand with the retention the audit trail needs. With `policy: block`, size
`queueSize` and `timeout` so that a sink restart fits in them, or audited operations are refused
during it: that is the point of `block`, and `ScrimAuditSinkRefusing` fires when it happens.

`central.autoscaling.connections` adds a Pods metric of open data plane connections per replica,
`scrim_dataplane_connections_active` summed over its `listener` label
([monitoring.md](monitoring.md)), for a metrics adapter such as prometheus-adapter to serve. It
needs `metrics.enabled`. CPU alone works without an adapter.

## Metrics and monitoring

The health endpoints (`/livez`, `/readyz`) are always served on port 9792 for the probes.
`metrics.enabled` exposes `/metrics` there through the Service, turns on scrim's `metrics.enabled`
setting and opens the NetworkPolicy to `networkPolicy.prometheus`. Then, each off by default:

| Value | Creates |
| --- | --- |
| `serviceMonitor.enabled` | a ServiceMonitor for central scrim |
| `podMonitor.enabled` | a PodMonitor per agent namespace for sidecars |
| `prometheusRule.enabled` | a PrometheusRule with the alert rules of `deploy/monitoring/rules/scrim.rules.yaml` plus `prometheusRule.groups` |
| `grafanaDashboard.enabled` | a ConfigMap with `deploy/monitoring/grafana/scrim-dashboard.json`, labelled `grafana_dashboard: "1"` for the Grafana sidecar |

The chart carries copies of the rules and the dashboard in `deploy/helm/scrim/monitoring/`, since
Helm cannot read files outside the chart; `just helm-test` fails when they differ from
`deploy/monitoring/`. Metric meanings and alert runbooks are in [monitoring.md](monitoring.md).

The metrics listener is on the pod IP, so scrim requires a bearer token there:
the Secret slot `metrics` (key `token`) becomes `metrics.auth.token`, and the monitors present the
same Secret. The chart generates the token on first install and keeps it; `secrets.existing.metrics`
or an ExternalSecret supplies your own. `metrics.allowUnauthenticatedRemote` drops the token and
turns on scrim's weakening `metrics.allow-unauthenticated-remote` (logged at start-up and in `scrim
status`); pair that with `networkPolicy.enabled`, so only `networkPolicy.prometheus` reaches the
port. In sidecar mode the token Secret must exist in every agent namespace, so the chart wants
`secrets.existing.metrics` there.

## Upgrades

- From 1.x: `identity.kubernetes.unmapped` defaults to `unknown`, in scrim and in the chart, so
  agent pods whose service account no `identity.kubernetes.agents` rule maps lose injection after
  the upgrade. Map them (`agents: {coder: "sa:agents/*"}`), or set
  `identity.kubernetes.unmapped: derive` for the 1.x naming. Agents' writes to stores that cannot
  check them are refused by default too ([identity.md](identity.md#upgrading-from-1x)).
- The CA, placeholder key and approvals signing key Secrets are kept across upgrades and
  uninstalls (`helm.sh/resource-policy: keep`). Delete the CA Secret only to rotate the CA
  ([CA expiry and rotation](#ca-expiry-and-rotation)), the placeholder key Secret only when every
  placeholder may change, and the approvals Secret only when no approval is pending: links already
  sent stop working once the replicas restart with the new key.
- Config changes roll the Deployment (a checksum of the ConfigMap is a pod annotation). scrim also
  reloads file changes itself while `config.watch` is on, but the chart's mount is a ConfigMap
  volume, which kubelet updates with a delay; the roll is what makes it immediate.
- Sidecars pick up changes when their pod is recreated. Kyverno mutates at creation only.
- The default `RollingUpdate` (`maxSurge: 1`, `maxUnavailable: 0`) keeps a ready replica during the
  roll. With the memory backend, pending approvals on the old pod are denied when it stops.

## Troubleshooting

| Symptom | Look at |
| --- | --- |
| scrim pod never ready | `kubectl logs deploy/<fullname>`: `snapshot rejected` names the data plane's reason; `/readyz` lists failing checks (`kubectl exec deploy/<fullname> -- scrim status`) |
| `store <name>` failing in `/readyz` | the store address, the Secret behind the reference, `networkPolicy.scrimEgress` |
| agent gets `403 unbound_destination` | the credential's `hosts` binding does not name the host (with its port if not 443) |
| agent gets `403 policy_denied ... rule default` | the agent was not started through `scrim-exec`, or its token was refused (scrim's log has `caller=refused` and the reason); see [Identity](#identity) |
| scrim logs `tokenreviews.authentication.k8s.io is forbidden` | `identity.kubernetes.tokenReviewRBAC` is off, or the binding names another service account |
| TokenReview times out | `networkPolicy.apiServerEgress` does not match the API server's endpoint address and port |
| pod in CrashLoopBackOff, log says the interception CA or edge CA `expired at` | the chart's CA is never rotated; replace it ([CA expiry and rotation](#ca-expiry-and-rotation)) |
| pod in CrashLoopBackOff, log names a redact target | the target matches no secret; fix the path or pattern ([Install](#install)) |
| TLS errors in the agent | the pod lacks the `scrim-ca` mount or the variables (label, namespace listed, Kyverno running), or the runtime ignores them ([CA trust per runtime](interception.md#ca-trust-per-runtime)) |
| TLS errors in scrim toward a tool host | the host's CA is private: `upstreamCA` |
| agent reaches a provider directly | the CNI does not enforce NetworkPolicy, or the pod lacks the label; in sidecar mode the guard is off or the agent runs as UID 65532 |
| labelled pod refused at creation | the namespace is not in `agents.namespaces`, or the label value is not an enabled mode |
| sidecar pod stuck in `Init` | `kubectl logs <pod> -c scrim-egress-guard` and `-c scrim`; the CA and key Secrets must exist in the agent namespace |

## Testing

`just helm-test` runs `deploy/helm/scrim/ci/verify.sh`, the chart's whole gate, the same in CI:

- the generated files are current: `values.schema.json` and `docs/helm-values.schema.json`
  (`ci/gen-schema.py`), [helm-values.md](helm-values.md) (helm-docs), Chart.yaml's
  `artifacthub.io/images` (`ci/gen-images.py`) and the chart's copies of `deploy/monitoring`;
  `just helm-generate` rewrites them;
- `helm lint --strict`, `helm template` and `kubeconform -strict` (CRDs from the datreeio
  catalog) for the defaults, every example and every `ci/*-values.yaml` case, with
  `ci/assert-all-features.py` and `ci/assert-ha.py` on theirs, and the Flux example;
- every rendered pod, and every container the Kyverno policy injects, against Pod Security
  "restricted" with requests and a memory limit (`ci/check-pods.py`); the egress guard is the one
  documented exception;
- `promtool check rules` on the PrometheusRule;
- the helm-unittest suites in `deploy/helm/scrim/tests` (every template and every refusal);
- `test/k8s/golden.sh`: golden `helm template` output of `test/k8s/golden/cases`, the refusals in
  `test/k8s/golden/fail`, `scrim config validate` on every configuration a case renders, and
  `scrim-exec` under `sh` with a fake token;
- the upgrade check against the newest release tag that has the chart (`ci/upgrade-check.sh`);
- `helm package`.

`just helm-tools` installs the pinned tools (helm, kubeconform, helm-docs, ct, kind, kubectl,
promtool, the helm-unittest plugin) into `bin/helm-tools`. CI runs the gate on Helm 3 and Helm 4,
`ct lint`, and `ci/kind-test.sh`: `ct install` of `ci/install-values.yaml` with the image built
from the commit, `helm test`, and an upgrade from the previous chart once a release has one.
`just helm-render-diff` shows what an existing install would see change against a git ref.

`just k8s-e2e` (`test/k8s/e2e.sh`) creates a kind cluster on rootless podman
(`KIND_EXPERIMENTAL_PROVIDER=podman`) with Calico, installs Kyverno, OpenBao in dev mode, the fake
model provider, a TLS tool host and the chart, then starts one agent pod per mode and asserts:

- scrim and every sidecar log in to OpenBao with their own service account token, with no static
  store credential;
- the provider receives placeholders, never the secret the agent sent, nor the agent's token;
- the agent cannot reach the provider or the tool host directly;
- an agent command run through `scrim-exec` is identified with TokenReview, and the built-in rule
  injects the credential toward its bound host, while the same request without `scrim-exec` gets
  nothing; the agent gets the placeholder back;
- a placeholder sent toward an unbound name of the same server is refused and nothing reaches it;
- no secret value or agent token is in scrim's logs, and Kyverno refuses a labelled pod in an
  unprepared namespace and leaves a labelled Deployment as written;
- the image signature example admits the signed release image, pinned to its digest, and refuses
  an unsigned artifact of the same repository (this step needs ghcr.io and Rekor).

`SCRIM_K8S_KYVERNO_CHART` installs another Kyverno chart version (`3.7.2` for Kyverno 1.17, the oldest the chart
supports). It uses its own kubeconfig in a temporary directory and removes the cluster, its images and the `kind`
network it created. It needs about 10 GB of free disk while it runs. `SCRIM_K8S_KEEP=1` keeps the cluster for
debugging and `SCRIM_K8S_REUSE=1` reuses it.

Rootless kind needs cgroup v2 with the cpu, memory and pids controllers delegated to the user
(`cat /sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service/cgroup.controllers`). If
podman fails with `failed to mount runtime directory for rootless netns`, the rootless network
namespace's directory under `$XDG_RUNTIME_DIR/libpod/tmp/rootless-netns/run` lost its
`user/<uid>` entry; recreate it with `mkdir -p -m 0700
"$XDG_RUNTIME_DIR/libpod/tmp/rootless-netns/run/user/$(id -u)"`.

## Not covered yet

- Transparent redirection for agents that ignore the injected variables (an init container or CNI
  that redirects with `NET_ADMIN`). The egress guard rejects such traffic instead of redirecting it.
- MCP registration in agent pods: the edge forwarder serves the agent API socket, but nothing
  registers `scrim mcp` with the agent for you.
- Rotating the chart's CA and edge CA: both are operator CAs to scrim and expire after
  `validityDays` (730 by default) unless rotated by hand
  ([CA expiry and rotation](#ca-expiry-and-rotation)).
- Releases before 0.2.0 have no chart in `oci://ghcr.io/heliopsy/charts/scrim`.
- A standalone `scrim-dataplane` sidecar with a remote control plane (no transport is specified).
- An Ingress or Gateway route for the identity issuer: the chart renders the Service, you publish
  it ([Identity issuer](#identity-issuer)). The issuer runs in central scrim only; in-pod scrims in
  sidecar mode sign no tokens, so token exchange logins (`config.identity.store-login` with `jwt` and
  the other federated methods) work for central agents only.
- Agents that cannot be started through a shell launcher get no identity. A long-running agent
  keeps the token it started with ([Identity](#identity)).
