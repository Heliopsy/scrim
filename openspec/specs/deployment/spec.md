# deployment Specification

## Purpose
Defines how scrim is packaged and installed on a laptop, VM, container host or Kubernetes cluster,
with one binary and one configuration contract everywhere, and how every installation change can be
reverted.

## Requirements

### Requirement: Single static binary per platform

Each release SHALL ship one self-contained `scrim` binary per supported platform: Linux amd64 and
arm64, macOS amd64 and arm64, and Windows amd64 and arm64, with no runtime dependencies beyond the
operating system.

#### Scenario: Run on a minimal host

- **WHEN** the Linux amd64 binary is copied to a minimal host with no extra libraries
- **THEN** `scrim version` runs and prints the version

#### Scenario: Windows binaries need no runtime

- **WHEN** a Windows release binary is checked by the release scripts
- **THEN** it is a PE file for its architecture and imports no DLL outside the operating system (the C runtime is linked statically)

### Requirement: Hardened container image

Each release SHALL publish a container image that runs as a non-root user, works with a read-only
root filesystem, contains only what scrim needs, and supports amd64 and arm64.

#### Scenario: Read-only root filesystem

- **WHEN** the image runs with a read-only root filesystem and a writable state volume
- **THEN** scrim starts and serves normally

### Requirement: Same configuration in every target

The binary, container image, systemd/Quadlet units and Helm chart SHALL accept the same configuration
file format, environment variables and flags, so a configuration validated in one target is valid in
every other.

#### Scenario: Reuse a config in Kubernetes

- **WHEN** a config file validated locally is mounted into the Helm deployment
- **THEN** the deployment starts with the same effective settings, apart from those the chart sets explicitly

### Requirement: Signed releases with SBOM and provenance

Every release artifact (binaries, image, chart) SHALL be signed, SHALL have a software bill of
materials and build provenance attestation, and the verification steps SHALL be documented.

#### Scenario: Verify a binary

- **WHEN** a user follows the documented verification steps for a downloaded binary
- **THEN** the signature and provenance verify against the release

#### Scenario: Verify an image

- **WHEN** a user follows the documented verification steps for a published image tag
- **THEN** the image signature, the SBOM attestation for the user's architecture and the build provenance verify against the release workflow's identity

#### Scenario: Image signature checked at admission

- **WHEN** the documented Kyverno ImageValidatingPolicy (`deploy/examples/kyverno`) is installed and
  a pod names a scrim image
- **THEN** a release image signed by the release workflow is admitted with its tag pinned to the
  verified digest, and an unsigned image of the same repository is refused

#### Scenario: Pre-release does not move latest

- **WHEN** a pre-release tag such as `v0.2.0-rc.1` is released
- **THEN** its image is tagged `0.2.0-rc.1` only and `latest` still names the previous release

### Requirement: Reproducible release builds

Release binaries, archives and images SHALL be byte-for-byte reproducible from the tagged source,
the locked dependencies and the pinned toolchains, and the release SHALL fail if a rebuild differs.

#### Scenario: Rebuild matches the release

- **WHEN** the linux amd64 binaries are rebuilt from the release tag on a different machine and checkout path
- **THEN** their SHA-256 digests equal those in the signed checksums of the release

### Requirement: Direct dependencies on their latest major

CI SHALL fail, on every change and on a weekly schedule, when a direct dependency is behind its
latest stable major release: a non-indirect or tool require in `go.mod`, or a registry entry of a
dependency table or `[workspace.dependencies]` in a Cargo manifest under `dataplane/`. A 0.x crate
is behind when a newer 0.x minor exists; a Go module is behind when a newer major module path has a
stable release, and fails when its module is deprecated.

#### Scenario: Crate a 0.x minor behind

- **WHEN** a Cargo manifest requires `rcgen = "0.13"` and crates.io has a stable `0.14` release
- **THEN** `just deps-fresh` and the CI job fail and name rcgen, the requirement and the latest version

#### Scenario: New Go major module path

- **WHEN** `go.mod` requires `example.com/m v1.9.0` and the module proxy has a stable release of `example.com/m/v2`
- **THEN** the check fails and names the `/v2` path and its latest version

#### Scenario: Minor lag after 1.0

- **WHEN** a manifest requires `tokio = "1.40"` and the latest release is `1.54.1`
- **THEN** the check passes, and the bump is left to Dependabot

### Requirement: Dated exceptions to the freshness check

A dependency MAY stay behind its latest major only through an entry in `.deps-fresh-ignore` that
names it and gives a reason and an expiry date; an expired entry SHALL fail the check.

#### Scenario: Expired exception

- **WHEN** `.deps-fresh-ignore` holds an entry whose expiry date has passed
- **THEN** the check fails and names the entry, whether or not the dependency is still behind

### Requirement: Freshness check fails closed

The dependency freshness check SHALL query no host but the Go module proxy and the crates.io index,
and a lookup that fails SHALL fail the check, never pass it. The pin check SHALL fail the same way
on a lookup that fails.

#### Scenario: Registry unreachable

- **WHEN** the crates.io index or the module proxy cannot be reached after retries
- **THEN** the check fails with an error for each dependency it could not look up

### Requirement: Every pin is visible to an update bot

Every tool, container image, toolchain and Kubernetes version the repository pins outside `go.mod`
and the Cargo manifests SHALL be described to Renovate (an annotation above the pin or a pattern in
`renovate.json`), and every workflow action SHALL be pinned by commit SHA with its version in a
comment. No file SHALL be managed by both Renovate and Dependabot.

#### Scenario: Annotation Renovate cannot see

- **WHEN** a pin carries a `renovate:` annotation that no custom manager in `renovate.json` matches
- **THEN** the depsfresh tests fail and name the file and line

### Requirement: Pinned tools and actions on their latest release

A weekly check SHALL fail when a pin or action is behind a stable release that has been published
for longer than the grace period (14 days), or when an action's SHA is not the commit of the
version its comment names. A pin MAY stay behind only through a dated, explained entry in
`.deps-fresh-ignore`.

#### Scenario: Tool behind an old release

- **WHEN** a script pins a tool at `v1.1.0` and its `v1.2.0` release is 30 days old
- **THEN** `just pins-fresh` and the weekly run fail and name the tool, the pin and the latest release

#### Scenario: Release inside the grace period

- **WHEN** the only newer release of a pinned tool is 3 days old
- **THEN** the check reports the pin as pending and passes

#### Scenario: Action SHA that is not its tag

- **WHEN** a workflow uses an action at a SHA whose comment names `v1.0.0` and that tag points at another commit
- **THEN** the check fails and names the action, the pinned SHA and the tag's commit

### Requirement: Pinned checksums follow their versions

A release asset that is downloaded by version SHALL be verified against a pinned SHA-256, and the
asset's URL SHALL be written next to that checksum, so the checksum can be recomputed when the
version moves. CI SHALL fail on a changed file whose pinned checksum does not match the asset its
version names, and name the checksum and the asset.

#### Scenario: Version bumped without its checksum

- **WHEN** a pull request moves `HELM_VERSION` and leaves its checksum unchanged
- **THEN** the pinned checksums job fails, names the file and line, and `just pin-sums` rewrites the checksum

### Requirement: Standalone data plane artifacts

Each release SHALL publish the data plane on its own, as `scrim-dataplane` binaries for the same
platforms and a `scrim-dataplane` image, built from the same source and toolchain as the copy
embedded in `scrim`, with the same signatures, SBOMs and provenance.

#### Scenario: Sidecar uses the same data plane

- **WHEN** the `scrim-dataplane` binary of a release is compared with the data plane embedded in that release's `scrim` binary for the same platform
- **THEN** they are byte-identical

### Requirement: Local service installation

`scrim install` SHALL set scrim up as a local service (systemd unit or Quadlet on Linux, launch
agent on macOS), SHALL show every change before making it, SHALL list the changes without making
them with `--dry-run`, and SHALL wait until the started service reports ready.

#### Scenario: Install as a systemd service

- **WHEN** a user runs `scrim install --system` on Linux with systemd
- **THEN** scrim runs as a service under its own user
- **AND** the user was shown each file, unit and rule before it was created

#### Scenario: Dry run

- **WHEN** a user runs `scrim install --system --dry-run`
- **THEN** every change is listed and the file system, accounts and units are unchanged

### Requirement: Service install modes

`scrim install` SHALL offer three modes: `--user`, a systemd user unit for the current user;
`--system`, a hardened system unit running as the dedicated user `scrim` with its configuration in
`/etc/scrim`, state in `/var/lib/scrim` and sockets in `/run/scrim`, the agent API socket given to
the group `scrim-agents`; and `--quadlet`, the release image as a podman Quadlet container,
rootless or with `--system` as the dedicated user.

#### Scenario: Hardened system unit

- **WHEN** the system unit is installed
- **THEN** it runs without capabilities and with no new privileges, a read-only system
  (`ProtectSystem=strict`), a private `/tmp`, `MemoryDenyWriteExecute`, `LockPersonality`, restricted
  address families, the `@system-service` system call filter, unlimited memlock and no core dumps
- **AND** the data plane still starts from memory

#### Scenario: Agents of another user find the system service

- **WHEN** a user in `scrim-agents` who is mapped in `identity.peers` runs `scrim run` with no scrim
  configured and no daemon of their own
- **THEN** the agent is served by the system service through `/run/scrim/api.sock`
- **AND** no private daemon is started

#### Scenario: User outside the agent group

- **WHEN** a user who is not in `scrim-agents` runs `scrim run` against the system service
- **THEN** the agent is not started

### Requirement: Host-level interception install

`scrim install --system` SHALL install the transparent mode with `--transparent` (nftables rules for
the users and control groups given with `--cover-user` and `--cover-cgroup`, loaded by a unit
independent of the scrim service, and a drop-in that turns on the transparent listener) and the DNS
override with `--dns` (a block in `/etc/hosts` and a drop-in that turns on the SNI listener on port
443), recording each change in the install manifest. It SHALL refuse to cover scrim's own user.

#### Scenario: Transparent install and uninstall

- **WHEN** a user runs `scrim install --system --transparent --cover-user agent1`, then `scrim uninstall --system --purge`
- **THEN** agent1's provider connections were redirected while installed
- **AND** after uninstall the file system and `nft list ruleset` are identical to before the install

#### Scenario: Rules outlive the service

- **WHEN** scrim.service stops while the transparent mode is installed
- **THEN** the nftables rules stay loaded and the covered users' provider connections fail

#### Scenario: Edited hosts block

- **WHEN** the scrim block in `/etc/hosts` was edited before uninstall
- **THEN** the block stays, is listed with the manual step, and the command exits non-zero

### Requirement: eBPF interception install

`scrim install --system --ebpf` SHALL install a oneshot unit that attaches the eBPF hooks to the
`--cover-cgroup` control groups at every boot, before the network and the scrim service, and the
transparent listener drop-in. It SHALL check the loader's privileges before any change and refuse a
control group that holds the scrim service. `scrim uninstall` SHALL detach each recorded control
group before removing the unit.

#### Scenario: eBPF install, reboot and uninstall

- **WHEN** a user runs `scrim install --system --ebpf --cover-cgroup agents.slice`, reboots, then `scrim uninstall --system --purge`
- **THEN** the hooks were attached to agents.slice after install and again at boot before the scrim service started
- **AND** after each boot an agent in agents.slice with no scrim configuration reaches the provider's host name through scrim, redacted
- **AND** after uninstall no hook is attached or pinned and the file system is identical to before the install
- **AND** running `scrim uninstall` again changes nothing

#### Scenario: eBPF install without privileges

- **WHEN** a process without CAP_BPF and CAP_NET_ADMIN runs `scrim install --system --ebpf`
- **THEN** the install changes nothing and names the missing privilege
- **AND** with `--dry-run` it prints the unit and the drop-in it would write

### Requirement: eBPF reattach on upgrade

`scrim install --system --ebpf` SHALL install a path unit that reloads the eBPF boot unit whenever
the installed scrim binary is replaced, so the new binary's hooks replace the old ones in place
without a reboot and without leaving a covered control group uncovered. A stopped boot unit SHALL
stay stopped. `scrim uninstall` SHALL stop the path unit before it detaches and remove both units.

#### Scenario: Binary replaced over an older attachment

- **WHEN** the installed binary is replaced while a covered control group carries an attachment that lacks the sockops and getsockopt hooks
- **THEN** status reported it lost, with the fix, and its connections failed closed until the replacement
- **AND** after the replacement it is active again without a reboot and an agent in it is redacted through scrim

#### Scenario: Binary replaced with the boot unit stopped

- **WHEN** the boot unit was stopped and the installed binary is replaced
- **THEN** the boot unit stays stopped and nothing is attached

### Requirement: eBPF attachments record their programs

The loader SHALL record the scrim version and a digest of the programs with each attachment, and
running `scrim install --system --ebpf` again SHALL reattach, in place, any covered control group
that is not attached with the running binary's programs.

#### Scenario: Install re-run over another scrim's programs

- **WHEN** a covered control group carries programs another scrim attached and the user runs the install again
- **THEN** the install reloads the boot unit, naming why, and the control group is active with this binary's programs

### Requirement: eBPF install port is the listener port

Where `interception.ebpf.port` is not set, `scrim status`, `scrim doctor` and `scrim ebpf attach`
SHALL use the port the unit installed by `scrim install --ebpf` attaches with.

#### Scenario: eBPF install with a non-default port

- **WHEN** a user runs `scrim install --system --ebpf --cover-cgroup agents.slice --transparent-port 9800`
  and sets no `interception.ebpf.port`
- **THEN** `scrim status` checks the attachment and the listener on port 9800
- **AND** with `interception.ebpf.port` set, status uses the setting instead

### Requirement: Install upgrades in place

Running `scrim install` again in the mode already installed SHALL keep the recorded changes,
replace the files whose content changed and restart the service.

#### Scenario: Upgrade in place

- **WHEN** `scrim install` is run again in the same mode with a new binary
- **THEN** the installed binary is replaced, the service is restarted and the manifest lists the
  binary once

### Requirement: Status reports the installed service

`scrim status` SHALL report the service `scrim install` set up and its state.

#### Scenario: Status reports the service

- **WHEN** `scrim status` runs on a host with an installed service
- **THEN** it reports the mode, the unit, its state and the manifest, and lists an inactive
  service as degraded

### Requirement: Complete uninstall

`scrim install` SHALL record every change it makes (units, users, groups and memberships, files and
directories it created, CA trust entries, nftables or eBPF rules, managed agent settings,
environment drop-ins), and `scrim uninstall` SHALL revert each of them, newest first, and report
anything it could not revert with the manual step.

#### Scenario: Uninstall leaves no trace

- **WHEN** scrim is installed in system or user mode, used by an agent, and uninstalled with `--purge`
- **THEN** the file system outside runtime and log directories is identical to a snapshot taken before install

#### Scenario: Uninstall reverts trust and rules

- **WHEN** a user runs `scrim uninstall` after a transparent-mode install
- **THEN** the CA is removed from every trust store it was added to and the interception rules are gone
- **AND** any item that could not be reverted is listed with the manual step to do it

### Requirement: Uninstall keeps what install did not create

`scrim uninstall` SHALL NOT remove accounts or files that existed before install, SHALL leave in
place and report a file install wrote that was changed since, and SHALL keep the state directory,
a Quadlet volume and a pulled image unless `--purge` is given.

#### Scenario: State kept without purge

- **WHEN** `scrim uninstall` runs without `--purge`
- **THEN** the state directory stays, is listed with the command to remove it, and stays in the manifest

#### Scenario: Edited file

- **WHEN** a file install wrote was edited before uninstall
- **THEN** the file stays, is listed with the manual step, and the command exits non-zero

### Requirement: Helm chart

scrim SHALL ship a Helm chart that deploys a Deployment, Service, PodDisruptionBudget and optional
HorizontalPodAutoscaler, with every scrim setting exposed through values or a config file.

#### Scenario: Install the chart

- **WHEN** an operator installs the chart with default values
- **THEN** scrim runs with readiness and liveness probes and a PodDisruptionBudget

### Requirement: Autoscaling on concurrent streams

The chart SHALL allow autoscaling on the load of proxied streams per replica, not only on CPU, using
a metric scrim exports: the open data plane connections (`scrim_dataplane_connections_active`), each
of which carries at most one stream at a time.

#### Scenario: Scale on streams

- **WHEN** open connections per replica exceed the configured target
- **THEN** the autoscaler adds replicas

#### Scenario: Connections metric without metrics

- **WHEN** the connections metric is enabled while scrim's metrics are off
- **THEN** the chart refuses to render and names `metrics.enabled`

### Requirement: Several replicas share state and events

The chart SHALL render `state.backend` and `events.backend` together from one PostgreSQL setting and
set `deployment.replicas`, and SHALL refuse more than one replica, or the autoscaler, without
PostgreSQL.

#### Scenario: Replicas on memory state

- **WHEN** the values ask for two replicas without PostgreSQL
- **THEN** the chart refuses to render and names the PostgreSQL setting

#### Scenario: Replicas on PostgreSQL

- **WHEN** the values enable PostgreSQL and the autoscaler
- **THEN** scrim's configuration has `state.backend` and `events.backend` set to postgres and
  `deployment.replicas` set to the autoscaler's maximum

### Requirement: Network policy

The chart SHALL optionally create network policies that let agent pods reach only scrim (and DNS) for
model provider traffic, and let scrim reach providers, stores and notifiers.

#### Scenario: Agent bypass blocked

- **WHEN** network policies are enabled and an agent pod connects to a provider directly
- **THEN** the connection is refused

### Requirement: Sidecar mode

The chart SHALL optionally run the full `scrim proxy` inside each agent pod on loopback instead of a
central Deployment, with an egress guard that lets only the sidecar's user open outbound
connections, and SHALL refuse sidecar mode without the guard unless it is turned off explicitly.

#### Scenario: Sidecar agent cannot bypass

- **WHEN** a pod labelled for sidecar mode starts with the egress guard
- **THEN** its agent reaches providers and tool hosts only through the in-pod scrim
- **AND** a direct connection from the agent to the provider is refused

#### Scenario: Sidecar without a guard image

- **WHEN** sidecar mode is enabled without a guard image and the guard is not turned off
- **THEN** the chart refuses to render and names the setting

### Requirement: One CA and placeholder key set per installation

Every scrim pod of an installation (replicas and sidecars) SHALL use the same interception CA and
the same placeholder keys, held in Kubernetes Secrets the chart creates once and keeps across
upgrades, or supplied by the operator. The CA's public certificate SHALL be published to every agent
namespace; its private key SHALL be mounted only into scrim containers.

#### Scenario: Upgrade keeps the CA

- **WHEN** the chart is upgraded
- **THEN** the CA certificate agents trust is unchanged

#### Scenario: Agent pods get the certificate only

- **WHEN** an agent pod is configured by the injection policy
- **THEN** it mounts the CA certificate and no container but scrim's mounts the CA key

### Requirement: Chart values hold no secrets

The chart SHALL take credentials only as references to Secrets (mounted files or environment from
Secret keys), and SHALL refuse to render when a credential field of the scrim configuration in the
values holds a literal.

#### Scenario: Literal store token

- **WHEN** the values set a store token to a literal instead of a reference
- **THEN** the chart refuses to render and names the field

### Requirement: Private upstream roots in the chart

The chart SHALL mount an operator's PEM bundle of extra upstream roots and set
`dataplane.upstream-ca-file` to it, in central and sidecar mode.

#### Scenario: Tool host with a private CA in the cluster

- **WHEN** a credential is bound to a tool host whose certificate is signed by a private CA given to
  the chart
- **THEN** the tool proxy connects to it and injects the credential

### Requirement: Agent pod identity in the chart

With Kubernetes identity on (the chart's default), the chart SHALL give every labelled agent
container a projected service account token for scrim's audience and a launcher that sends it where
scrim expects a caller's token (the password of the proxy user `k8s` and `x-scrim-session`), SHALL
let scrim create TokenReviews and nothing else, and SHALL install no policy rule that injects for
unknown callers.

#### Scenario: Agent started through the launcher

- **WHEN** an agent command in a labelled pod whose service account `identity.kubernetes.agents`
  maps runs through the launcher and sends a placeholder toward the credential's bound host
- **THEN** scrim identifies the pod's service account with TokenReview and the built-in rule injects
  the credential

#### Scenario: Agent started without the launcher

- **WHEN** the same request comes from a process started without the launcher
- **THEN** the caller is unknown and nothing is injected

#### Scenario: Token never forwarded

- **WHEN** an identified agent calls a provider through the base URL
- **THEN** neither the provider nor scrim's logs see the agent's token

### Requirement: Identity issuer in the chart

With `identity.issuer.enabled` the chart SHALL run scrim's identity issuer in central scrim, expose
its discovery and JWKS listener on a Service of its own that carries no other port, admit it in the
central NetworkPolicy, and keep generated signing keys in a directory scrim creates below a volume
root.

#### Scenario: Operator keys on several replicas

- **WHEN** the issuer is enabled on several replicas with a signing key Secret
- **THEN** every replica mounts that Secret and its configuration names it as
  `identity.issuer.signing-keys`, with no key directory

#### Scenario: Only public documents published

- **WHEN** the issuer is enabled
- **THEN** the Service `<fullname>-issuer` carries the issuer port only, the central Service does not
  carry it, and `helm test` fetches the discovery document and a JWKS with a key through it

#### Scenario: Generated keys on a single replica

- **WHEN** the issuer is enabled on one replica without a signing key Secret
- **THEN** scrim generates its keys in a directory it creates with mode 0700 inside an `emptyDir`
  (or, with `keyStore.type` pvc and a Recreate strategy, a PersistentVolumeClaim)

### Requirement: Identity issuer values checked

The chart SHALL refuse to render the issuer without a URL, without central scrim, with a plain http
URL unless the insecure-http weakening is set, with generated keys on more than one replica, and
with generated keys on a persistent volume under a rolling update.

#### Scenario: Several replicas need operator keys

- **WHEN** the issuer is enabled with more than one replica (replica count, autoscaler or the HA
  preset) and no signing key Secret
- **THEN** the chart refuses to render and names `identity.issuer.signingKeys.existingSecret`

#### Scenario: Plain http issuer URL

- **WHEN** the issuer URL is `http://` and `insecureHTTP` is off
- **THEN** the chart refuses to render

### Requirement: Edge forwarder in the chart

With `edge.enabled` in central mode the chart SHALL turn on the central scrim's edge listener with
the Service's names in its certificate and expose its port on the Service, and the central injection
policy SHALL add the edge forwarder to every labelled agent pod as a native sidecar whose startup
probe passes only once the central scrim accepts the pod's token, with `SSH_AUTH_SOCK` and
`SCRIM_API_SOCKET` pointing at it.

#### Scenario: Agent pod with the edge forwarder

- **WHEN** a pod labelled for central mode is created with `edge.enabled`
- **THEN** it starts with the forwarder sidecar and the two variables, and its agent containers
  start only after the central scrim accepted the pod

### Requirement: Edge forwarder mounts nothing secret

The injected forwarder SHALL mount only the edge CA's public certificate, the pod's identity token
and its socket volume, and the NetworkPolicies SHALL let central agent pods reach the edge port and
nothing else new.

#### Scenario: Forwarder volumes

- **WHEN** the central injection policy is rendered with `edge.enabled`
- **THEN** the forwarder container mounts no Secret, CA key or placeholder key, and verifies central
  scrim against the edge CA certificate, not the interception CA

### Requirement: Edge forwarder values checked

The chart SHALL refuse `edge.enabled` without central mode, without Kubernetes identity, with
nothing to forward, on a port another listener uses, or with a forwarded database the configuration
does not have.

#### Scenario: Edge without identity

- **WHEN** `edge.enabled` is set with `identity.kubernetes.enabled` false
- **THEN** the chart refuses to render and names the missing setting

### Requirement: Store login with the pod's service account

The chart SHALL mount a projected token with the store's audience into central scrim and every
sidecar for store Kubernetes authentication, so an installation can run with no static store
credential.

#### Scenario: No static store credential

- **WHEN** the store is configured with Kubernetes auth and the token mount is enabled
- **THEN** scrim loads its redaction set and injects credentials with no store credential in any
  Secret

### Requirement: Metrics from the chart

The chart SHALL render scrim's `metrics.*` settings from its values, SHALL refuse metrics on the pod
IP without a bearer token unless the operator sets the weakening that allows it, and SHALL ship the
alert rules and dashboard of `deploy/monitoring` unchanged.

#### Scenario: Metrics without a token

- **WHEN** metrics are enabled without a token Secret or the weakening
- **THEN** the chart refuses to render and names the token setting

#### Scenario: Bundled rules drift

- **WHEN** the chart's copy of the alert rules or dashboard differs from `deploy/monitoring`
- **THEN** the chart test fails

### Requirement: Published, signed chart

Each release SHALL publish the chart at the release version to `oci://ghcr.io/heliopsy/charts/scrim`,
signed keyless with the same workflow identity as the images, with an SPDX SBOM and SLSA provenance
attached to its digest, and SHALL verify all three from the registry before the release completes.

#### Scenario: Verify a published chart

- **WHEN** a user runs `cosign verify` on the chart digest with the release workflow identity
- **THEN** the signature verifies, and the SBOM and provenance attestations verify on the same digest

### Requirement: Closed chart values and one chart gate

The chart's values schema SHALL be generated from values.yaml and closed, so an unknown key is
refused, and one script SHALL check the chart the same way locally and in CI: generated files,
lint, schema validation with CRDs, Pod Security "restricted" for every pod the chart renders or
injects (the egress guard as the one listed exception), unit tests, the upgrade from the previous
chart, and packaging.

#### Scenario: Misspelt value

- **WHEN** the values name a key the chart does not declare
- **THEN** the chart refuses to render and names the key

#### Scenario: High availability preset

- **WHEN** `global.ha` is on without PostgreSQL
- **THEN** the chart refuses to render; with PostgreSQL it renders two replicas, a PDB keeping one,
  anti-affinity and a zone spread

#### Scenario: helm test

- **WHEN** an operator runs `helm test` on an installed release
- **THEN** test pods reach the LLM listener and the forward proxy through the Service

### Requirement: Agent pod injection policy

The chart SHALL optionally install an admission policy that configures pods carrying a documented
label to use scrim (environment, CA, MCP config, identity token), without changing agent images.
The policy SHALL use Kyverno's `policies.kyverno.io/v1` API (MutatingPolicy and ValidatingPolicy),
SHALL mutate Pods only, never the controllers that create them, and the chart SHALL document the
Kyverno versions it supports and the upgrade order from the `kyverno.io/v1` ClusterPolicy of earlier
charts.

#### Scenario: Labelled pod is configured

- **WHEN** a pod with the scrim agent label is created
- **THEN** it starts with scrim's base URLs, CA bundle and identity token in place

#### Scenario: Labelled controller left as written

- **WHEN** a Deployment whose pod template carries the scrim agent label is created
- **THEN** the Deployment is stored as written and only the pods it creates are configured

#### Scenario: Current Kyverno

- **WHEN** the chart is installed with the policy on the latest Kyverno release, which no longer
  creates or runs `kyverno.io/v1` ClusterPolicies
- **THEN** labelled pods are configured and labelled pods in unprepared namespaces are refused

#### Scenario: Labelled pod in an unprepared namespace

- **WHEN** a pod with the scrim agent label is created in a namespace the chart did not prepare
- **THEN** it is refused, rather than started without its CA, environment or network policy

#### Scenario: Configuration without the admission policy

- **WHEN** the admission policy is not installed
- **THEN** the chart provides the same environment as a ConfigMap in each agent namespace for the
  pod to reference

### Requirement: Long-running daemon

`scrim proxy` SHALL run the control plane and the supervised data plane as one service with every
configured listener, SHALL push a new data plane snapshot after every store, catalog,
configuration, policy or break-glass change, SHALL report ready only while the data plane holds a
snapshot and every listener is bound, and SHALL stop gracefully on SIGINT or SIGTERM.

#### Scenario: Value added while running

- **WHEN** a value is written to a store while the daemon runs
- **THEN** the data plane receives a snapshot containing it without a restart

#### Scenario: Not ready before the first snapshot

- **WHEN** the data plane has not yet applied a snapshot or a listener is not bound
- **THEN** the readiness endpoint fails and names the reason

#### Scenario: Repeated store credentials and retained values

- **WHEN** a store's own credential appears twice (a static token that is also the current token) or
  a rotated value is retained next to the current one
- **THEN** the data plane accepts the snapshot, the repeated value is sent once and the current
  value keeps its catalog name

#### Scenario: Graceful stop

- **WHEN** the daemon receives SIGTERM
- **THEN** it removes its sockets and info file and exits without error

### Requirement: Operator authentication on the admin API

The admin API SHALL attribute every request to an operator from the connection: on its Unix socket
only the user scrim runs as or root, by peer credentials; on a TCP listener only a request
presenting the configured `admin.token`, and the daemon SHALL refuse to start a TCP listener without
one. On the Unix socket it SHALL refuse, and audit, a peer process of an active `scrim run` session
and, while a session is active, a peer whose process tree it cannot read.

#### Scenario: Another local user

- **WHEN** a different local user connects to the admin socket
- **THEN** every operator call is refused as unauthenticated

#### Scenario: TCP without a token

- **WHEN** `admin.url` is a TCP address and `admin.token` is not set
- **THEN** the daemon refuses to start and names `admin.token`

#### Scenario: Agent of a user-level install

- **WHEN** an agent started by `scrim run`, running as the daemon's user, or a child of it without
  the session token, connects to the admin socket by its path and approves a pending approval
- **THEN** the call is refused as unauthenticated, the approval stays pending, and the refusal is
  audited with the session's ID

#### Scenario: Terminal outside any session

- **WHEN** the same user approves from a process that is not in any session's process tree
- **THEN** the approval is approved

#### Scenario: Process tree cannot be read

- **WHEN** a session is active and the peer's process, or one of its parents, cannot be looked up
- **THEN** the call is refused

#### Scenario: Reused process ID

- **WHEN** a session's root has exited and an unrelated process reused its process ID
- **THEN** that process and its children are not taken for the session

### Requirement: Tested deployment examples

The repository SHALL document every supported way to deploy scrim (workstation, systemd, cloud-init,
Ansible, podman, Kubernetes manifests, Kustomize, Helm, Flux, Argo CD) with complete example files,
and CI SHALL check each file against the scrim image built from the same commit: configs with
`scrim config validate`, Kubernetes objects against pinned schemas, units with `systemd-analyze
verify`, and the container examples by running them and sending a canary request.

#### Scenario: Example config drifts from the code

- **WHEN** an example config uses a setting the scrim of the same commit does not know
- **THEN** the deployment example check fails and names the example and the setting

#### Scenario: Container example leaks

- **WHEN** a container example is run by the smoke check and sent a canary value
- **THEN** the capture holds the placeholder and not the value, or the check fails

### Requirement: Example versions follow the release

Every scrim release version an example pins SHALL be the current release, and the release pull
request SHALL move all of them to the version it releases.

#### Scenario: Example version left behind

- **WHEN** an example names a scrim version other than the current release on a line the release
  pull request updates
- **THEN** the deployment example check fails and names the file

### Requirement: Edge CA in the chart

With `edge.enabled` the chart SHALL give the edge listener its own CA, generated once and kept
across upgrades and uninstalls or supplied as a TLS Secret, mount its key only into central scrim,
and publish its certificate to every agent namespace under a CA ConfigMap key of its own that only
the forwarder mounts and that is in neither of the agents' trust files.

#### Scenario: Edge CA published to the forwarder only

- **WHEN** the chart is rendered with `edge.enabled`
- **THEN** the CA ConfigMap of every agent namespace carries the edge CA certificate as
  `scrim-edge-ca.pem`, the forwarder mounts only that key, and agent containers do not mount it

### Requirement: Edge CA values checked

The chart SHALL refuse the interception CA's Secret as the edge CA and an edge forwarder without an
edge CA, and SHALL offer the upgrade window for forwarders that trust the interception CA only as a
value that is off by default.

#### Scenario: Interception CA Secret as the edge CA

- **WHEN** `edge.ca.existingSecret` names the interception CA's Secret
- **THEN** the chart refuses to render and names the value

### Requirement: Windows support level

On Windows, scrim SHALL run the daemon with its data plane, the TCP listeners, the stores, the
agent API, MCP and `scrim run`, and SHALL refuse to start, naming each setting and why, when the
configuration asks for a feature Windows cannot provide (docs/limitations.md, Platforms).

#### Scenario: Unsupported settings are named

- **WHEN** scrim starts on Windows with `proxy.socket` and `exec.commands` set
- **THEN** it refuses to start, and the error names both settings with the reason

#### Scenario: Defaults start

- **WHEN** scrim starts on Windows with the default configuration
- **THEN** it starts and serves the base URL and forward proxy listeners

#### Scenario: scrim run skips what Windows lacks

- **WHEN** `scrim run` starts an agent on Windows
- **THEN** it leaves `SSH_AUTH_SOCK` as it is and uses no filesystem view, and says so in its warnings

### Requirement: Data plane boundary on Windows

On Windows, the control plane SHALL run the data plane with its stdin and stdout as the boundary
connection (`scrim-dataplane --stdio`), anonymous pipes that only the two processes hold, and the
data plane SHALL exit when its stdin reaches end of file.

#### Scenario: Handshake over stdio

- **WHEN** the control plane starts the data plane on Windows
- **THEN** the handshake, snapshot and status calls run over the child's stdin and stdout, and the data plane exits when the control plane closes its end

### Requirement: Private files on Windows

Where scrim refuses a key, state or capture file or directory that other users can reach, it SHALL
on Windows decide from the owner and DACL: the owner SHALL be the user scrim runs as, SYSTEM or
Administrators, and no ACE SHALL grant access to any other account. Directories scrim creates for
such files SHALL get a protected DACL granting only the user, SYSTEM and Administrators.

#### Scenario: Directory readable by Everyone is refused

- **WHEN** the CA directory's DACL grants Everyone read access
- **THEN** scrim refuses to use it and names the account the DACL grants

### Requirement: Notarised macOS binaries

When the repository's Apple signing secrets are set, the release SHALL sign every darwin binary with
a Developer ID Application certificate (hardened runtime, secure timestamp) and have Apple notarise
it, in jobs that build no code, signing the data plane before it is embedded. When none is set, the
release SHALL publish unsigned darwin binaries with a notice, and the release notes SHALL say they are
not notarised. When only some are set, the release SHALL fail.

#### Scenario: Release without the secrets

- **WHEN** a release runs and no Apple signing secret is set
- **THEN** it publishes, and the release notes say the darwin binaries are not signed or notarised

#### Scenario: Embedded copy stays the shipped one

- **WHEN** a release with the secrets signs the darwin binaries
- **THEN** the data plane embedded in each darwin `scrim` is byte for byte the signed `scrim-dataplane` of the same release

### Requirement: Windows tested in CI

CI SHALL build scrim and run the Go and Rust unit tests on Windows for every change, and launch the
real data plane from Go over the stdio boundary. A package or test that cannot run on Windows SHALL
be excluded with the reason stated next to the exclusion.

#### Scenario: Windows job on a pull request

- **WHEN** a pull request runs CI
- **THEN** the Windows job runs both test suites and the real data plane test, and lists each excluded package with its reason

### Requirement: Client certificates in the chart

With `identity.clientCertificates.enabled` the chart SHALL have central scrim serve the LLM base URL,
forward proxy and tool proxy on TLS listeners that require a client certificate, trust only the CA bundle and
CRLs it mounts from ConfigMaps, and expose those listeners on a Service of their own carrying no
plain listener.

#### Scenario: Agent outside the cluster

- **WHEN** an agent presents a certificate issued by a CA in the configured bundle to the TLS
  listener on the `<fullname>-mtls` Service
- **THEN** scrim identifies it from the certificate, and the central Service still carries only the
  plain listeners

#### Scenario: Missing trust anchors refused

- **WHEN** the chart is rendered with client certificates on and no CA ConfigMap
- **THEN** rendering fails and names the missing value

### Requirement: Upstream proxy in the chart

With `upstreamProxy.url` the chart SHALL write `network.upstream-proxy` for central scrim and every
sidecar, reach in-cluster Services directly unless told otherwise, and take the proxy password only
from a Secret, never from values or from credentials in the URL.

#### Scenario: Cluster behind a corporate proxy

- **WHEN** the chart is rendered with a proxy URL, a username and the Secret slot `upstream-proxy`
- **THEN** central scrim and the sidecars use the proxy with that user, read the password from the
  mounted Secret, and list `.svc` and the cluster domain as no-proxy entries

#### Scenario: Credentials in the proxy URL refused

- **WHEN** `upstreamProxy.url` carries a user name and password
- **THEN** rendering fails and points to `username` and the Secret slot

### Requirement: Operator listener certificate in the chart

With client certificates on and an operator's TLS Secret given for the listener certificate, the
chart SHALL mount that Secret into central scrim only and have the TLS listeners present its
certificate, and SHALL refuse a CA's Secret in its place.

#### Scenario: Listener certificate from cert-manager

- **WHEN** the chart is rendered with a cert-manager Certificate's Secret for the listener certificate
- **THEN** central scrim mounts it and its TLS listeners present that certificate, read again on
  every refresh

#### Scenario: CA Secret refused

- **WHEN** the listener certificate Secret is the interception CA's or the edge CA's
- **THEN** rendering fails

### Requirement: TLS tool proxy listener in the chart

With client certificates on, the chart SHALL serve the tool proxy on a TLS listener that requires a
client certificate, on its own port of the `<fullname>-mtls` Service and NetworkPolicy, and SHALL
leave it off when its port is 0.

#### Scenario: Tool pointed at the tool proxy

- **WHEN** a tool outside the cluster connects to the tool proxy port of the mtls Service with a
  certificate issued by a CA in the bundle
- **THEN** scrim identifies it from the certificate

### Requirement: Revocation settings in the chart

The chart SHALL map its revocation scope and OCSP values to the client certificate settings, and
with OCSP on SHALL allow central scrim's egress to the responders unless the operator narrows it.

#### Scenario: OCSP on

- **WHEN** the chart is rendered with OCSP enabled
- **THEN** central scrim's configuration turns OCSP on and its NetworkPolicy allows egress to the
  responders

### Requirement: Per-user runtime directory

scrim SHALL keep its default sockets, daemon info file, database proxy sockets and session
directories in one per-user runtime directory: `$XDG_RUNTIME_DIR/scrim`, else on Unix
`$TMPDIR/scrim-<uid>`, else on Windows `%TEMP%\scrim`. On Unix it SHALL refuse, naming it, a
runtime directory or one below it that another user owns, that group or others can write, or that
is a symbolic link: the daemon SHALL NOT listen there and clients SHALL NOT connect there.

#### Scenario: No XDG_RUNTIME_DIR

- **WHEN** `$XDG_RUNTIME_DIR` is unset on Unix and `admin.url` is empty
- **THEN** the daemon listens on, and `scrim status` dials, `$TMPDIR/scrim-<uid>/admin.sock`, never
  a directory shared by every user

#### Scenario: Directory planted by another user

- **WHEN** the runtime directory exists but another user owns it, or its mode lets group or others
  write it
- **THEN** the daemon refuses to start, `scrim status` and `scrim approve` refuse to connect, and
  each error names the directory

#### Scenario: Explicit paths

- **WHEN** `api.socket` or `admin.url` names a path outside the runtime directory, such as the
  system service's `/run/scrim`
- **THEN** that path is used under its existing rules

### Requirement: Shared approvals signing key in the chart

Unless the configuration sets `approvals.signing-key`, the chart SHALL give every central scrim
replica the same approvals signing key from the Secret slot `approvals`: a key of at least 32 bytes
generated once and kept across upgrades and uninstalls, or a Secret the operator supplies. A key
the user's configuration sets, including one in an existing ConfigMap, SHALL win over the chart's,
and the chart SHALL refuse a configuration key together with the `approvals` slot.

#### Scenario: Generated key shared and kept

- **WHEN** the chart is installed with no `approvals.signing-key` in `config` and no
  `secrets.existing.approvals`
- **THEN** it renders a kept Secret `<fullname>-approvals` with a generated `signing-key`, mounts
  it into central scrim and sets `approvals.signing-key` to the mounted file, and an upgrade reads
  the same key back

#### Scenario: Operator key wins

- **WHEN** `config.approvals.signing-key` is set
- **THEN** the chart renders, mounts and sets no approvals key of its own

#### Scenario: Key in an existing ConfigMap wins

- **WHEN** `existingConfigMap` names a configuration that sets `approvals.signing-key`
- **THEN** the chart's reference is in a file scrim reads before that configuration, so the
  configuration's key is the one used

#### Scenario: Both sources refused

- **WHEN** `config.approvals.signing-key` and `secrets.existing.approvals` are both set
- **THEN** the chart refuses to render and names both

### Requirement: Kubernetes API reached directly behind a proxy

With `upstreamProxy.url` set to a proxy and `upstreamProxy.inClusterDirect` on, the chart SHALL
have TokenReview call the API server by the name `kubernetes.default.svc`, which the in-cluster
no-proxy entries cover, for central scrim and every sidecar.

#### Scenario: TokenReview in a cluster behind a corporate proxy

- **WHEN** the chart is rendered with `upstreamProxy.url: http://proxy.corp.example:3128` and
  Kubernetes identity
- **THEN** the configuration sets `identity.kubernetes.api-server` to
  `https://kubernetes.default.svc` and TokenReview does not go through the proxy

#### Scenario: In-cluster entries turned off

- **WHEN** `upstreamProxy.inClusterDirect` is false
- **THEN** the chart does not set the API server, and scrim uses `KUBERNETES_SERVICE_HOST` through
  the proxy unless `noProxy` names it

### Requirement: Chart maps agents explicitly by default

The chart's `identity.kubernetes.unmapped` SHALL default to `unknown`, so only service accounts
mapped in `identity.kubernetes.agents` are agents unless the operator sets `derive`.

#### Scenario: Unmapped agent pod

- **WHEN** the same request comes through the launcher from a labelled pod whose service account no
  rule maps, with the chart's defaults
- **THEN** the caller is unknown, nothing is injected, and scrim logs a warning naming the account

### Requirement: AppArmor profile for the namespace view

`scrim install --apparmor`, run as root, SHALL write `/etc/apparmor.d/scrim-<hash of the path>`, a
profile with `flags=(unconfined)` and the `userns` rule attached to the resolved path of the running
scrim binary only, load it with `apparmor_parser -r`, and record both in `/etc/scrim/apparmor.json`
so that `scrim uninstall --apparmor` unloads and removes it. Run again for the same path it SHALL
change nothing; for another path it SHALL add that path's profile.

#### Scenario: User install on Ubuntu

- **WHEN** root runs `/home/bob/.local/bin/scrim install --apparmor` on Ubuntu 24.04 with the restriction on
- **THEN** the profile for that path is loaded, bob's `scrim run` gets the namespace view and a hidden ssh key is unreadable in the session, and `scrim uninstall --apparmor` brings the refusal back

#### Scenario: Upgrade in place

- **WHEN** the binary at a path with a profile is replaced
- **THEN** the profile still applies, and `scrim install --apparmor` run again changes nothing

### Requirement: AppArmor profile install checks

`scrim install --apparmor` SHALL refuse on a kernel without the restriction, without AppArmor's
userspace, and for a path the profile cannot name literally, and SHALL point out a binary that a
user other than root can replace.

#### Scenario: Binary in the user's home

- **WHEN** the binary is owned by a user other than root
- **THEN** the install says so and how to give a root-owned copy the profile instead

### Requirement: System install writes the AppArmor profile

`scrim install --system` SHALL write and load the profile for `/usr/local/bin/scrim` when the
kernel has the restriction and AppArmor's userspace is installed, and `scrim uninstall --system`
SHALL remove it.

#### Scenario: System install

- **WHEN** `scrim install --system` runs on a kernel with the restriction
- **THEN** `/usr/local/bin/scrim` has a loaded profile that `scrim uninstall --system` unloads and removes

### Requirement: Self-update command

`scrim update` SHALL install the newest published release. `scrim update --version vX.Y.Z` SHALL
install the named release, whether it is newer or older. `scrim update --check` SHALL only report
whether a newer release exists and SHALL write nothing.

#### Scenario: Update to the newest release

- **WHEN** a user runs `scrim update` with a binary older than the newest release
- **THEN** the binary is replaced by the newest release's after its signature and checksum verify

#### Scenario: Check only

- **WHEN** a user runs `scrim update --check`
- **THEN** it reports whether a newer release exists and nothing is downloaded or written

#### Scenario: Older release

- **WHEN** a user runs `scrim update --version` with an older release
- **THEN** that release is verified and installed

### Requirement: Self-update verifies the release signature

Before downloading an archive, `scrim update` SHALL verify the keyless cosign signature in
`checksums.txt.sigstore.json` over `checksums.txt` against the Sigstore public-good trust root: a
Fulcio certificate with a signed certificate timestamp, a Rekor entry, and the release identity and
issuer of docs/install.md. A failure SHALL refuse the update with nothing written.

#### Scenario: Tampered checksums

- **WHEN** `checksums.txt` was changed after it was signed
- **THEN** the update is refused, the archive is not downloaded and the binary is unchanged

#### Scenario: Signed by another identity

- **WHEN** `checksums.txt` carries a valid Sigstore signature by a workflow other than the release workflow of Heliopsy/scrim on main or a release tag
- **THEN** the update is refused and the binary is unchanged

### Requirement: Self-update checks the archive against the signed checksums

`scrim update` SHALL install an archive only when its sha256 equals the line the verified
`checksums.txt` lists under the archive's exact name, which carries the version, operating system
and architecture.

#### Scenario: Archive does not match

- **WHEN** the archive's sha256 differs from the signed checksum, or the signed file does not list it
- **THEN** the update is refused and the binary is unchanged

### Requirement: Self-update replaces the binary atomically

`scrim update` SHALL write the new binary beside the running one and rename it over it, so an
interrupted update leaves either the old binary or the new one. On Windows it SHALL first rename
the running binary to its name with `.old` appended.

#### Scenario: Failed write

- **WHEN** the replacement cannot be written
- **THEN** the old binary is in place and no temporary file is left

### Requirement: Self-update refuses binaries it does not own

Before downloading, `scrim update` SHALL refuse when the binary's directory is not writable, when
the binary was installed with `go install`, and when it lies under a package manager prefix (the
nix store, a Homebrew Cellar, snap, flatpak, `/usr/bin`), naming the command that upgrades it.

#### Scenario: Installed with go install

- **WHEN** `scrim update` runs from a binary that `go install` built
- **THEN** it refuses before downloading and names `go install github.com/heliopsy/scrim@latest`

#### Scenario: Unwritable directory

- **WHEN** the user cannot write the binary's directory
- **THEN** it refuses before downloading anything

### Requirement: Self-update restarts the user service

After replacing the binary that a `scrim install --user` unit runs, `scrim update` SHALL restart it
with `systemctl --user try-restart scrim.service` and record the new binary's hash in the install
manifest, so `scrim uninstall` still removes it. As root, it SHALL do the same for the system unit
when it replaced `/usr/local/bin/scrim`.

#### Scenario: User service

- **WHEN** `scrim update` replaces the binary a `scrim install --user` unit runs
- **THEN** the unit is restarted if it was running and `scrim uninstall --user` still removes the binary

### Requirement: Self-update reports what it did not restart

`scrim update` SHALL print the exact command for a service it did not restart: the sudo command
for the system service when not run as root, `scrim install` for a service that runs another
binary, and `scrim install --quadlet` for a Quadlet container. It SHALL say that running
`scrim run` sessions keep the old version until restarted.

#### Scenario: System service as a user

- **WHEN** a user updates a binary while `scrim install --system` is installed
- **THEN** the output names the sudo command that upgrades the system service

### Requirement: A session refuses a daemon of another major version

When `scrim run` reuses a running daemon, it SHALL compare the daemon's major version with its own
and, when both are release versions and they differ, SHALL refuse to start the agent with an error
naming the daemon's process id, both versions and how to make the old daemon exit.

#### Scenario: 2.x daemon still running after an upgrade

- **WHEN** a 3.x `scrim run` finds a 2.x daemon running for this user
- **THEN** it refuses to start the agent and the error names the daemon's pid and version 2.x

#### Scenario: Old daemon gone

- **WHEN** the 2.x daemon has exited
- **THEN** the next 3.x `scrim run` starts its own daemon and the session starts
