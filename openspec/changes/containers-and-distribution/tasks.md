# Tasks

## 1. Seccomp

- [x] 1.1 Reproduce with rootless podman and Docker's default profile (moby/profiles seccomp v0.3.0): namespace view and scrim network under podman's profile, home mirror and open network under Docker's; verify: `scrim doctor` and `scrim run -- id` in `ubuntu:24.04` under both
- [x] 1.2 Try other sequences under Docker's profile (unshare user then mount, clone3, the new mount API); verify: none works (all refused by the filter), so the clone stays as it is
- [x] 1.3 Name the seccomp filter and its fix in the probe's reason; verify: `TestProbeUnderDockerSeccompProfile` (a Docker-like filter on the test binary, in and out of a container), `TestSeccompBlocksNamespacesUnfiltered`, `TestUnavailableAppArmor`
- [x] 1.4 `scrim doctor` output; verify: `go test ./internal/status/` golden `run-fs-view-seccomp`
- [x] 1.5 Docs: docs/install.md "Containers: seccomp and the namespace view", docs/limitations.md
- [x] 1.6 Refuse by default under the filter, `run.allow-degraded` (flag, env, `enforce:`) starts the weaker session; verify: `TestSeccompDegradedNeedsAllowDegraded`, goldens `run-fs-view-seccomp` and `run-fs-view-seccomp-allowed`, e2e `TestRunUnderDockerSeccompProfile` (default refuses, the setting starts degraded with the warning, no filter gives the namespace view and scrim network either way), failing first with the refusal removed
- [x] 1.7 Docs for the change: docs/run.md "Failing closed", docs/install.md, docs/limitations.md, docs/kubernetes.md, the Feature and agent-sandbox READMEs; `just config-docs`, `just cli-docs`

## 2. Examples

- [x] 2.1 agent-sandbox SandboxTemplate, SandboxWarmPool, SandboxClaim and NetworkPolicy in deploy/examples/kubernetes/agent-sandbox; verify: kubeconform -strict against schemas generated from the v1.0.14 CRDs (Valid: 3), an unknown field fails
- [x] 2.2 Dev Container Feature source in integrations/devcontainer-feature; verify: install.sh in ubuntu:24.04, debian:13 and alpine under podman against v3.1.0 (cosign and sha256), tampered archive, checksums and identity refused, `devcontainer features test` under podman
- [ ] 2.3 Owner: create Heliopsy/devcontainer-features, publish, make the packages public, containers.dev index PR
- [ ] 2.4 Live: the example on kind, warm pool adoption and a refused direct connection

## 3. Distribution

- [x] 3.1 Artifact Hub annotations and the `artifacthub.io` metadata push in the chart job; verify: push to a local registry, media types, semver range still resolves the chart, `verify.sh`
- [x] 3.2 Homebrew formula rendered by package.sh, covered by checksums and provenance, re-rendered in the verify job; verify: rendered from v3.1.0 checksums, `brew style`, `brew audit --strict --online`, `brew install` and `brew test` in a homebrew/brew container
- [x] 3.3 aqua registry entry; verify: `aqua update-checksum` (cosign Verified OK), `aqua install` with attestation check for 0.1.0, 1.0.0, 1.1.0 and 3.1.0; wrong identity and signer workflow refused
- [ ] 3.4 Owner: Artifact Hub listing and `ARTIFACTHUB_REPOSITORY_ID`, Heliopsy/homebrew-tap, the aqua-registry PR
