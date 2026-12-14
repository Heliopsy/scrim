## Why

Inside a container under Docker's default seccomp profile (Docker Engine, Docker Desktop, dev
containers on Docker, and Kubernetes `RuntimeDefault`, which containerd derives from it), `scrim run`
cannot create its user, mount and network namespaces and falls back to the home mirror and the open
network. It says so, but blames "creating a user namespace is not allowed" in general, and `scrim
doctor` advises allowing user namespaces on the host, which does not help: the container's seccomp
profile refuses them. Under podman's default profile both work. No other order of the namespace
calls works under Docker's profile: it refuses `unshare` and `setns`, `clone` with any namespace
flag, `mount` and the new mount calls, and answers `clone3` with `ENOSYS`.

scrim also has no ready way into the channels its users look in: no agent-sandbox example, no Dev
Container Feature, no Artifact Hub metadata on the chart's OCI repository, no Homebrew formula and
no aqua registry entry.

## What Changes

- `scrim run`, `scrim status` and `scrim doctor` recognise a seccomp filter that refuses new
  namespaces and name it, with the fix: podman's default profile, a profile that adds the namespace
  calls, or starting outside the filtering sandbox.
- **Behaviour change:** under such a filter `scrim run` now refuses to start the agent (exit 125)
  also with `run.fs-view: auto` and `run.network: auto`, where it used to start it with the home
  mirror and the open network and only warn. The new weakening setting `run.allow-degraded`
  (`--run-allow-degraded`, off by default, lockable with `enforce:`) starts that weaker session with
  the warning. Other causes of a missing namespace (AppArmor, `user.max_user_namespaces=0`) keep
  falling back as before. `scrim doctor` fails `run-fs-view` and `run-network` under the filter
  unless the setting is on.
- Docs: the container seccomp matrix and fixes in docs/install.md, the limitation in
  docs/limitations.md.
- New examples: a kubernetes-sigs/agent-sandbox `SandboxTemplate` with a NetworkPolicy, checked by
  the deployment example job; a Dev Container Feature source with its test and a publishing workflow
  prepared for a repository that does not exist yet.
- Release: the chart's OCI repository gets Artifact Hub repository metadata at the `artifacthub.io`
  tag, the chart gets more Artifact Hub annotations, and every release uploads a Homebrew formula
  rendered from its checksums for a future `Heliopsy/homebrew-tap`.
- New: an aqua registry entry under `integrations/aqua/` ready for `aquaproj/aqua-registry`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `credential-injection`: seccomp filter diagnosed where the namespace view is reported.
- `deployment`: agent-sandbox and Dev Container examples, Artifact Hub metadata, Homebrew formula
  asset, aqua registry entry.
