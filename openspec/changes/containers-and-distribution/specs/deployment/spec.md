## ADDED Requirements

### Requirement: agent-sandbox example

The repository SHALL ship a kubernetes-sigs/agent-sandbox example whose SandboxTemplate gives its
pods the central-mode environment, the scrim CA and an identity token without Kyverno, refuses
environment from claims, and sets a NetworkPolicy that allows egress only to scrim and DNS. The
deployment example check SHALL validate it against schemas generated from the CRDs of the pinned
agent-sandbox release.

#### Scenario: Warm pool pod before a claim

- **WHEN** a SandboxWarmPool of the template creates a pod before any SandboxClaim exists
- **THEN** the pod already has the scrim environment, CA and token, and its NetworkPolicy allows no
  egress but scrim's ports and DNS

#### Scenario: Example drifts from the API

- **WHEN** the example uses a field the pinned agent-sandbox CRDs do not define
- **THEN** the deployment example check fails

### Requirement: Dev Container Feature installs a verified binary

The Dev Container Feature source SHALL install only the scrim release binary for linux amd64 or
arm64, after cosign verifies `checksums.txt` against the release workflow identity and the archive
matches it, with a cosign pinned by sha256 when the image has none. It SHALL set no entrypoint,
lifecycle hook, security option or privilege, and SHALL skip the signature check only when its
`skipSignatureCheck` option is set, with a warning.

#### Scenario: Tampered archive

- **WHEN** the archive does not match its line in the signed `checksums.txt`
- **THEN** the install fails naming both sums and installs nothing

### Requirement: Artifact Hub metadata for the chart

The chart SHALL carry Artifact Hub annotations for its licence, category, links and images, marked
as a pre-release exactly when packaged at a pre-release version. When the Artifact Hub repository ID
or owner is configured, each release SHALL push the repository metadata to the tag `artifacthub.io`
of the chart's OCI repository with Artifact Hub's media types.

#### Scenario: Metadata beside the chart versions

- **WHEN** a release runs with the repository ID configured
- **THEN** the `artifacthub.io` tag holds the metadata layer with that ID, and a semver range still
  resolves the newest chart version

### Requirement: Homebrew formula release asset

Each release SHALL publish `scrim.rb`, a Homebrew formula for its darwin and linux archives on amd64
and arm64 with each sha256 taken from `checksums.txt`, listed in the signed `checksums.txt` and with
build provenance. The release SHALL fail when the published formula differs from one rendered from
the published checksums.

#### Scenario: Formula matches the signed checksums

- **WHEN** a user verifies `checksums.txt` with cosign and checks `scrim.rb` against it
- **THEN** the check passes, and every sha256 in `scrim.rb` equals the line of the archive its URL
  names

### Requirement: aqua registry entry

The repository SHALL hold an aqua registry entry for scrim that verifies the archive against
`checksums.txt`, the cosign bundle of `checksums.txt` against the release workflow identity, and the
archive's GitHub artifact attestation from the release workflow.

#### Scenario: Wrong signer

- **WHEN** aqua installs scrim with an attestation or signature from another workflow
- **THEN** the install fails
