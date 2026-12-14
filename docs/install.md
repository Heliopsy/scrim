# Installing scrim

scrim ships as one file per platform: the `scrim` binary is the Go control plane with the Rust data
plane embedded, and runs the data plane as a child process (design D11). The data plane is also
published on its own as `scrim-dataplane`, for Kubernetes sidecars.

| Platform | Archive |
| --- | --- |
| Linux x86-64 | `scrim_<version>_linux_amd64.tar.gz` |
| Linux arm64 | `scrim_<version>_linux_arm64.tar.gz` |
| macOS Intel | `scrim_<version>_darwin_amd64.tar.gz` |
| macOS Apple | `scrim_<version>_darwin_arm64.tar.gz` |
| Windows x86-64 | `scrim_<version>_windows_amd64.tar.gz` |
| Windows arm64 | `scrim_<version>_windows_arm64.tar.gz` |

The Linux binaries are statically linked and need nothing from the host but the kernel. The macOS
binaries need only the base system; `scrim run` uses `/usr/bin/sandbox-exec`, which every current
macOS ships, to hide files from the agent ([run.md](run.md#seatbelt-view-macos)), and says so when
it is missing. The Windows binaries (`scrim.exe`) need Windows 10 version 1809
or Windows Server 2019 or later (for Unix sockets) and nothing else: the C runtime is linked in.
Windows supports less than Linux and macOS; see [Windows](#windows) below.
`scrim-dataplane_<version>_<os>_<arch>.tar.gz` holds the data plane alone for the same six
platforms.

Images, both multi-arch (linux/amd64, linux/arm64), distroless, non-root (UID 65532):

- `ghcr.io/heliopsy/scrim`
- `ghcr.io/heliopsy/scrim-dataplane`

Image tags are the version without the `v` (`X.Y.Z`), the minor series (`X.Y`) and `latest`.
Pre-releases (`1.1.0-rc.1`) are tagged with their exact version only and never move `latest` or
the minor series.

## What every release carries

| File | What it is |
| --- | --- |
| `*.tar.gz` | the binary, `LICENSE` and `README.md` |
| `*.tar.gz.spdx.json` | SPDX SBOM of that archive, Go and Rust dependencies both |
| `scrim_<version>_results*` | the release's leak and performance results ([below](#check-the-published-results)) |
| `scrim.rb` | Homebrew formula for the darwin and linux archives ([Homebrew](#homebrew)) |
| `checksums.txt` | SHA-256 of every archive, SBOM, result file and the formula |
| `checksums.txt.sigstore.json` | Sigstore bundle: keyless cosign signature over `checksums.txt` |

Every archive, SBOM, result file and the formula also has a SLSA build provenance attestation, stored with the
repository on GitHub. Each image is signed with cosign, has an SBOM attestation per architecture, and a build
provenance attestation in the registry.

Signatures are keyless. There is no key to download: the signing certificate is issued by Sigstore
to the release workflow `.github/workflows/release.yaml` of `Heliopsy/scrim` through GitHub's OIDC
token, and the signature is recorded in the public Rekor transparency log. Verifying means checking
that identity.

## Download and verify a binary

Needs `curl`, [`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/) 2.4 or later,
and optionally the [GitHub CLI](https://cli.github.com/) for the provenance check.

<!-- x-release-please-start-version -->
<!-- docs-test: skip: downloads a published release from GitHub -->

```sh
VERSION=3.1.0
OS=linux        # linux, darwin or windows (see Windows below)
ARCH=amd64      # amd64 or arm64
BASE=https://github.com/Heliopsy/scrim/releases/download/v$VERSION

curl -fsSLO "$BASE/scrim_${VERSION}_${OS}_${ARCH}.tar.gz"
curl -fsSLO "$BASE/checksums.txt"
curl -fsSLO "$BASE/checksums.txt.sigstore.json"
```
<!-- x-release-please-end -->

1. Check that the checksums file was signed by the scrim release workflow:

   <!-- docs-test: skip: verifies the downloaded release online with Sigstore -->

   ```sh
   cosign verify-blob \
     --bundle checksums.txt.sigstore.json \
     --certificate-identity-regexp '^https://github\.com/Heliopsy/scrim/\.github/workflows/release\.yaml@refs/(heads/main|tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?)$' \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com \
     checksums.txt
   ```

   It prints `Verified OK`. The identity names the workflow file and the ref it ran from: the
   release tag when a tag was pushed, `main` when release-please started the build.

2. Check the archive against the signed checksums:

   <!-- docs-test: skip: needs the downloaded release files -->

   ```sh
   sha256sum --check --ignore-missing checksums.txt
   # macOS: shasum -a 256 --check --ignore-missing checksums.txt
   ```

3. Check the build provenance, which ties the archive to the commit and workflow run that built it:

   <!-- docs-test: skip: verifies the downloaded release online with the GitHub CLI -->

   ```sh
   gh attestation verify "scrim_${VERSION}_${OS}_${ARCH}.tar.gz" \
     --repo Heliopsy/scrim \
     --signer-workflow Heliopsy/scrim/.github/workflows/release.yaml
   ```

   Without the GitHub CLI, download the attestation bundle and use cosign:

   <!-- docs-test: skip: downloads the attestation of the release from GitHub -->

   ```sh
   DIGEST=$(sha256sum "scrim_${VERSION}_${OS}_${ARCH}.tar.gz" | cut -d' ' -f1)
   curl -fsSL "https://api.github.com/repos/Heliopsy/scrim/attestations/sha256:$DIGEST" \
     | jq '.attestations[0].bundle' > provenance.sigstore.json
   cosign verify-blob-attestation \
     --bundle provenance.sigstore.json \
     --new-bundle-format \
     --type slsaprovenance1 \
     --certificate-identity-regexp '^https://github\.com/Heliopsy/scrim/\.github/workflows/release\.yaml@' \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com \
     "scrim_${VERSION}_${OS}_${ARCH}.tar.gz"
   ```

4. Unpack and run:

   <!-- docs-test: skip: unpacks the downloaded release into ~/.local/bin -->

   ```sh
   tar -xzf "scrim_${VERSION}_${OS}_${ARCH}.tar.gz" ./scrim
   install -m 0755 scrim ~/.local/bin/scrim
   scrim version
   ```

   To run it as a service (a systemd user or system unit, or a Quadlet container), see
   [service.md](service.md): `scrim install --user` or `sudo scrim install --system`.

   The macOS binaries are signed with a Developer ID and notarised by Apple when the release says
   so; the release notes of a release whose darwin binaries are not notarised say that. Check a
   binary with `codesign --verify --strict --verbose=2 scrim` (it names the Developer ID) and
   `spctl --assess --type execute -vv scrim`. A binary that is not notarised and was downloaded by a
   browser carries the quarantine attribute: after verifying it as above, clear it with
   `xattr -d com.apple.quarantine scrim`. A download with `curl` is not quarantined.

The SBOM for an archive is `scrim_${VERSION}_${OS}_${ARCH}.tar.gz.spdx.json`, covered by the same
signed checksums. It lists the Go modules of the control plane and the Rust crates of the embedded
data plane.

## Package managers

### mise and aqua

[mise](https://mise.jdx.dev/) installs the archive for your platform straight from the GitHub
release:

<!-- docs-test: skip: downloads a published release from GitHub -->

```sh
mise use github:Heliopsy/scrim
```

An [aqua registry](https://github.com/aquaproj/aqua-registry) entry is waiting for its pull request
(the files are in `integrations/aqua/`). Once it is merged, `aqua g -i Heliopsy/scrim` and
`mise use aqua:Heliopsy/scrim` install scrim after checking the archive against `checksums.txt`,
`checksums.txt` with cosign against the release workflow's identity, and the archive's build
provenance, the same checks as steps 1 to 3 above.

### Homebrew

Every release carries `scrim.rb`, a formula for the macOS and Linux archives of that release with
their SHA-256 from `checksums.txt`. Once the tap `Heliopsy/homebrew-tap` exists (it does not yet,
see [the maintainers' part](#for-maintainers-the-homebrew-tap)), install with:

<!-- docs-test: skip: the tap repository does not exist yet -->

```sh
brew install heliopsy/tap/scrim
```

Upgrade it with `brew upgrade scrim`: `scrim update` refuses a binary in a Homebrew Cellar.

## Upgrading

<!-- docs-test: skip: downloads a published release from GitHub -->

```sh
scrim update --check            # is there a newer release? writes nothing
scrim update                    # install the newest release
scrim update --version v2.1.0   # install a named release, older ones included
```

`scrim update` does the steps above itself. It downloads `checksums.txt` and
`checksums.txt.sigstore.json` of the release and verifies the signature in-process, with the same
identity and issuer as the `cosign verify-blob` command in step 1: the certificate must chain to
Sigstore's Fulcio, carry a certificate transparency timestamp, have its signature in the Rekor log,
and name `.github/workflows/release.yaml` of `Heliopsy/scrim` on `main` or a release tag. The
Sigstore trust root is fetched with TUF from `tuf-repo-cdn.sigstore.dev`, starting from the TUF
root built into scrim, and cached under the user cache directory (`~/.cache/scrim/sigstore-tuf` on
Linux). Only then does it download the archive for this platform and check its sha256 against the
verified file, under the archive's exact name, which carries the version. Any failure stops it
before anything is written. It does not check the build provenance (step 3); do that by hand if you
need it.

The new binary is written next to the old one and renamed over it, so an interrupted update leaves
the old binary or the new one, never a truncated file. On Windows, which does not let a running
program be replaced, the running `scrim.exe` is first renamed to `scrim.exe.old`; delete that file
once no scrim started from it is running.

What it refuses, before downloading anything:

| Binary | What to run instead |
| --- | --- |
| In a directory you cannot write (`/usr/local/bin/scrim` as a user) | `sudo /usr/local/bin/scrim update` |
| Installed with `go install` | `go install github.com/heliopsy/scrim@latest` |
| Under a package manager: Homebrew, Scoop, WinGet, mise, aqua, asdf, nix, snap, flatpak, `/usr/bin` | that package manager's upgrade, which the refusal names ([upgrading.md](upgrading.md#scrim-update-and-package-managers)) |

After the replacement it looks for the services `scrim install` set up ([service.md](service.md)):

- **User service** (`scrim install --user`) running the replaced binary: restarted with
  `systemctl --user try-restart scrim.service`, and the install manifest records the new binary so
  `scrim uninstall --user` still removes it.
- **System service** (`scrim install --system`): restarted the same way when root updated
  `/usr/local/bin/scrim` itself. Updating another copy as a user prints the command that copies it
  into place and restarts the service, `sudo <path> install --system`.
- **Quadlet container**: runs an image, which the update does not change. It prints the
  `scrim install --quadlet` command that moves the container to the new release's image.

`scrim run` sessions and a `scrim proxy` started by hand keep running the old version until you
restart them. An AppArmor profile from `scrim install --apparmor` is attached to the path, so it
still applies to the new binary.

## Ubuntu: AppArmor and the namespace view

Ubuntu 23.10 and later, 24.04 LTS included, set `kernel.apparmor_restrict_unprivileged_userns=1`:
a program may create an unprivileged user namespace only when an AppArmor profile that allows
`userns` applies to it. `scrim run` creates one for its [namespace view](run.md#namespace-view-linux),
which hides `.env` files, ssh keys and other credential files from the agent. Without a profile it
falls back to the [home mirror](run.md#home-mirror-fallback), which a tool that opens the real path
gets around, and `run.network: proxy-only` is not available. `scrim run` and `scrim doctor` say so
and print the fix for the binary you ran.

The fix is a profile for the scrim binary only, in the form Ubuntu uses for its own exceptions
(`/etc/apparmor.d/ch-run`, `/etc/apparmor.d/linux-sandbox`): `flags=(unconfined)` and `userns,`,
attached to the binary's path. scrim writes and loads it:

<!-- docs-test: skip: needs root and AppArmor -->

```sh
sudo "$(command -v scrim)" install --apparmor
scrim doctor
```

Give `sudo` the full path: its own `PATH` usually leaves out `~/.local/bin`. The profile goes to
`/etc/apparmor.d/scrim-<hash of the path>`, is loaded with `apparmor_parser -r` and is loaded again
at every boot by `apparmor.service`. `scrim uninstall --apparmor` unloads and removes it.

- **Which binary.** The profile is for the binary at the path the command ran from, symbolic
  links resolved, since that is the path AppArmor matches. `scrim run` creates the namespace itself
  and its helper is the same binary started again, so this one profile covers both.
- **Upgrades.** Replacing the binary at the same path keeps the profile.
- **A moved or second copy** has no profile: `scrim run` and `scrim doctor` name the path the
  existing profiles cover and the command for the new one. Run `scrim install --apparmor` again
  from the new path; `scrim uninstall --apparmor` removes them all.
- **A binary your user can write** (`~/.local/bin/scrim`): the profile lets whatever sits at that
  path create user namespaces, so anything running as you could put another program there and get
  the exception. `scrim install --apparmor` points this out. To keep the exception to scrim, put the
  binary where only root can write and give that path the profile:

  <!-- docs-test: skip: needs root and AppArmor -->

  ```sh
  sudo install -m 0755 ~/.local/bin/scrim /usr/local/bin/scrim
  sudo /usr/local/bin/scrim install --apparmor
  ```

- **`sudo scrim install --system`** writes the same profile for `/usr/local/bin/scrim`, the binary it
  installs, whenever the kernel has the restriction, and `scrim uninstall --system` removes it.

Turning the restriction off for the whole machine, `sudo sysctl -w
kernel.apparmor_restrict_unprivileged_userns=0` (kept across boots in a file under
`/etc/sysctl.d/`), also works, but it lifts the restriction for every program, not just scrim.

The release ships archives and images, not deb or rpm packages, so no package installs the profile.

## Windows

Download and verify the archive the same way, from Git Bash or WSL with the commands above
(`OS=windows`), or from PowerShell with `cosign.exe` and the GitHub CLI:

<!-- x-release-please-start-version -->
<!-- docs-test: skip: PowerShell on Windows, downloads a published release -->

```powershell
$VERSION = "3.1.0"; $ARCH = "amd64"   # or arm64
$BASE = "https://github.com/Heliopsy/scrim/releases/download/v$VERSION"
$ARCHIVE = "scrim_${VERSION}_windows_${ARCH}.tar.gz"
foreach ($f in $ARCHIVE, "checksums.txt", "checksums.txt.sigstore.json") {
  Invoke-WebRequest -Uri "$BASE/$f" -OutFile $f
}
cosign verify-blob --bundle checksums.txt.sigstore.json `
  --certificate-identity-regexp '^https://github\.com/Heliopsy/scrim/\.github/workflows/release\.yaml@refs/(heads/main|tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?)$' `
  --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
$want = (Select-String -Path checksums.txt -Pattern "  $ARCHIVE$").Line.Split(" ")[0]
if ((Get-FileHash $ARCHIVE -Algorithm SHA256).Hash.ToLower() -ne $want) { throw "checksum mismatch" }
gh attestation verify $ARCHIVE --repo Heliopsy/scrim --signer-workflow Heliopsy/scrim/.github/workflows/release.yaml
tar -xzf $ARCHIVE scrim.exe
New-Item -ItemType Directory -Force "$env:LOCALAPPDATA\Programs\scrim" | Out-Null
Move-Item -Force scrim.exe "$env:LOCALAPPDATA\Programs\scrim\scrim.exe"
& "$env:LOCALAPPDATA\Programs\scrim\scrim.exe" version
```
<!-- x-release-please-end -->

`tar` is part of Windows 10 and later. Add `%LOCALAPPDATA%\Programs\scrim` to your user `Path` to
run `scrim` from any shell. The Windows binaries are not Authenticode-signed, so SmartScreen may warn
about a file downloaded by a browser; the signed checksums and the provenance are what tie it to
the release.

What runs on Windows:

- `scrim proxy` (the daemon) with its embedded data plane, the stores, the policy and approvals,
  the agent API and `scrim mcp`.
- `scrim run` with the base URL and forward proxy modes, session tokens and the CA trust variables.
  Start it from a shell; there is no `scrim install` service unit on Windows yet.
- Configuration reloads through `config.watch` (on by default) or a restart: Windows has no
  `SIGHUP`, and the admin API has no reload call.

Where scrim keeps its files: when `HOME` is unset, scrim uses `%USERPROFILE%` for it, so the
configuration is `%USERPROFILE%\.config\scrim\config.yaml` and state is under
`%USERPROFILE%\.local\state\scrim` (set `XDG_CONFIG_HOME` or `XDG_STATE_HOME` to move them).
Sockets go to `%TEMP%\scrim` and the unpacked data plane to `%LOCALAPPDATA%\scrim`. Directories
scrim creates for keys and state get a DACL that grants only you, SYSTEM and Administrators, and
scrim refuses a key or state directory whose DACL grants any other account. Settings that need Unix
make scrim refuse to start, each named; [limitations.md](limitations.md#platforms) lists them.

## Check the published results

Each release attaches the leak and performance results measured on the commit it was built from,
with the linux-amd64 binaries it ships: the leak suite report, the end-to-end matrix, fuzzing time,
the latency report and the redaction benchmarks.
[leak-assurance.md](leak-assurance.md#published-results) says what each file holds and which
failures stop a release; `scrim_<version>_results.md` is the summary to read first.

They are covered by the same signed `checksums.txt` and have the same provenance as the archives, so
they are checked the same way. With `VERSION`, `BASE` and the verified `checksums.txt` from above:

<!-- docs-test: skip: downloads the results of a published release from GitHub -->

```sh
for f in $(grep -o "scrim_${VERSION}_results[^ ]*" checksums.txt); do
  curl -fsSLO "$BASE/$f"
done
sha256sum --check --ignore-missing checksums.txt
gh attestation verify "scrim_${VERSION}_results.md" \
  --repo Heliopsy/scrim \
  --signer-workflow Heliopsy/scrim/.github/workflows/release.yaml
```

Then check the outcome yourself rather than trusting the summary:

<!-- docs-test: skip: needs the downloaded result files -->

```sh
jq '{pass, summary}' "scrim_${VERSION}_results_leak-report.json"
jq -r '.[] | "\(.cell) \(.pass) gated_leaks=\(.gated_leaks)"' "scrim_${VERSION}_results_e2e-matrix.json"
```

To produce the same files on your own machine, run `scripts/release/results.sh` from a checkout of
the tag (its header lists the commands); the latency numbers will be those of your machine.

## Container images

Verify before running. The signature, the SBOM attestation and the provenance are all checked
against the registry:

<!-- x-release-please-start-version -->
<!-- docs-test: skip: verifies the published image online -->

```sh
IMAGE=ghcr.io/heliopsy/scrim:3.1.0
ID='^https://github\.com/Heliopsy/scrim/\.github/workflows/release\.yaml@refs/(heads/main|tags/v.+)$'
ISSUER=https://token.actions.githubusercontent.com

# Signature over the multi-arch index (each architecture's manifest is signed too).
cosign verify --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISSUER" "$IMAGE"

# SLSA build provenance of the index.
gh attestation verify "oci://$IMAGE" --repo Heliopsy/scrim
```
<!-- x-release-please-end -->

Each architecture has its own SBOM, attested to that architecture's manifest rather than to the
index, so look its digest up first:

<!-- docs-test: skip: reads the published image from ghcr.io -->

```sh
ARCH=amd64   # or arm64
CHILD=$(skopeo inspect --raw "docker://$IMAGE" \
  | jq -r --arg a "$ARCH" '.manifests[] | select(.platform.architecture == $a) | .digest')
cosign verify-attestation --type spdxjson \
  --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISSUER" \
  "${IMAGE%:*}@$CHILD" | jq -r .payload | base64 -d | jq .predicate
```

The image SBOM lists the base image's packages and the Go modules of `scrim`. The Rust crates of
the embedded data plane are in the SBOM of the matching release archive.

For deployments, pull by the digest `cosign verify` printed rather than by tag.

Run with rootless podman. The image works with a read-only root filesystem; state goes to the volume
at `/var/lib/scrim`, and a config file is read from `/etc/scrim/config.yaml`. With `IMAGE` from above:

<!-- docs-test: skip: runs the published image -->

```sh
podman volume create scrim-state
podman run --rm \
  --read-only \
  --cap-drop=all --security-opt=no-new-privileges \
  -v scrim-state:/var/lib/scrim \
  -v ./config.yaml:/etc/scrim/config.yaml:ro,Z \
  -p 127.0.0.1:9790:9790 \
  "$IMAGE" version
```

Use a named volume rather than a host directory: rootless podman maps the container's UID 65532 to
a subordinate UID that cannot write a directory owned by your user.

`scrim` starts its data plane from memory (`memfd_create`). Where the kernel forbids executing
memfds (`vm.memfd_noexec=2`), it falls back to a hash-checked file under `$XDG_RUNTIME_DIR/scrim`,
or `~/.cache/scrim` without `$XDG_RUNTIME_DIR` (on the state volume in the image). To keep it on a
tmpfs, give it one owned by the container user and point `XDG_RUNTIME_DIR` at it, for example
`--tmpfs /run/scrim:rw,exec,mode=0700,U -e XDG_RUNTIME_DIR=/run/scrim` (`U` chowns it to the
container user; podman 4.9 rejects `uid=`).

To run the image as a service, `scrim install --quadlet` writes a Quadlet unit for it
([service.md](service.md)).

The data plane image runs stateless and needs no volume:

<!-- x-release-please-start-version -->
<!-- docs-test: skip: runs the published image -->

```sh
podman run --rm --read-only --cap-drop=all ghcr.io/heliopsy/scrim-dataplane:3.1.0 --version
```
<!-- x-release-please-end -->

## Containers: seccomp and the namespace view

`scrim run` inside a container (a dev container, a Coder workspace, a Kubernetes pod an agent runs
in) creates the same user, mount and network namespaces as on a host. Whether the container may
create them depends on its seccomp profile, not on its capabilities:

| Container runtime and seccomp profile | `scrim run` gets |
| --- | --- |
| podman, its default profile (also with `--cap-drop=all --security-opt=no-new-privileges`) | the namespace view and the `scrim` network |
| Docker's default profile (Docker Engine, Docker Desktop, dev containers on Docker) | the home mirror and the open network |
| containerd's default profile (Kubernetes `RuntimeDefault`), derived from Docker's (not tested) | expect the home mirror and the open network |
| Docker's default profile plus the rule below | the namespace view and the `scrim` network |
| `seccomp=unconfined` | the namespace view and the `scrim` network |

Tested with rootless podman 4.9.3 on kernel 6.17, once with podman's profile and once with Docker's
default profile (`moby/profiles` seccomp v0.3.0) passed with `--security-opt seccomp=<file>`.
Docker's profile lets a container without `CAP_SYS_ADMIN` call `clone` only without namespace
flags, refuses `unshare`, `setns`, `mount` and the new mount calls, and answers `clone3` with
`ENOSYS`. No order of calls gets around it: creating the user namespace first is refused as well,
and the filter, fixed when the container starts, would still refuse the mount namespace and the
mounts inside it.

`scrim run` and `scrim doctor` recognise the filter and say that it refuses new namespaces, with
the fix. `scrim run` then refuses to start the agent (exit 125), also with the defaults
(`run.fs-view: auto`, `run.network: auto`), and `scrim doctor` fails `run-fs-view` and
`run-network`. To start the session anyway with the home mirror and the open network, set the
weakening setting `run.allow-degraded` (`--run-allow-degraded`, `SCRIM_RUN_ALLOW_DEGRADED=true`);
the session then prints the reason and the fix before the agent starts. A system config file can
lock it off with `enforce: [run.allow-degraded]` ([configuration.md](configuration.md#enforcing-settings)).

To get the namespace view back, pick one:

- **Run the container with podman.** Its default profile allows unprivileged namespaces; nothing
  else changes.
- **Add the namespace calls to Docker's default profile** and give the container that profile.
  The added rule lets processes in the container create user namespaces and mount inside them, as
  podman's default profile does; the kernel still gives them no privilege outside their own
  namespaces. It does widen what a process in the container can ask of the kernel.

  <!-- docs-test: skip: downloads Docker's profile from GitHub -->

  ```sh
  curl -fsSLo docker-default.json \
    https://raw.githubusercontent.com/moby/profiles/4b8214fc4971e06172938a1f1554ccff6647ee80/seccomp/default.json
  jq '.syscalls += [{"names": ["clone", "unshare", "mount", "umount2", "open_tree", "move_mount",
      "mount_setattr"], "action": "SCMP_ACT_ALLOW", "comment": "scrim run: user, mount and network namespaces"}]' \
    docker-default.json >scrim-seccomp.json
  ```

  Then `docker run --security-opt seccomp=scrim-seccomp.json ...`, or in a dev container
  `"runArgs": ["--security-opt", "seccomp=${localWorkspaceFolder}/.devcontainer/scrim-seccomp.json"]`
  in `devcontainer.json`. In Kubernetes, copy the file to each node's
  `/var/lib/kubelet/seccomp/profiles/scrim.json` (or with the Security Profiles Operator) and set
  the pod's `securityContext.seccompProfile` to `type: Localhost` and
  `localhostProfile: profiles/scrim.json`.
- **`--security-opt seccomp=unconfined`** (Kubernetes `type: Unconfined`) drops the filter
  altogether. It works, and weakens the whole container far more than the rule above.

Adding `CAP_SYS_ADMIN` also makes Docker's profile allow the calls, but the capability gives the
container much more than scrim needs. envbuilder ignores `securityOpt` and `runArgs`, so workspaces
it builds keep the runtime's default profile. gVisor, Kata Containers, Codespaces and hosts with
Ubuntu's AppArmor restriction inside the container are not tested.

## For maintainers: macOS signing and notarisation

The release workflow signs and notarises the darwin binaries when five repository secrets are set
(Settings, Secrets and variables, Actions, Repository secrets). With none set, the release still
publishes; its darwin binaries are unsigned, the workflow prints a notice, and the release notes say
they are not notarised. With only some set, the release fails and names the missing ones. Only the
two macOS signing jobs, which build nothing, receive them.

| Secret | What it holds |
| --- | --- |
| `APPLE_DEVELOPER_ID_P12` | base64 of a `.p12` file with the **Developer ID Application** certificate and its private key |
| `APPLE_DEVELOPER_ID_P12_PASSWORD` | the password the `.p12` was exported with |
| `APPLE_NOTARY_API_KEY` | base64 of the App Store Connect API key file (`AuthKey_<KEYID>.p8`) |
| `APPLE_NOTARY_API_KEY_ID` | that key's ID (10 characters, shown next to the key) |
| `APPLE_NOTARY_API_ISSUER_ID` | the issuer ID shown above the key list (a UUID) |

To create them (needs an Apple Developer Program membership; the Account Holder creates the
certificate):

1. On a Mac, Keychain Access, Certificate Assistant, Request a Certificate From a Certificate
   Authority, saved to disk. At developer.apple.com, Certificates, Identifiers & Profiles,
   Certificates, add a **Developer ID Application** certificate (G2 Sub-CA) from that request,
   download it and open it so it lands in your login keychain next to its private key.
2. In Keychain Access, select the certificate with its key, Export, format Personal Information
   Exchange (.p12), with a strong password. Then `base64 -i DeveloperID.p12 | pbcopy` and paste it as
   `APPLE_DEVELOPER_ID_P12`; the password is `APPLE_DEVELOPER_ID_P12_PASSWORD`. Delete the `.p12`
   file afterwards.
3. At App Store Connect, Users and Access, Integrations, App Store Connect API, Team Keys, generate a
   key with the **Developer** role. Download `AuthKey_<KEYID>.p8` (it can be downloaded once),
   `base64 -i AuthKey_<KEYID>.p8 | pbcopy` into `APPLE_NOTARY_API_KEY`, and copy the key ID and the
   issuer ID into the other two secrets.
4. Dispatch the release workflow on a pre-release tag and check that the "Sign and notarise the
   darwin binaries" job reports `Accepted`.

`scripts/release/macos-sign.sh` holds the steps: a temporary keychain, `codesign` with the hardened
runtime and a secure timestamp, `notarytool submit --wait`. The data planes are signed before they
are embedded, so the copy inside `scrim` stays byte for byte the shipped `scrim-dataplane`. Signed
darwin binaries carry Apple's timestamp and are not byte-reproducible; the reproducibility check
covers linux-amd64. Bare executables cannot carry a stapled ticket, so Gatekeeper looks the
notarisation up online the first time a downloaded binary runs.

## For maintainers: Artifact Hub

The chart is published only as `oci://ghcr.io/heliopsy/charts/scrim`. Its listing on
[Artifact Hub](https://artifacthub.io/) reads the chart's `artifacthub.io/*` annotations
(`deploy/helm/scrim/Chart.yaml`) and, for the repository, `deploy/helm/scrim/artifacthub-repo.yml`,
which the release workflow's chart job pushes to the tag `artifacthub.io` of the chart repository
(`scripts/release/chart.sh metadata` and `push-metadata`, with oras). The tag is not a semver, so
`helm pull --version` ranges, the Flux `OCIRepository` semver filter and Renovate ignore it. The
chart's cosign signature needs no `artifacthub.io/signKey` (that annotation names a PGP key for
`.prov` files); Artifact Hub finds the signature in the registry and shows the chart as signed.
Pre-releases are packaged with `artifacthub.io/prerelease: "true"`.

To list it:

1. Sign in at artifacthub.io (optionally create an organisation such as `heliopsy` first and add
   the repository under it). In the control panel, Repositories, Add: kind **Helm charts**, a name
   such as `scrim`, URL `oci://ghcr.io/heliopsy/charts/scrim`. Artifact Hub indexes the semver tags
   on its next run.
2. Copy the repository ID from its card in the control panel. In GitHub, Settings, Secrets and
   variables, Actions, Variables, set `ARTIFACTHUB_REPOSITORY_ID` to it. To claim ownership too,
   set `ARTIFACTHUB_OWNER_EMAIL` to the email you sign in to Artifact Hub with (and
   `ARTIFACTHUB_OWNER_NAME` if the owner should not be listed as Heliopsy). These are variables,
   not secrets: the file they go into is public in the registry.
3. The next release pushes the metadata; for a release that is already out, dispatch the release
   workflow with its tag and `chart-only`. The verified publisher mark appears when Artifact Hub
   next processes the repository; it reindexes an OCI repository when a new version appears.
4. Optional, after the verified publisher mark: request the official status with Artifact Hub's
   issue template (the publisher owns the software and the chart has documentation).

## For maintainers: the Homebrew tap

The release builds the formula (`scripts/release/homebrew.sh`, from
`integrations/homebrew/scrim.rb.tmpl` and `checksums.txt`) and publishes it as `scrim.rb`; it is in
the signed `checksums.txt` and has build provenance. Nothing is pushed to a tap. To offer
`brew install heliopsy/tap/scrim`:

1. Create the public repository `Heliopsy/homebrew-tap` (the `homebrew-` prefix is what makes
   `brew tap heliopsy/tap` find it), with a `Formula/` directory. `brew tap-new heliopsy/tap` writes
   a starting layout with a CI workflow.
2. Per release, verify the release's `checksums.txt` (step 1 of
   [Download and verify a binary](#download-and-verify-a-binary)), check `scrim.rb` against it, and
   commit it as `Formula/scrim.rb`.

Automating step 2 needs write access to another repository, which the release workflow's
`GITHUB_TOKEN` does not have. The planned shape, not built yet: a separate job after `verify`, with
no other permissions, that takes a token from a GitHub App installed only on the tap
(`actions/create-github-app-token`, App ID as a variable and the private key as a secret), downloads
and verifies `scrim.rb` from the published release, and opens a pull request on the tap.

## Build from source

Needs Go and Rust at the versions in `go.mod` and `rust-toolchain.toml`, `git`, GNU `tar`, and for a
release-identical build `cargo-auditable` (`cargo install --locked cargo-auditable`). Linux builds
target musl; on Debian and Ubuntu install `musl-tools`.

<!-- x-release-please-start-version -->
<!-- docs-test: skip: clones and builds a release; the release workflow's reproduce job runs it -->

```sh
git clone https://github.com/Heliopsy/scrim
cd scrim
git checkout v3.1.0
just release-build linux-amd64       # dist/bin/linux-amd64/{scrim,scrim-dataplane}
```
<!-- x-release-please-end -->

`just release-build` runs `scripts/release/dataplane.sh` for the platform, then
`scripts/release/controlplane.sh`, which embeds that data plane into the Go build. The scripts are
what the release workflow runs, so the binaries are byte-identical to the released ones when built
from the tag on the same platform with the same toolchains. The release pipeline itself checks this
on every release by rebuilding linux-amd64 on a second runner and comparing.

To compare a local build with a release:

<!-- x-release-please-start-version -->
<!-- docs-test: skip: needs a release archive and a release build -->

```sh
just release-build linux-amd64
tar -xzf "scrim_3.1.0_linux_amd64.tar.gz" -O ./scrim | sha256sum
sha256sum dist/bin/linux-amd64/scrim
```
<!-- x-release-please-end -->

Container images are assembled from the built binaries, never compiled inside the container, so
they too are reproducible from the same binaries:

<!-- docs-test: skip: builds release binaries and images -->

```sh
just release-build linux-amd64 linux-arm64   # arm64 needs an arm64 host or a cross linker
just release-image scrim                     # localhost/scrim-rel/scrim:<version>
```
