## ADDED Requirements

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
