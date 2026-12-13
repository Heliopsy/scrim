## Why

Upgrading scrim means repeating the manual download and `cosign verify-blob` steps of
docs/install.md, or skipping the verification. A user who skips it installs whatever the download
host serves. A `scrim update` that verifies the same signature the docs ask for makes the safe path
the short one.

## What Changes

- New `scrim update`: installs the newest release, `--check` only reports whether a newer one
  exists and writes nothing, `--version vX.Y.Z` installs a named release, older ones included.
- It downloads `checksums.txt` and `checksums.txt.sigstore.json` of the release and verifies the
  keyless cosign signature in-process with sigstore-go: the certificate chains to Fulcio, carries an
  SCT, the signature is in Rekor, and the identity is the release workflow of `Heliopsy/scrim` (the
  same regular expression and issuer as docs/install.md). The Sigstore public-good trust root is
  fetched through TUF from the TUF root embedded in sigstore-go. Then the archive for this OS and
  architecture is downloaded and its sha256 checked against the verified file. Any failure refuses
  the update with nothing written.
- The new binary is written beside the old one and renamed over it. On Windows the running binary
  is renamed to `scrim.exe.old` first.
- Refused before downloading: a directory the user cannot write, a binary installed with
  `go install`, and a binary under a package manager prefix (nix store, Homebrew Cellar, snap,
  flatpak, `/usr/bin`); the refusal names the command to use instead.
- After replacing: a `scrim install --user` service running the replaced binary is restarted
  (`systemctl --user try-restart`), and its install manifest records the new binary's hash so
  `scrim uninstall` still removes it. The system service is restarted when root updated
  `/usr/local/bin/scrim`; otherwise the exact `sudo` command is printed. A Quadlet container gets
  the `scrim install --quadlet` command that moves it to the new image. The output says running
  `scrim run` sessions keep the old version until restarted.

## Impact

- Affected specs: deployment (new requirements).
- Affected code: new `internal/selfupdate`; `internal/cli/update.go`; `internal/install/update.go`
  (find installed services from their unit files, update a manifest entry).
- New dependency: `github.com/sigstore/sigstore-go` v1.4.1 (and its transitive modules: rekor,
  go-tuf v2, certificate-transparency-go, protobuf-specs). The stripped linux/amd64 control plane
  grows by about 3.9 MB (76.0 MB to 79.9 MB, about 5 %).
- Docs: install.md (Upgrading), service.md, README quick start, CLI reference.
