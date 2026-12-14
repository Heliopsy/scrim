# scrim update

<!-- Generated from the command tree by `just cli-docs`. Do not edit. -->

Global flags are listed in [the CLI reference](README.md#global-flags).

## scrim update

Replace this binary with the newest signed release, or a named one.

```text
scrim update [--check] [--version vX.Y.Z] [flags]

Downloads the release archive for this platform with checksums.txt and its Sigstore bundle, verifies the keyless cosign
signature over checksums.txt (issued to the release workflow of Heliopsy/scrim through GitHub Actions' OIDC issuer,
checked against the Sigstore public-good trust root fetched through TUF), checks the archive's sha256 against it, and
writes the new binary beside this one and renames it over it. Any failure stops it before anything is written.

Refused before downloading: a directory this user cannot write, a binary installed with go install, and a binary a
package manager owns (Homebrew, Scoop, WinGet, mise, aqua, asdf, nix, snap, flatpak, /usr/bin and /usr/lib); the refusal
names the package manager and its upgrade command.

Afterwards a user service of `scrim install --user` that runs this binary is restarted (systemctl --user try-restart);
for the system service the command prints what to run as root, and for a Quadlet container the install command that
moves it to this release's image. Running `scrim run` sessions and a `scrim proxy` started by hand keep the old version
until they are restarted.

See docs/install.md.

Examples:
  scrim update
  scrim update --check
  scrim update --version v2.1.0
```

Flags:

```text
      --check[=true|false]   only report whether a newer release exists; write nothing
      --version string       install this release instead of the newest, older ones included (vX.Y.Z)
```
