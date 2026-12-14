## MODIFIED Requirements

### Requirement: Self-update refuses binaries it does not own

Before downloading, `scrim update` SHALL refuse when the binary's directory is not writable, when
the binary was installed with `go install`, and when its resolved path lies where a package manager
keeps what it installs, naming the command that upgrades it.

#### Scenario: Installed with go install

- **WHEN** `scrim update` runs from a binary that `go install` built
- **THEN** it refuses before downloading and names `go install github.com/heliopsy/scrim@latest`

#### Scenario: Unwritable directory

- **WHEN** the user cannot write the binary's directory
- **THEN** it refuses before downloading anything

## ADDED Requirements

### Requirement: Self-update names the package manager that owns the binary

`scrim update` SHALL recognise Homebrew, Scoop, WinGet, mise, aqua, asdf, nix, snap, flatpak and the
system package manager by the resolved path of the binary, including data directories moved by
`MISE_DATA_DIR`, `AQUA_ROOT_DIR` and `ASDF_DATA_DIR`. It SHALL treat backslashes as separators,
match directory names regardless of case, and name the package manager and its upgrade command in
the refusal.

#### Scenario: Installed with a package manager

- **WHEN** `scrim update` runs from `C:\Users\ada\scoop\apps\scrim\current\scrim.exe`
- **THEN** it refuses before downloading, names Scoop and `scoop update scrim`

#### Scenario: Package manager data directory moved

- **WHEN** `MISE_DATA_DIR` is `/srv/tools/mise` and the binary is under `/srv/tools/mise/installs/`
- **THEN** it refuses before downloading and names mise and its upgrade command

#### Scenario: Name that only resembles a package manager's

- **WHEN** the binary is `/srv/aquarium/scrim` and `AQUA_ROOT_DIR` is `/srv/aqua`
- **THEN** it is not refused as managed
