## MODIFIED Requirements

### Requirement: Self-update refuses binaries it does not own

Before downloading, `scrim update` SHALL refuse when the binary's directory is not writable, when
the binary was installed with `go install`, and when its resolved path lies where a package manager
keeps what it installs: Homebrew (`/Cellar/`, `/Caskroom/`, `/home/linuxbrew/.linuxbrew/`), Scoop
(`/scoop/apps/`), WinGet (`/WinGet/Packages/`, `/WinGet/Links/`), mise (`/mise/installs/`, or
`installs/` under `MISE_DATA_DIR`), aqua (`/aquaproj-aqua/`, or under `AQUA_ROOT_DIR`), asdf
(`/.asdf/installs/`, or `installs/` under `ASDF_DATA_DIR`), the nix store, snap, flatpak, and the
system paths `/usr/bin`, `/usr/lib`, `/usr/libexec` and `/bin`. Backslashes SHALL be treated as path
separators and directory names that may sit under any prefix SHALL match regardless of case. The
refusal SHALL name the package manager and the command that upgrades scrim through it. A directory
whose name only resembles one of these, such as `/srv/aquarium/` or `/srv/mise-notes/`, SHALL NOT
be refused.

#### Scenario: Installed with go install

- **WHEN** `scrim update` runs from a binary that `go install` built
- **THEN** it refuses before downloading and names `go install github.com/heliopsy/scrim@latest`

#### Scenario: Unwritable directory

- **WHEN** the user cannot write the binary's directory
- **THEN** it refuses before downloading anything

#### Scenario: Installed with a package manager

- **WHEN** `scrim update` runs from `C:\Users\ada\scoop\apps\scrim\current\scrim.exe`
- **THEN** it refuses before downloading, names Scoop and `scoop update scrim`

#### Scenario: Package manager data directory moved

- **WHEN** `MISE_DATA_DIR` is `/srv/tools/mise` and the binary is under `/srv/tools/mise/installs/`
- **THEN** it refuses before downloading and names mise and its upgrade command

#### Scenario: Name that only resembles a package manager's

- **WHEN** the binary is `/srv/aquarium/scrim` and `AQUA_ROOT_DIR` is `/srv/aqua`
- **THEN** it is not refused as managed
