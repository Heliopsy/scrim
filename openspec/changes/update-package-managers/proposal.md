## Why

`scrim update` refused a binary in a Homebrew Cellar, the nix store, snap, flatpak and the distro
paths, but replaced one that Scoop, WinGet, mise, aqua, asdf or a Homebrew cask installed. scrim is
now packaged in Heliopsy/scoop-bucket and Heliopsy/homebrew-tap, and users install it with mise
(`github:Heliopsy/scrim`) and aqua. Overwriting a binary another tool owns leaves that tool's
records describing a file that is no longer there, and its next upgrade silently reverts the
update. The refusal also named the owner only loosely ("your distribution's package manager") and
matched Windows paths only on Windows.

## What Changes

- `scrim update` refuses a binary under Homebrew (`/Cellar/`, `/Caskroom/`,
  `/home/linuxbrew/.linuxbrew/`), Scoop (`\scoop\apps\`), WinGet (`\WinGet\Packages\`,
  `\WinGet\Links\`), mise (`/mise/installs/` or `installs/` under `MISE_DATA_DIR`), aqua
  (`/aquaproj-aqua/` or `AQUA_ROOT_DIR`), asdf (`/.asdf/installs/` or `installs/` under
  `ASDF_DATA_DIR`), as well as nix, snap, flatpak and the system paths (`/usr/bin`, `/usr/lib`,
  `/usr/libexec`, `/bin`) it already refused.
- The refusal names the package manager and its upgrade command.
- Backslashes are normalised before matching and directory names are matched without regard to
  case, so a Windows path is recognised on any platform.

## Impact

- Specs: `deployment` (Self-update refuses binaries it does not own; new: Self-update names the
  package manager that owns the binary).
- Code: `internal/selfupdate` (`Detect` returns the owning package manager), `internal/cli/update.go`.
- Docs: `docs/upgrading.md`, `docs/install.md`.
