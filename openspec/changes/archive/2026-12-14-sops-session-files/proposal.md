## Why

A repository that tracks its sops files under the store's `root` broke in a `scrim run` session:
scrim hid the whole root, so `git status` reported the tracked files changed, and `git stash` and
`git pull --autostash` failed with "Permission denied". Hiding the encrypted files protected
nothing: without the age key, which stays hidden, they are ciphertext, and the session could read
the same ciphertext from the repository's history.

## What Changes

- New sops store option `session-files`: `encrypted` (default) shows the files that parse as sops
  documents with valid metadata, and `.sops.yaml`, and hides every other file under the root;
  `hidden` hides the whole root or every listed file, as before.
- Collections can say which paths a key material value stands for (`KeyMaterialPaths`); the
  stores collection asks the kind, and sops registers its rule.
- docs/stores/sops.md describes the option and what a visible encrypted file allows.

## Impact

- Code: `internal/config`, `internal/stores/storeconfig`, `internal/stores/sops`.
- Specs: secret-stores.
- Behaviour: sessions see sops-encrypted files by default. `session-files: hidden` restores the
  previous view.
