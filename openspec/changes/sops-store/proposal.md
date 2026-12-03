## Why

A user who keeps their secrets in SOPS files encrypted with age, and does not want to run Vault or
OpenBao, cannot capture or generate secrets into them: the `sops` store is read-only. The store is
also defined only by a `root` directory, and `scrim run` hides that whole directory from the agent's
session, which breaks tools that read other files kept next to the secrets.

## What Changes

- New: `writable: true` on a `sops` store declares write. A write sets fields in one file and keeps
  every other value, its ciphertext, the comments, the key order and the recipients. An existing
  file is decrypted with scrim's age identity and its MAC verified before it changes; new values are
  encrypted under the file's data key with their key path as additional data, and the MAC and
  `lastmodified` are computed again. A new file gets a fresh data key for the age recipients and
  encryption rule of the `.sops.yaml` creation rule sops would use; scrim's own recipient must be
  among them. A key the encryption rule leaves unencrypted is refused. A create-only write conflicts
  when one of its fields exists. YAML, JSON, dotenv, INI and binary files are written as sops writes
  them and decrypt with `sops decrypt`.
- New: writes are atomic under `root` (temporary file, sync, rename); in a `files` store an existing
  file is rewritten in place after a synced staging copy, so the mount that hides it from running
  sessions stays. A file that changed between scrim's read and its replace is read again and the
  write starts over; scrim's own writes run one at a time.
- New: `files:` defines a store by a list of files (absolute or `~/` paths, or `{path, name}` maps),
  each referenced by its base name or `name`. List, watch and labels work per file. The collection
  field is key material as a list (`CollectionSpec.KeyMaterialLists`), so `scrim run` hides exactly
  the listed files, not their directories.
- Changed: `stores.<name>.root` is no longer required for `sops`; one of `root` and `files` is.

## Impact

- Specs: secret-stores (SOPS file source: write, files list, own-files hiding).
- Code: `internal/stores/sops` (write.go, encode.go, creation.go, backend.go), `internal/config`
  (`KeyMaterialLists`, `ExpandHome`), `internal/stores/storeconfig`, `internal/stores/internal/options`
  (`Raw`).
- Docs: docs/stores/sops.md, docs/stores/README.md (generated capability table), docs/run.md,
  docs/limitations.md.
- Upgrades: none. Existing `sops` stores stay read-only until `writable: true` is set.
