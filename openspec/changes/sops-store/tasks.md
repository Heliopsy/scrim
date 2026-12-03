# Tasks

## 1. Writable sops store

- [x] 1.1 Encryption and emission: AES-256-GCM with a 32-byte IV and the key path as additional data, MAC over the new document, YAML (indent 4) and JSON (tab) as sops emits them, dotenv and INI edited line by line; verify: `TestWriteKeepsTheRest` (all four formats, untouched ciphertext kept, both recipients still decrypt)
- [x] 1.2 Recipients pinned in the store's `recipients`: a new file gets exactly those, the `.sops.yaml` rule supplies only the encryption rule and may name no other key, a file encrypted to another key is refused, scrim's recipient required; verify: `TestWriteCreatesFromCreationRule`, `TestWriteCreatesWithoutCreationRule`, `TestWriteCreationRuleProblems`, `TestRecipientsOption`
- [x] 1.2a Recipient injection: an extra recipient in `.sops.yaml`, a closer `.sops.yaml` in a subdirectory, a planted file with an extra recipient and a listed file created first by the session are refused and the extra key reads nothing; verify: `TestWriteRefusesInjectedRecipients`, watched failing (the extra key reads the value) with the checks removed
- [x] 1.2b A new data key on every write, every value and comment encrypted again; verify: `TestWriteReplacesAPlantedDataKey`, watched failing with the old key kept; comments kept per `TestSopsBinaryRoundTripWrites`
- [x] 1.2c References stay inside the store: `..` segments and absolute paths refused, `.sops.yaml` inside a root read through the `os.Root` (a symlink out of it refused), above the root and in a `files` store only from configured paths; verify: `TestWriteStaysInsideTheStore`, watched failing (an out-of-root `.sops.yaml` read) before the change
- [x] 1.3 Refusals before anything changes: tampered MAC, not a SOPS file, no key, unencrypted key, map or list in place of a value, missing list item, metadata keys, binary name with another field, symlink under root; verify: `TestWriteRefusals`, watched failing with the MAC check and the unencrypted-key check removed
- [x] 1.4 Create-only per field; verify: `TestWriteCreateOnlyIsPerField`, watched failing without the check
- [x] 1.5 Concurrency: re-read before replace and start over, writes serialised; verify: `TestWriteStartsOverWhenTheFileChanges`, `TestConcurrentWritesToOneFile`, watched failing without the re-read and without the lock
- [x] 1.6 Conformance suite through the store's own writes for YAML, JSON, dotenv and INI; verify: `TestConformanceWritable*`
- [x] 1.7 Compatibility with the sops binary both ways (sops-encrypted file written by scrim and decrypted by sops with exactly the changed value, sops `set` on scrim's files read by scrim, files scrim creates decrypted by sops, binary files); verify: `TestSopsBinaryRoundTripWrites` with `SCRIM_TEST_SOPS=1` (CI installs the pinned sops)

## 2. Store defined by a list of files

- [x] 2.1 `files` option: paths, `~/`, `{path, name}`, comma-separated from the environment, unique names; verify: `TestParseOptions`, `TestFilesHomeAndEnvironment`
- [x] 2.2 Read, list, glob, watch and write per file, in-place rewrite of an existing file; verify: `TestFilesStore`, watched failing with a rename instead
- [x] 2.3 Own-files hiding covers exactly the listed files (`KeyMaterialLists`); verify: `TestOwnPathsKeyMaterialLists`

## 3. Docs

- [x] 3.1 docs/stores/sops.md (configuration, writing, worked example with age), generated capability tables, docs/run.md, docs/limitations.md
