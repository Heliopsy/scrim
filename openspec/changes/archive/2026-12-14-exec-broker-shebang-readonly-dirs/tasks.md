# Tasks

## 1. Spec

- [x] 1.1 credential-injection deltas; verify: `openspec validate --all --strict`

## 2. Scripts

- [x] 2.1 Read the program once, parse `#!` as Linux does, resolve `env NAME` in `exec.path`, execute the interpreter with the script; verify: `TestScriptRunsWithItsInterpreter`
- [x] 2.2 Refusals: transforms through a script on `exec.path`, entry without or with another `interpreter`, `env` options and assignments, relative, missing and nested interpreters, long lines, files others can replace; verify: `TestScriptRefusals`, `TestScriptOnExecPath`, `TestTrustedPath`, each watched fail with the resolution removed
- [x] 2.3 `interpreter` field and its validation; verify: `TestConfigInterpreterAndReadOnlyDirs`

## 3. Read-only directories

- [x] 3.1 `fsview.WrapReadOnly`: recursive read-only clone over each directory by descriptor, device and inode check, working directory entered again; verify: `TestReadOnlyDirSwapped`, watched fail with the check removed
- [x] 3.2 Runner starts through the helper; `read-only-dirs` field, refused at validation off Linux; verify: `TestReadOnlyDirs` (control without the field, then EROFS, EPERM on remount here and in a nested namespace), `TestReadOnlyDirMissing`, watched fail with the wrap removed
- [x] 3.3 As root with `exec.user`; verify: `TestSeparateUserReadOnlyDirs` through `test/exec/separate-user.sh`

## 4. Docs

- [x] 4.1 exec-broker.md (scripts, read-only directories, the `mail.py` example, what the agent sees), limitations.md, `just config-docs`
