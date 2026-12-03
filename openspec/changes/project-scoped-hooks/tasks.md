# Tasks

## 1. Install and uninstall

- [x] 1.1 `internal/install`: `ModeProjectHooks` writes the hooks to `<project>/.claude/settings.local.json`, records them in `agent-hooks-project-<hash>.json` in the state directory with the project directory, refuses agents other than Claude Code before changing anything; verify: `TestProjectHooksGoIntoTheProjectOnly`, `TestProjectHooksCreatedFilesAreRemoved`, `TestProjectHooksRefuseCodex`, watched failing with the hooks written to the user settings
- [x] 1.2 `internal/cli`: `--project` on `scrim install --hooks` and `scrim uninstall --hooks`, from the current directory; refused without `--hooks` and with `--agent codex`; verify: `TestHooksProjectInstallStatusAndUninstall`

## 2. Report

- [x] 2.1 `scrim status` reads every project hooks manifest of the user and reports it as the hooks mode with its project; doctor's fix names the project; verify: `TestHooksProjectInstallStatusAndUninstall` (watched failing without the manifests read), `internal/status` `TestProjectHooksNameTheProject`

## 3. Docs

- [x] 3.1 docs/interception.md: project setup in method 6, how hooks and `scrim run` work together, recommended setup for Claude Code; generated CLI reference
