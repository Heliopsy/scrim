## Why

`scrim install --hooks` puts scrim's hooks into the user's Claude Code and Codex configuration, so
they run for every session of that user. Someone who wants the hooks for one project, next to
`scrim run` there, had to install them for everything or edit the project settings by hand, with no
manifest, no status report and no clean uninstall.

## What Changes

- New: `scrim install --hooks --project` adds scrim's `PostToolUse` and `UserPromptSubmit` hooks for
  Claude Code to `.claude/settings.local.json` in the current directory, Claude Code's personal
  project settings. The shared `.claude/settings.json` is left alone: the hook command names this
  machine's scrim binary, and a teammate without it would have every prompt blocked.
- New: the change is recorded in a manifest per project in the user state directory
  (`agent-hooks-project-<hash>.json`), apart from the user hooks manifest.
- New: `scrim uninstall --hooks --project` in the same directory removes scrim's handlers and
  nothing else, and the file and `.claude` directory when install created them and nothing else is
  left. `scrim uninstall --hooks` and `scrim uninstall --user` do not touch project hooks.
- New: `scrim status` lists each project's hooks as the hooks mode with the project directory, and
  `scrim doctor`'s fix for a changed file names the project.
- `--project` is refused with any agent other than Claude Code, and without `--hooks`.

## Impact

- Specs: interception (new requirement "Project-scoped agent hooks").
- Code: `internal/install` (`ModeProjectHooks`, project manifest, hooks file), `internal/cli`
  (`--project` on install and uninstall, status), `internal/status` (project in the report and
  doctor's fix).
- Docs: docs/interception.md (method 6 setup, hooks with `scrim run`), generated CLI reference.
