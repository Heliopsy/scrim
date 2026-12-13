## Why

On macOS, `scrim run` has only the home mirror: `HOME` points at a mirror without the credential
files, but a process that opens the absolute path reads the real file. An agent on a Mac can read
ssh keys, age keys, `.env` files that `run.fs-view-hide` names and scrim's own secret files by their
full paths. Claude Code, Codex, OpenCode and Gemini CLI all run on Macs.

## What Changes

- New: `run.fs-view: seatbelt`, and `auto` picks it on macOS. `scrim run` starts the agent under
  `sandbox-exec` with a generated Seatbelt profile: everything is allowed except reading or writing
  the hidden set (the `run.fs-view-hide` patterns, the tool profiles' fixed paths, scrim's own files,
  the admin socket and the daemon info file) and connecting to the admin socket. The profile holds
  for every process the agent starts.
- Glob patterns, `**` and `!` included, are translated into anchored, case-insensitive regexes. A
  pattern that cannot be translated exactly refuses the start; it is never weakened.
- Paths are denied by the path given, the resolved path (`/var` to `/private/var`) and under
  `/System/Volumes/Data`; the directories above a hidden path cannot be renamed.
- A tool profile's replacement is hidden instead of shown: Seatbelt cannot put another file at a path.
- Without a working `sandbox-exec` (missing, or inside another Seatbelt sandbox), `auto` falls back
  to the home mirror with a warning that absolute paths stay readable; `seatbelt` refuses to start.
- `scrim run`, `scrim run --print-env`, `scrim status` and `scrim doctor` name the mechanism.

## Impact

- Specs: credential-injection (new requirement "Seatbelt view on macOS"; "Filesystem view
  selection" and "Filesystem view fallback without namespaces" modified).
- Code: `internal/fsview` (`seatbelt.go`, `seatbelt_darwin.go`, mode and probe), `internal/run`
  (`seatbelt.go`, a hook in `buildView` and `Start`), `internal/cli` (admin socket paths, print-env
  heading), `internal/status` (status and doctor lines).
- Behaviour on macOS: `auto` now starts the agent under `sandbox-exec`. An agent that starts its own
  Seatbelt sandbox inside the session cannot (see design.md, "Nesting"). `run.network: proxy-only`
  stays Linux only.
