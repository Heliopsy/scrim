## Why

The session filesystem view broke git in the repositories agents work in, and missed files it
should hide:

- A tracked `.envrc` was hidden as an empty mode-0000 file: every dotenv name in the working
  directory and its parents is hidden, `.envrc` included, but the project scan never read `.envrc`,
  so it was never marked visible. `git status` showed it modified, and `git add -A`, `commit -a`,
  `stash`, `pull --autostash` and direnv failed with "Permission denied".
- With `run.project-overlay` on, a tracked compose file holding `POSTGRES_PASSWORD: postgres` was
  replaced by a read-only copy with placeholders: git showed it modified, `git add -A` staged the
  placeholder version, and `stash`, `checkout` and editors failed with "Read-only file system". The
  copy protected nothing: `git show HEAD:compose.yml` prints the same content from the repository,
  which the session reads.
- The home walk skipped `.worktrees` everywhere, so `<repo>/.worktrees/<task>/.env` stayed readable;
  it ignored symbolic links, so a `.env` linking to a file with another name stayed readable; and its
  entry and depth bounds could drop the working directory's own repository.

Processes in a session may read real values; the model only gets placeholders. Git must keep
working.

## What Changes

- **`.envrc` is a project file.** The scan reads it: assignments as in a dotenv file, direnv
  commands skipped, `NAME=VALUE` words in command lines read too; only an unclosed quote makes it
  unparsed. Its values are registered for redaction and the session reads the real file.
- **Files git tracks unchanged stay as they are.** A file that git tracks unchanged against `HEAD`
  in the working directory's repository or one of its worktrees is never hidden (hide pattern,
  ancestor check or unparsed project file) and never overlaid, `run.project-overlay` included.
  `scrim run` lists such files. A tracked file with changes is handled as before.
- **Symbolic links.** The scan reads a project file that links to a file inside the working
  directory, under the link's name. The hide walk and the ancestor check hide a matching link by the
  file it leads to.
- **Project roots first.** The working directory's repository and its worktrees are walked before the
  rest of home, with bounds of their own, skipping only version control, `node_modules`, compiler
  caches and virtualenvs. `.worktrees` is no longer skipped anywhere.

## Impact

- Code: `internal/projectscan` (`.envrc`, links), `internal/fsview` (walk, `git.go`),
  `internal/run` (overlay leaves tracked files, warnings).
- Docs: `docs/run.md`, `docs/upgrading.md`.
- No setting changes. `run.project-overlay` stays opt-in; it no longer covers tracked unchanged
  files.
