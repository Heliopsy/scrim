## ADDED Requirements

### Requirement: Direnv files are project files

The project scan SHALL read `.envrc` and `*.envrc` files: `export KEY=VALUE` and `KEY=VALUE` lines
as in a dotenv file, and in every other line, a direnv command, each `NAME=VALUE` word. A command
line SHALL NOT make the file unparsed; a quote that does not close on its line SHALL. The session
SHALL read the real file.

#### Scenario: Tracked .envrc with commands

- **WHEN** a repository tracks an `.envrc` holding `use flake` and `export DEPLOY_TOKEN=<value>`
- **THEN** the value is registered for redaction before the agent starts
- **AND** inside the session `cat .envrc` prints the real file and `git status --porcelain` prints
  nothing

#### Scenario: Assignment in a command line

- **WHEN** an `.envrc` line reads `env SERVICE_TOKEN='<value>' make dev`
- **THEN** the value is registered for redaction

### Requirement: Files git tracks unchanged stay as they are

A file that git tracks unchanged against `HEAD` in the working directory's repository, or in one of
its worktrees, SHALL NOT be hidden by the session filesystem view (by a hide pattern, the check of
the working directory's ancestors or because the scan could not parse it) and SHALL NOT be
overlaid, also with `run.project-overlay` on. `scrim run` SHALL list such files before the agent
starts. A file tracked with changes against `HEAD`, or untracked, SHALL be hidden or overlaid as
before.

#### Scenario: Commit from the session

- **WHEN** a repository tracks `compose.yml` holding `POSTGRES_PASSWORD: postgres` and the agent
  edits it and runs `git add -A && git commit`
- **THEN** the commit holds the real file with the edit, not placeholders
- **AND** `git stash`, `git stash pop` and `git checkout` work in the session

#### Scenario: Overlay on

- **WHEN** `run.project-overlay` is on and the same file is tracked unchanged
- **THEN** the session reads and writes the real file, its values are redacted, and `scrim run`
  says it is tracked by git and unchanged

#### Scenario: Tracked file with local changes

- **WHEN** a tracked `.env.prod` differs from `HEAD` when the session starts
- **THEN** it is hidden as any other `.env` file

### Requirement: Symbolic links to project files

The project scan SHALL read a project file that is a symbolic link to a regular file inside the
working directory, naming its values after the link, and SHALL NOT read one leading outside it. The
hide walk and the check of the working directory's ancestors SHALL hide a symbolic link that
matches by the file it leads to; a link to a directory SHALL NOT be followed.

#### Scenario: Linked .env inside the project

- **WHEN** `.env` links to `env/dev.vars` in the same project
- **THEN** its values are registered for redaction and the session reads the real file

#### Scenario: Linked .env outside the project

- **WHEN** `.env` links to a file outside the working directory
- **THEN** reading `.env` in the session fails

### Requirement: Project roots are walked first

The home walk for `**` hide patterns SHALL walk the working directory's git repository and its
worktrees before the rest of the home directory, each to 8 levels below itself, with entry and time
bounds of their own, skipping only version control, `node_modules`, compiler caches and
virtualenvs. `.worktrees` SHALL NOT be skipped anywhere.

#### Scenario: Worktree .env

- **WHEN** the agent runs in a repository whose `.worktrees/x/.env` is not tracked
- **THEN** reading it in the session fails

#### Scenario: Deep repository in a large home

- **WHEN** the repository lies 8 levels below home and the rest of home exceeds the entry bound
- **THEN** the `.env` files of the repository are still hidden
