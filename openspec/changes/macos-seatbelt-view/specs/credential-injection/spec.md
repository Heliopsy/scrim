## ADDED Requirements

### Requirement: Seatbelt view on macOS

On macOS, `scrim run` SHALL be able to start the agent under `sandbox-exec` with a generated
Seatbelt profile that allows everything except reading or writing the hidden set (the
`run.fs-view-hide` patterns, the tool profiles' fixed paths, scrim's own files, the admin socket and
the daemon info file) and connecting to the admin socket. The profile SHALL hold for every process
the agent starts.

#### Scenario: Hidden file by its absolute path

- **WHEN** an agent in a Seatbelt session runs `cat` on `~/.ssh/id_ed25519` by its absolute path,
  directly, through a child of a child, by its path under `/System/Volumes/Data` or in upper case
- **THEN** every read fails, and the agent API still answers the session

#### Scenario: Admin socket

- **WHEN** a process in the session connects to scrim's admin socket or reads the daemon info file
- **THEN** the connection and the read fail

#### Scenario: Replaced path

- **WHEN** a tool profile replaces `~/.aws/credentials` with a generated file
- **THEN** the real file is hidden, and the aws CLI reads the generated file through the variable
  the profile sets

### Requirement: Seatbelt rules match every path to a hidden file

The Seatbelt profile SHALL deny each hidden path by the path given, its resolved real path and its
path under `/System/Volumes/Data`, in either letter case, and SHALL keep the directories above it
from being renamed or removed. It SHALL translate each `run.fs-view-hide` pattern exactly: `**`
matches any number of directories, and a `!` pattern uncovers only exact matches of earlier patterns.
A pattern it cannot translate exactly SHALL refuse the start.

#### Scenario: Patterns with ** and !

- **WHEN** `run.fs-view-hide` holds `**/.env` and `!.ssh/id_*.pub` besides `.ssh/id_*`
- **THEN** a `.env` file in a project below the home directory cannot be read, a directory named
  `.env` can, and `~/.ssh/id_ed25519.pub` stays readable

#### Scenario: Untranslatable pattern

- **WHEN** `run.fs-view-hide` holds a pattern the translation cannot express exactly, such as the
  character class `[a-Z]`
- **THEN** `scrim run` exits 125 naming the pattern, and the agent is not started

## MODIFIED Requirements

### Requirement: Filesystem view selection

`run.fs-view` SHALL select `auto` (the default: the namespace where the host allows it, the Seatbelt
view on macOS where `sandbox-exec` works, the fallback elsewhere), `namespace` (refuse to start the
agent when the host has no unprivileged user namespaces), `seatbelt` (refuse to start the agent when
`sandbox-exec` does not work), `home` (the fallback) or `off`. A session with no configured path
present SHALL start without a namespace.

#### Scenario: Namespace required on a host without one

- **WHEN** `run.fs-view` is `namespace` and the host forbids unprivileged user namespaces
- **THEN** `scrim run` refuses to start the agent, naming the reason, and `scrim doctor` fails the
  `run-fs-view` check

#### Scenario: Seatbelt required where sandbox-exec does not work

- **WHEN** `run.fs-view` is `seatbelt` and `sandbox-exec` is missing or cannot apply a profile
  (inside another Seatbelt sandbox)
- **THEN** `scrim run` refuses to start the agent, naming the reason, and `scrim doctor` fails the
  `run-fs-view` check

### Requirement: Filesystem view fallback without namespaces

Where neither mount namespaces nor the Seatbelt view are available (macOS without a working
`sandbox-exec`, restricted containers), scrim SHALL fall back to a session home directory that
mirrors the real one except configured credential paths, and SHALL report in status which tools may
still read the real files because they bypass `HOME`. On macOS, `scrim run` SHALL warn that hidden
files stay readable by their absolute paths.

#### Scenario: macOS session without sandbox-exec

- **WHEN** `scrim run` starts an agent on macOS where `sandbox-exec` does not work
- **THEN** `HOME` points at the session directory, `scrim run` prints a warning naming the reason,
  and `scrim status` lists the fallback and its gaps

#### Scenario: macOS session

- **WHEN** `scrim run` starts an agent on macOS where `sandbox-exec` works, with `run.fs-view` left
  at `auto`
- **THEN** the agent runs under the Seatbelt view, and `scrim status` names it with its gaps
