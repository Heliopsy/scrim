## Why

The exec broker refuses interpreters by the command's name, the program's file name and the file a
link resolves to. A script with a `#!` line is none of those: `exec.commands.send-mail.path:
/opt/mail/mail.py` passes the check, and the kernel then starts `python3` with the secret. The same
holds for a script found in `exec.path` under a rule that allows every exec: a `#!/bin/sh` wrapper
in `/usr/bin` runs a shell. Operators who do want a script of their own to receive a secret, such
as a `mail.py` that needs an SMTP password, have no way to say which interpreter is acceptable.

Separately, the broker's only isolation is the operating-system user. A command run in a directory
the agent reads can write the secret into a file there, and the advice in docs/exec-broker.md
("list in `dirs` only directories the agent cannot write") does not stop the command from writing.

## What Changes

- The broker reads the start of the program once. A file that starts with `#!` is a script: the
  broker parses the line as Linux does, resolves `#!/usr/bin/env NAME` itself in `exec.path`, and
  executes the interpreter with the script's path instead of handing the script to the kernel.
- A script found in `exec.path` is refused when its interpreter is a shell, an interpreter or any
  other program the broker never runs. An `exec.commands` entry whose `path` is a script must name
  the interpreter in the new field `interpreter`; the script's `#!` line must name the same file
  (after links). Shells and programs that run or print others are refused there too.
- Refused: `env` with options, assignments, a path or several words (`env -S`, `env -i`, `A=1`),
  a relative or unclean interpreter path, a missing interpreter, an interpreter that is itself a
  script, a `#!` line over 255 bytes, and a script or interpreter that a user other than root or
  scrim's own can replace (the file, or any directory above it, owned by another user or writable
  by others, sticky directories excepted). The last rule is what keeps the checked script and
  interpreter the ones that run.
- New field `exec.commands.<name>.read-only-dirs`: absolute directories the command and everything
  it starts can read but not write. On Linux the command starts in a mount namespace of its own,
  through the scrim executable's namespace helper (`internal/fsview`), which mounts a recursive,
  read-only clone of each directory over itself, re-enters the working directory and executes the
  command without capabilities. The read-only flag is locked against namespaces the command
  creates. The helper acts on the directory the broker resolved (checked by device and inode).
  As root it runs as `exec.user` holding only `CAP_SYS_ADMIN` until it executes the command;
  otherwise it uses an unprivileged user namespace that maps scrim's own user. Configuration
  validation refuses the field on other platforms, and a command whose namespace cannot be set up
  does not run.
- docs/exec-broker.md: scripts, read-only directories, and a worked example of a `mail.py` with an
  SMTP password, including what the agent can and cannot see of the command.

## Capabilities

### Modified Capabilities

- `credential-injection`: "Exec broker refuses shells and interpreters" covers scripts; new
  requirement "Exec broker read-only directories".

## Impact

- `internal/execbroker`: `script.go`, `trust_unix.go`, the `interpreter` and `read-only-dirs`
  fields, the runner starts through the namespace helper when a command has read-only directories.
- `internal/fsview`: `WrapReadOnly` and the helper's read-only clone and working-directory check.
- `test/exec/separate-user.sh`: gives the container `CAP_SYS_ADMIN` and runs the read-only test.
- Docs: exec-broker.md, limitations.md, configuration.md and schema/config-v1.json (generated).
