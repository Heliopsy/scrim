## MODIFIED Requirements

### Requirement: Exec broker refuses shells and interpreters

Shells, interpreters and programs that run other programs SHALL be refused like transforms, whatever
the allow list or policy says, and SHALL not be accepted as allow-list entries. A program that starts
with `#!` SHALL be treated as the interpreter its first line names, resolved by the broker
(`env NAME` in `exec.path`) and executed by the broker with the script as its argument, never handed
to the kernel to resolve. A script SHALL run only from an allow-list entry whose `interpreter` names
the same file as the script's first line, and never with a shell or a program that runs or prints
others as its interpreter. The broker SHALL refuse a script whose first line uses `env` with options,
assignments, a path or more than one word, names a relative path, a missing interpreter or another
script, and a script or interpreter that a user other than root or scrim's own could replace.

#### Scenario: Shell with an allow rule

- **WHEN** a rule allows every `exec` and an agent asks the broker to run `sh -c`
- **THEN** the broker refuses it and audits the blocked transform

#### Scenario: Script found in exec.path

- **WHEN** a rule allows every `exec` and an agent names a script in `exec.path` whose first line is `#!/usr/bin/env python3` or `#!/bin/sh`
- **THEN** the broker refuses it and audits the blocked transform

#### Scenario: Allow-listed script

- **WHEN** an entry's `path` is a script starting with `#!/usr/bin/env python3` and its `interpreter` is `/usr/bin/python3`
- **THEN** the broker runs `/usr/bin/python3` with the script and the agent's arguments

#### Scenario: Script names another interpreter

- **WHEN** an entry's `path` is a script whose first line names another interpreter than the entry's `interpreter`, or the entry has none
- **THEN** the broker refuses it and runs nothing

#### Scenario: env with options

- **WHEN** an allow-listed script starts with `#!/usr/bin/env -S`, `-i` or an assignment
- **THEN** the broker refuses it and runs nothing

#### Scenario: Script others can replace

- **WHEN** an allow-listed script, or a directory above it, is writable by other users
- **THEN** the broker refuses it and runs nothing

## ADDED Requirements

### Requirement: Exec broker read-only directories

An allow-list entry MAY name directories the command can read but not write (`read-only-dirs`). On
Linux the broker SHALL start such a command in a mount namespace of its own in which each directory
the broker resolved, with every mount below it, is read-only and cannot be made writable again by
the command or a namespace it creates.

#### Scenario: Command writes in a read-only directory

- **WHEN** a command whose entry lists its working directory in `read-only-dirs` writes a file there or remounts it
- **THEN** the write fails with a read-only file system error and the remount is refused, while reads succeed

#### Scenario: Directory swapped after the check

- **WHEN** the path of a read-only directory names another directory by the time the namespace is set up
- **THEN** the command does not run

### Requirement: Exec broker read-only directories fail closed

The broker SHALL not run a command with `read-only-dirs` when the mount namespace cannot be set up,
and configuration validation SHALL refuse the field on platforms without mount namespaces.

#### Scenario: Namespace unavailable

- **WHEN** a command has `read-only-dirs` and the mount namespace cannot be set up
- **THEN** the command does not run

#### Scenario: Other platforms

- **WHEN** `read-only-dirs` is set on macOS
- **THEN** configuration validation fails naming the field
