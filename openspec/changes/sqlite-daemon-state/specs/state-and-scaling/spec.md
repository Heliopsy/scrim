## MODIFIED Requirements

### Requirement: SQLite backend is local and single-process

The `sqlite` backend SHALL store state in one file, by default under `$XDG_STATE_HOME/scrim/`, and
SHALL refuse to run when another scrim process holds the same file. `scrim status` and `scrim
doctor` SHALL open the file read-only, without taking the process lock and without creating or
migrating it, so they never stop a scrim process from starting. `scrim audit log` SHALL read a file
another scrim process holds the same way, and the catalog commands (`scrim catalog show`, `suggest`,
`labels`) SHALL NOT open the state backend at all. A command that cannot read what it needs SHALL
fail with the reason; it SHALL NOT print a partial result as if it were complete.

#### Scenario: Second process on the same file

- **WHEN** a second scrim process starts with the same SQLite file
- **THEN** it refuses to start and names the file and the holding process

#### Scenario: Status while the daemon holds the file

- **WHEN** `scrim status` runs while a scrim process holds the SQLite file
- **THEN** it reports the state backend as in use by that process instead of failing

#### Scenario: Read-only commands work while the daemon runs

- **WHEN** `scrim audit log` or `scrim catalog show` runs while the daemon holds the SQLite file
- **THEN** `scrim audit log` lists the entries the daemon wrote
- **AND** `scrim catalog show` lists the entries from bulk prefixes and store metadata, read from
  the stores

#### Scenario: Audit log against another schema version

- **WHEN** `scrim audit log` runs while a scrim process of another schema version holds the SQLite
  file
- **THEN** it fails naming both schema versions instead of misreading the file

#### Scenario: Status while the daemon is starting

- **WHEN** `scrim status` has the SQLite file open and the daemon starts at that moment
- **THEN** the daemon takes the lock and opens the file, and status still reports the schema version

#### Scenario: Status before the first start

- **WHEN** `scrim status` runs and the SQLite file does not exist yet
- **THEN** it reports the file as not created yet and creates nothing
