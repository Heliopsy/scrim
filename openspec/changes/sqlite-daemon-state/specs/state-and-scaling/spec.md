## ADDED Requirements

### Requirement: Read-only commands while the daemon holds the SQLite file

`scrim audit log` SHALL read a SQLite file another scrim process holds read-only, as `scrim status`
does, and the catalog commands (`scrim catalog show`, `suggest`, `labels`) SHALL NOT open the state
backend at all. A command that cannot read what it needs SHALL fail with the reason; it SHALL NOT
print a partial result as if it were complete.

#### Scenario: Read-only commands work while the daemon runs

- **WHEN** `scrim audit log` or `scrim catalog show` runs while the daemon holds the SQLite file
- **THEN** `scrim audit log` lists the entries the daemon wrote
- **AND** `scrim catalog show` lists the entries from bulk prefixes and store metadata, read from
  the stores

#### Scenario: Audit log against another schema version

- **WHEN** `scrim audit log` runs while a scrim process of another schema version holds the SQLite
  file
- **THEN** it fails naming both schema versions instead of misreading the file
