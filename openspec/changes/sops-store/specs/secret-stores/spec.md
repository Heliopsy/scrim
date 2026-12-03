## MODIFIED Requirements

### Requirement: SOPS file source

The system SHALL provide a `sops` source for SOPS-encrypted YAML, JSON, dotenv and INI files: every
file under a root (`<instance>://<path under root>[#key-path]`) or a list of files, each addressed by
its base name or configured name. It SHALL decrypt only with the age identities its configuration
names, and SHALL declare read, list, watch and glob, and write only with `writable: true`.

#### Scenario: Decrypt with the configured age key

- **WHEN** `prod/app.yaml` under the root was encrypted by sops for the age recipient of the identity
  `age-identity` names
- **THEN** reading `team://prod/app.yaml#db/password` returns the decrypted value of `db.password`
- **AND** a file encrypted only for another recipient is refused with a permission error naming the
  store and reference, without any value

#### Scenario: Write refused as read-only

- **WHEN** a rule targets a `sops` instance without `writable: true` for `secret_capture` or
  `secret_gen`
- **THEN** the call is refused with an error saying the sops source is read-only
- **AND** nothing is written under the root

#### Scenario: Store defined by a list of files

- **WHEN** a `sops` store lists `~/secrets/app.enc.env` and `{path: /srv/x/creds.yaml, name: creds}`
- **THEN** `mine://app.enc.env#API_TOKEN` and `mine://creds#db/password` read those files, listing
  returns only those two, and a file next to them that is not listed is not found
- **AND** two listed files with the same base name and no `name` stop start-up with an error naming
  both

## ADDED Requirements

### Requirement: SOPS writes keep the rest of the file

A `sops` store with `writable: true` SHALL write a secret's fields into its file and keep every other
value, the comments, the key order and the recipients. To change an existing file it SHALL decrypt
the data key with its age identity, verify the MAC, and encrypt the whole file again under a new data
key encrypted to the file's recipients. Every file it writes SHALL decrypt with the `sops` command,
and it SHALL update files `sops` wrote.

#### Scenario: Update keeps the rest of the file

- **WHEN** scrim captures a value into `team://prod/app.yaml#db/password` and the file, written by
  sops, holds other values, comments and an unencrypted key
- **THEN** `sops decrypt prod/app.yaml` shows the new value and is otherwise unchanged
- **AND** every recipient of the file can still decrypt it

### Requirement: SOPS writes encrypt only to the configured recipients

A writable `sops` store SHALL encrypt only to its configured age `recipients`, scrim's own among
them. A new file SHALL be encrypted to exactly those; a `.sops.yaml` rule or an existing file naming
any other key SHALL be refused. No secret scrim writes SHALL be protected by a data key scrim did not
generate.

#### Scenario: New file from the creation rule

- **WHEN** scrim writes `team://prod/new.yaml#token`, the store's recipients are scrim's and a
  person's, and the `.sops.yaml` above it has a creation rule for `prod/` naming both
- **THEN** the file is created for both recipients with the rule's encryption rule, and both scrim and
  `sops decrypt` read the value

#### Scenario: Recipient injected into .sops.yaml

- **WHEN** a session adds its own age recipient to the `.sops.yaml` rule for a new file, or creates a
  closer `.sops.yaml` in a subdirectory naming it
- **THEN** the write is refused with a permission error naming that recipient, no file is created
  and no secret is encrypted to that recipient

#### Scenario: File planted with an extra recipient

- **WHEN** a store file, or a listed file the session created before scrim first wrote it, is
  encrypted to scrim's recipient and another
- **THEN** a write into it is refused and the file is unchanged

#### Scenario: File planted by someone who knows its data key

- **WHEN** a store file is encrypted only to the store's recipients but was made by a session that
  kept its data key
- **THEN** after scrim writes into it, that data key decrypts nothing in the file

### Requirement: SOPS writes refuse unsafe targets

A write SHALL be refused before anything changes when the file's MAC does not verify, the file is not
a SOPS file, or the field is one the file's encryption rule leaves unencrypted. A create-only write
SHALL conflict when one of its fields exists.

#### Scenario: Secret never written in clear

- **WHEN** a write targets `db/host_unencrypted` in a file whose encryption rule is the default
  unencrypted suffix
- **THEN** the write is refused and the file is unchanged

#### Scenario: Tampered file not signed again

- **WHEN** a value of a SOPS file was changed by anything but sops and scrim writes another field
- **THEN** the write is refused with a permission error and the file is unchanged

#### Scenario: Create-only per field

- **WHEN** an agent creates `team://app.yaml#b` without overwrite and the file holds `a` but not `b`
- **THEN** `b` is added, and creating `team://app.yaml#a` the same way conflicts

### Requirement: SOPS writes do not overwrite concurrent changes

Before replacing a file, the store SHALL read it again and, when it changed since it was read, start
the write over on the new content; scrim's own writes to a store SHALL run one at a time.

#### Scenario: A person saves the file meanwhile

- **WHEN** the file changes on disk between scrim reading it and replacing it
- **THEN** scrim reads it again and sets the field on the new content, keeping the person's change
- **AND** a file that keeps changing fails the write with a conflict and is not overwritten

### Requirement: SOPS store files hidden from sessions

The `sops` store's files SHALL be scrim's own files: the whole root of a store defined by a root, and
exactly the listed files of a store defined by a list, not their directories. An update to a listed
file SHALL keep the file's inode so a session's mount over it keeps hiding it.

#### Scenario: Only the listed files are hidden

- **WHEN** a store lists `~/secrets/app.enc.env` and the agent runs under `scrim run`
- **THEN** the session cannot read `~/secrets/app.enc.env` and can read other files in `~/secrets`
- **AND** after scrim writes a value into that file, the session still cannot read it
