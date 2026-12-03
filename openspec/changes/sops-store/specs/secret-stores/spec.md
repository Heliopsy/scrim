## MODIFIED Requirements

### Requirement: SOPS file source

The system SHALL provide a `sops` source for SOPS-encrypted YAML, JSON, dotenv and INI files, either
every file under a configured root, addressed as `<instance>://<path under root>[#key-path]`, or a
configured list of files, each addressed by its base name or configured name
(`<instance>://<name>[#key-path]`), a key path joining map keys and list positions with `/`. It SHALL
decrypt only with the age identities its configuration names, never with ambient sops key locations,
and SHALL declare read, list, watch and glob. It SHALL declare write only when configured with
`writable: true` and otherwise refuse writes as read-only.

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
value, its ciphertext, the comments, the key order and the recipients. To change an existing file it
SHALL decrypt the data key with its age identity, verify the MAC, encrypt each new value under that
data key with its key path as additional data, and compute the MAC and `lastmodified` again. Every
file it writes SHALL decrypt with the `sops` command, and it SHALL update files `sops` wrote.

#### Scenario: Update keeps the rest of the file

- **WHEN** scrim captures a value into `team://prod/app.yaml#db/password` and the file, written by
  sops, holds other values, comments and an unencrypted key
- **THEN** `sops decrypt prod/app.yaml` shows the new value and is otherwise unchanged
- **AND** the other values keep their ciphertext and every recipient of the file can still decrypt it

### Requirement: SOPS new files follow the creation rule

A new file SHALL get a new data key encrypted to the age recipients of the `.sops.yaml` creation rule
sops would apply to it, with that rule's encryption rule. The recipients SHALL include scrim's own,
and a rule with keys other than age recipients SHALL be refused.

#### Scenario: New file from the creation rule

- **WHEN** scrim writes `team://prod/new.yaml#token` and the `.sops.yaml` above it has a creation rule
  for `prod/` naming scrim's recipient and a person's
- **THEN** the file is created for both recipients with the rule's encryption rule, and both scrim and
  `sops decrypt` read the value
- **AND** when the matching rule does not name scrim's recipient, the write is refused and no file is
  created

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
