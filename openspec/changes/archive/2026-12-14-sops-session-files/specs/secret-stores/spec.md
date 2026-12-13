## ADDED Requirements

### Requirement: Sessions see a sops store's encrypted files

A sops store SHALL take an option `session-files`, `encrypted` by default or `hidden`. With
`encrypted`, `scrim run` sessions SHALL see the store's files that parse as sops documents with
valid sops metadata and the store's `.sops.yaml`, and SHALL NOT see any other file under the root
or the age identity. With `hidden`, sessions SHALL NOT see the root or any listed file.

#### Scenario: Repository that tracks its sops files

- **WHEN** a repository tracks sops-encrypted files under the store's root and a session runs
  `git stash` or `git pull --autostash` with local changes
- **THEN** git reads the encrypted files and the command succeeds, while the age identity stays
  unreadable

#### Scenario: Plain file under the root

- **WHEN** the root holds a file that is not sops encrypted
- **THEN** the session cannot read it
