## MODIFIED Requirements

### Requirement: Bitwarden Secrets Manager adapter

The system SHALL read, list, watch and write Bitwarden Secrets Manager secrets by project name or ID
and key, or by secret ID, logging in as a machine account with its access token. Keys, values, notes
and project names SHALL be encrypted and decrypted by scrim with the organization key the login
yields, so Bitwarden only ever receives ciphertext, and the protocol steps SHALL be pinned by
known-answer tests whose fixtures scrim generates itself from synthetic inputs, with no fixture,
vector or ciphertext copied from Bitwarden's software.

#### Scenario: Read through a project name

- **WHEN** scrim reads `bws://prod/db/PASSWORD` with a machine account that can read project `prod`
- **THEN** it returns the decrypted value of key `db/PASSWORD` in that project as the field `value`
- **AND** the note is returned only for `bws://prod/db/PASSWORD#note`

#### Scenario: Write into a read-only project

- **WHEN** an agent writes `bws://prod/NEW` and the machine account may only read `prod`
- **THEN** the write fails with permission denied naming the store and reference, although Bitwarden
  answers it with not found

#### Scenario: Fixtures are generated, not copied

- **WHEN** the adapter's tests run
- **THEN** the access token, login response, bearer token and ciphertexts they use are the output of
  scrim's own fixture generator over synthetic inputs, and a test fails when the committed fixtures
  differ from what the generator writes
- **AND** a test that is skipped unless a Bitwarden machine account is given checks a login, a
  project listing and a value written by Bitwarden's web vault against the real service
