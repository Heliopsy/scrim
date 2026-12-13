## MODIFIED Requirements

### Requirement: Credentials are never restored into commands

Values classed as credentials SHALL never be resolved into tool arguments, commands or file
contents. They SHALL reach their destination only through credential injection. The one exception is
a session's own project values while `run.restore-project-values` is on ("Project values are restored
for their own session").

#### Scenario: Curl command with a token placeholder

- **WHEN** the model writes a shell command containing a credential placeholder
- **THEN** the shell tool receives the placeholder, not the credential

#### Scenario: Store credential with the same value as a project value

- **WHEN** a session's project file holds the same value as a store credential and the model writes that value's placeholder into a shell command
- **THEN** the shell tool receives the placeholder

## ADDED Requirements

### Requirement: Project values are restored for their own session

While `run.restore-project-values` is on (the default), a placeholder of a value from the session's
project files SHALL be restored in responses to that session's provider requests under the rules
for display values. A data plane that cannot tell the session SHALL keep the placeholder. The docs
SHALL say that a process in the session can then obtain the value through the model.

#### Scenario: Folder name containing a weak project value

- **WHEN** `.env` holds `POSTGRES_PASSWORD=postgres`, the model sees the folder `eltpostgres` as `elt` followed by the placeholder, and it calls a read tool with that path
- **THEN** the agent receives the call with `eltpostgres` in the path

#### Scenario: Shell command with a project value

- **WHEN** the model writes `ls` with an argument holding the session's project value placeholder
- **THEN** the shell tool receives the value, escaped as a shell word

#### Scenario: Setting off

- **WHEN** `run.restore-project-values` is false
- **THEN** project value placeholders are kept in every response, as for any credential

### Requirement: Project value restore scope

A request SHALL count as the session's only when it carries the session's token and the session is
live. Values from the environment, values a catalog entry binds, and values another source of the
redaction set holds too SHALL NOT be restored. A restored project value SHALL stay a credential
everywhere else: redacted from every provider request, injected only toward its bound hosts, kept in
responses to every other caller, and reported to rules as class `credential`.

#### Scenario: Another session's project value

- **WHEN** two sessions register `project://.env#DB_PASSWORD` with different values and the model of the first writes the second's placeholder into a tool call
- **THEN** the tool receives the placeholder

#### Scenario: Request without the session token

- **WHEN** a request names the session by its id only
- **THEN** every project value placeholder in its response is kept

#### Scenario: Value bound by a catalog entry

- **WHEN** a catalog entry's reference names the project value, or a catalog credential holds the same value
- **THEN** its placeholder is kept in every response

#### Scenario: Still redacted toward the provider

- **WHEN** the agent runs the restored command and its output holding the value goes back to the model
- **THEN** the provider request carries the placeholder, not the value
