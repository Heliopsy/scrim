## MODIFIED Requirements

### Requirement: Secrets in project files

The system SHALL scan the session's working directory for secret values in files such as `.env*`,
`*.tfvars` and application config, register every value under a secret key for redaction whatever
its length or strength, and watch those files for changes. `scrim doctor` SHALL report such values
as a pass. Moving a value into a configured store and replacing it in the file with a reference
SHALL stay optional, and nothing is moved or rewritten without confirmation.

#### Scenario: Unregistered secret in .env

- **WHEN** a project's `.env` contains an API key that no store holds
- **THEN** scrim redacts it from LLM traffic from the start of the session
- **AND** `scrim doctor` reports it as a pass, counting the values and files, with no fix to apply

#### Scenario: Default password in .env

- **WHEN** a project's `.env` holds `POSTGRES_PASSWORD=postgres`
- **THEN** `postgres` is registered for redaction like any other value

#### Scenario: Value written while the agent runs

- **WHEN** the agent or the user adds a secret value to a project file during the session
- **THEN** the rescan registers it and later requests carry its placeholder

#### Scenario: Move only after confirmation

- **WHEN** the user runs `scrim project move` and answers no
- **THEN** the store and the file are unchanged
- **AND** after a yes the value is written to the store and the file holds a `{{scrim:<ref>}}`
  reference in its place

#### Scenario: Placeholder copied into a project file

- **WHEN** a project file holds a placeholder scrim generated
- **THEN** the scan does not take it for a value

### Requirement: Project values in force before the first request

Values found in project files SHALL be in force in the data plane before the agent's first request,
SHALL be redacted, SHALL be injected only toward the hosts their binding names, and SHALL leave the
redaction set when the session ends. If they cannot be registered, `scrim run` SHALL NOT start the
agent.

#### Scenario: Registration fails

- **WHEN** the values found in project files cannot be added to the redaction set
- **THEN** `scrim run` refuses to start the agent

#### Scenario: Session ends

- **WHEN** the session that registered project values ends or is swept
- **THEN** the values are wiped and the next snapshot no longer holds them

## ADDED Requirements

### Requirement: Project file overlay

With `run.project-overlay` on (the default) and the namespace view, `scrim run` SHALL show the agent
each project file in which the scan found a value as a read-only copy, identical to the file as
scanned except that each value is replaced by a placeholder that resolves for it. The real file SHALL
NOT be readable from the session. If a copy cannot be written before the start, `scrim run` SHALL
refuse to start the agent.

#### Scenario: Agent reads .env

- **WHEN** the agent runs `cat .env` on a file holding `export OPENAI_API_KEY=<value>`, a comment and
  `DATABASE_URL=postgres://app:<password>@db:5432/app`
- **THEN** it reads the same lines with placeholders in place of the key and of the password only,
  the URL still parses, and no value appears

#### Scenario: Agent edits an overlaid file

- **WHEN** the agent writes to an overlaid file
- **THEN** the write fails with a read-only file system error and the real file is unchanged

### Requirement: Overlay placeholder form

The placeholder in a copy SHALL be the catalog's declared placeholder, else the format-preserving
one, else the bracket form, the first that the value's place in the file holds unchanged; inside a
URL it SHALL be URL-safe or the bracket form percent-encoded.

#### Scenario: Short value in a URL

- **WHEN** a DSN's password has no format-preserving placeholder
- **THEN** the copy holds the bracket placeholder percent-encoded and the DSN still parses

### Requirement: Overlay follows the files

Rescans SHALL rewrite a copy whose file changed, in place, and a file that holds values for the
first time SHALL be overlaid and named on `scrim run`'s output. Without the namespace view the files
SHALL stay as they are and `scrim run` SHALL say they are not hidden.

#### Scenario: Value added outside the session

- **WHEN** the user adds a value to an overlaid file outside the session
- **THEN** after the next rescan the agent reads the new line with a placeholder

#### Scenario: Agent writes a new file with a value

- **WHEN** the agent creates `.env.local` holding a secret value during the session
- **THEN** after the rescan the file is shown with a placeholder, read-only, and `scrim run` prints a
  line naming it

#### Scenario: Host without the namespace view

- **WHEN** `scrim run` starts on macOS
- **THEN** the files are not overlaid, their values are redacted, and `scrim run` prints that project
  files are not hidden and why

### Requirement: Project values are injected toward their bound hosts

A project value's binding SHALL be, in order: the catalog entry whose reference is
`project://<file>#<key>` or `project://<file>`; the catalog credential bound to hosts whose current
value is the same; the hosts `scrim run` inferred from the project as `scrim catalog suggest` does;
or none, and then it SHALL be injected nowhere and a request carrying its placeholder refused. A
catalog entry for one key SHALL NOT bind other keys of the same file.

#### Scenario: Program sends the placeholder to its bound host

- **WHEN** a program in the session reads `ACME_API_KEY` from the overlaid `.env`, whose
  `ACME_API_URL` names `api.acme.test`, and sends it in a header to `api.acme.test`
- **THEN** `api.acme.test` receives the real value

#### Scenario: Placeholder sent elsewhere

- **WHEN** the same placeholder is sent to another host, or the placeholder of an unbound value is
  sent anywhere
- **THEN** the request is refused and nothing reaches the host

#### Scenario: Catalog entry for the place

- **WHEN** the catalog has `stripe: {ref: project://.env#STRIPE_SECRET_KEY, hosts: [api.stripe.com], placeholder: SCRIM_STRIPE_KEY}`
- **THEN** the copy shows `SCRIM_STRIPE_KEY` for that key, it is injected toward `api.stripe.com`,
  and the file's other keys keep their own bindings

### Requirement: Only scrim run registers project values

The daemon SHALL accept a session's project values, their host hints, and answer with their
placeholders and bindings, only from the session's root process (the `scrim run` that minted it, by
PID and start time), and SHALL refuse and audit the call from any other process holding the session
token, the agent and its children included.

#### Scenario: Agent registers a guess

- **WHEN** the agent uses the session token from its environment to register a value
- **THEN** the call is refused with `forbidden`, nothing is registered, and the session's set is
  unchanged

### Requirement: Overlay listed before the start

`scrim run` SHALL print, before the agent starts, each overlaid file and key with its bound hosts
and where the binding came from, or "unbound", never a value.

#### Scenario: Listing before the start

- **WHEN** `scrim run` starts an agent in a project with overlaid files
- **THEN** it prints each file and key with its hosts and where they came from, or "unbound"

### Requirement: Home-wide hide patterns

`run.fs-view-hide` SHALL accept `**` path segments matching any number of directories, matching
regular files only. The default SHALL hide `**/.env`, `**/.env.*` and `**/*.env` except files ending
in the example suffixes the project scan skips. Project files the scan read SHALL NOT be hidden by
these patterns, and a file created after the session started SHALL NOT be hidden.

#### Scenario: Another project's .env

- **WHEN** the agent runs in `~/code/a` and runs `cat ~/code/b/.env` with the default configuration
- **THEN** the read fails, and `~/code/b/.env.example` stays readable

#### Scenario: Virtual environment named .env

- **WHEN** a directory `~/code/py/.env` holds a Python virtual environment
- **THEN** it is not hidden

### Requirement: Home-wide hide walk is bounded

`**` patterns SHALL be matched against one breadth-first walk of the home directory that does not
follow symbolic links, skips dependency, build, cache and tool directories, and stops at 8 levels,
200,000 entries, 2,000 matches or 3 seconds; `scrim run` SHALL then say how many levels were walked
completely and that files beyond the bound are not hidden.

#### Scenario: Large home directory

- **WHEN** the walk reaches its time bound
- **THEN** the session starts and `scrim run` prints that the walk stopped early

#### Scenario: Large tool directory before the projects

- **WHEN** a directory sorting before `~/code` holds more entries than the bound, deep below home
- **THEN** `~/code/b/.env` is still hidden, because shallower levels are walked first

### Requirement: Covered paths replaced outside the session

In the namespace view, a path the view covers that is replaced, removed and created again outside
the session SHALL be covered again within a second by a keeper process in the session's namespaces
that only `scrim run` can instruct. If the keeper cannot cover it, `scrim run` SHALL stop the agent.

#### Scenario: Editor saves .env outside the session

- **WHEN** the user's editor writes a new `.env` and renames it over the overlaid one
- **THEN** within a second the agent reads the copy again, with a placeholder for the new value

#### Scenario: Keeper killed

- **WHEN** the keeper is gone and a covered path is replaced outside the session
- **THEN** `scrim run` prints a warning and stops the agent

### Requirement: Extra project files

`run.project-files` SHALL add project-relative patterns, `**` matching any number of directories,
to the files the scan reads and the overlay covers. An entry prefixed `all-keys:` SHALL make every
value in matching files secret, except empty values, references, placeholders, booleans and
punctuation.

#### Scenario: Value under a plain name

- **WHEN** `run.project-files` holds `all-keys:**/.envrc` and `deploy/.envrc` holds `export STRIPE=<value>`
- **THEN** the agent reads `deploy/.envrc` with a placeholder for that value

### Requirement: Secret values of any length are redacted

A value under a secret key in a project file SHALL be registered for redaction and shown in the
overlay with its placeholder however short it is. The scan SHALL skip only what is not a secret
value: empty values, references and placeholders, booleans, sops ciphertext, one repeated
character, punctuation, paths and template text (`placeholder`, `your-token`). Weak or default
passwords, including `changeme`, `password` and `secret`, SHALL NOT be skipped.

#### Scenario: Short password

- **WHEN** a `.env` holds `DB_PASSWORD=hunter2`
- **THEN** the value is registered for redaction
- **AND** the agent reads `DB_PASSWORD=` followed by its placeholder

### Requirement: Values the data plane does not redact are named

When the data plane reports a registered project value as not redacted (an older data plane refuses
values shorter than 4 bytes), `scrim run` SHALL still start the agent, SHALL warn naming each such
value's file, line and key but never its value, and the overlay SHALL show that value as asterisks.

#### Scenario: Value the data plane does not redact

- **WHEN** a `.env` holds `PIN_SECRET=q7z` and the data plane reports that value as not redacted
- **THEN** `scrim run` warns that `.env:1 PIN_SECRET` is NOT redacted
- **AND** the agent reads `PIN_SECRET=***`

### Requirement: Dotenv files are read in full

The scan SHALL read `.env`, `.env.*`, `*.env` and `.envrc` files as dotenv: quoted values spanning
lines, `export`, spaces around `=`, `KEY: value`, CRLF, a byte order mark, comments and repeated keys,
taking wherever parsers disagree the reading that leaves no part of a value in the copy.

#### Scenario: PEM key across lines

- **WHEN** a `.env` holds a double-quoted private key over several lines and the same key twice
- **THEN** the copy holds one placeholder in its place, every occurrence is replaced, and no line of
  the key is left

### Requirement: Files the scan cannot parse are hidden

A project file the scan cannot read with confidence (a dotenv line that is not `KEY=VALUE`, an
unclosed quote, a multi-line quoted value the parsers read differently, a secret key whose value is
a YAML block) SHALL be hidden from the session, not overlaid, and named by `scrim run`.

#### Scenario: Unclosed quote

- **WHEN** a `.env.local` holds a quoted value that never closes
- **THEN** reading it in the session fails and `scrim run` names the file and the reason

### Requirement: Working directory and its parents are checked

`scrim run` SHALL check the working directory and every directory above it up to `/` directly, and
hide each dotenv file and each file matching a hide pattern there, whatever the bounds of the home
walk. Outside `$HOME` the home mirror SHALL list such files as not covered.

#### Scenario: Parent .env with a bounded walk

- **WHEN** the home walk stops at its bound and the agent runs in `~/code/app`
- **THEN** `~/code/.env` and `~/.env` are still unreadable in the namespace view

### Requirement: Hide patterns at absolute paths

`run.fs-view-hide` SHALL accept absolute patterns. A `**` one SHALL be walked from the directories
before its first wildcard, with the home walk's bounds, and SHALL be refused when that leaves only
`/`.

#### Scenario: Whole filesystem

- **WHEN** `run.fs-view-hide` holds `/**/.env`
- **THEN** the configuration is refused with an error saying it would walk the whole filesystem

#### Scenario: Server directory

- **WHEN** `run.fs-view-hide` holds `/srv/**/.env` and `/srv/app/.env` exists
- **THEN** it is unreadable in the namespace view

### Requirement: Protections reported before the start

`scrim run` SHALL print before the agent starts which protections are active and which are not:
project files overlaid or not, the filesystem view, and the network. With the overlay active and the
network open, it SHALL say that services outside the session can read the real files and that
`run.network: proxy-only` closes this.

#### Scenario: Overlay with the open network

- **WHEN** `scrim run` starts an agent with overlaid files and `run.network` at its default
- **THEN** it prints that commands can read the real files through outside services and that
  `run.network: proxy-only` closes this

### Requirement: sops ciphertext is not a secret

The scan SHALL skip a value of the exact sops ciphertext form `ENC[<cipher>,data:,iv:,tag:,type:]`
and the metadata sops writes into a file, so such values are neither redacted, overlaid nor offered
to `scrim project move`. A value that only resembles that form SHALL still be found.

#### Scenario: sops-encrypted .env

- **WHEN** every value of a `.env` is sops ciphertext and it holds sops's `sops_*` metadata
- **THEN** the scan finds nothing in it and it is not overlaid

#### Scenario: Lookalike

- **WHEN** a `.env` holds `API_TOKEN=ENC[<plain text>]` that is not sops ciphertext
- **THEN** the value is found

### Requirement: Secrets in the environment

With `run.environment-placeholders` on (the default), `scrim run` SHALL register the value of each
inherited variable whose name says it holds a secret and whose value the project scan would register
under such a key, bind it as a project value with the host inferred from its name as a hint, and give
the agent the placeholder scrim returns in place of the value. Every registration of the session's
values SHALL include them. If they cannot be registered, `scrim run` SHALL NOT start the agent.

#### Scenario: GITHUB_TOKEN exported in the shell

- **WHEN** the user's shell exports `GITHUB_TOKEN` and runs `scrim run`
- **THEN** the agent's `GITHUB_TOKEN` holds a placeholder, the value is redacted from the session's
  requests and injected toward `api.github.com`, and `scrim run` prints `GITHUB_TOKEN` with that host

#### Scenario: Rescan keeps environment values

- **WHEN** a project file changes while the agent runs and its values are registered again
- **THEN** the new registration still holds the environment values

#### Scenario: Not a project

- **WHEN** `scrim run` starts in the home directory, which is not scanned
- **THEN** the environment values are still registered and replaced

#### Scenario: Registration of environment values fails

- **WHEN** the environment values cannot be added to the redaction set
- **THEN** `scrim run` refuses to start the agent and names `run.environment-placeholders`

#### Scenario: Turned off

- **WHEN** `run.environment-placeholders` is false
- **THEN** inherited variables reach the agent unchanged and nothing is registered for them

### Requirement: Environment variables left as they are

`scrim run` SHALL leave the variables it sets or removes itself, `SCRIM_*` variables and the provider
key variables an agent sends its own key in as they are. It SHALL list each replaced variable with
its hosts or "unbound" before the agent starts, and SHALL never print or log a value.

#### Scenario: Agent's own LLM key unchanged

- **WHEN** the environment holds `ANTHROPIC_API_KEY` and scrim holds no `anthropic-api-key`
  credential
- **THEN** the agent gets `ANTHROPIC_API_KEY` unchanged and keeps working with its own key

#### Scenario: Short or non-secret values

- **WHEN** a variable named like a secret holds fewer than 8 characters, a path or a boolean
- **THEN** it reaches the agent unchanged and is not registered
