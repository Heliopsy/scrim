## MODIFIED Requirements

### Requirement: Project values in force before the first request

Values found in project files SHALL be in force in the data plane before the agent's first request,
SHALL be redacted from every provider request whatever their length, and SHALL leave the redaction
set when the session ends. A value the session sees in clear SHALL be watched on egress; a value
the session sees as a placeholder SHALL be injected only toward the hosts its binding names. If the
values cannot be registered, `scrim run` SHALL NOT start the agent.

#### Scenario: Registration fails

- **WHEN** the values found in project files cannot be added to the redaction set
- **THEN** `scrim run` refuses to start the agent

#### Scenario: Session ends

- **WHEN** the session that registered project values ends or is swept
- **THEN** the values are wiped and the next snapshot no longer holds them

#### Scenario: Short value redacted

- **WHEN** `.env` holds `POSTGRES_PASSWORD=postgres` and the agent prints the file
- **THEN** the provider receives a placeholder in place of `postgres`

## ADDED Requirements

### Requirement: Real values in the session

With `run.project-overlay` and `run.environment-placeholders` off (the defaults), `scrim run` SHALL
let programs in the session read the real project files and SHALL pass the real values of
inherited secret-looking variables, while still registering every such value for redaction before
the agent starts. Store and catalog credentials SHALL keep reaching the session as placeholders,
injected toward their bound hosts.

#### Scenario: Program reads .env

- **WHEN** a program in the session reads `DATABASE_PASSWORD` from the project's `.env` and logs in
  to a database with it
- **THEN** it reads the real value and the login succeeds
- **AND** a provider request that carries the program's output holds a placeholder in place of the
  value

#### Scenario: Inherited variable

- **WHEN** the user's shell exports `HCLOUD_TOKEN` and runs `scrim run`
- **THEN** a program in the session sees the real token in `HCLOUD_TOKEN`
- **AND** the token is redacted from provider requests

#### Scenario: Catalog credential keeps its placeholder

- **WHEN** a catalog entry binds `bao://kv/agents/github#token` to `api.github.com` and declares
  `SCRIM_GITHUB_TOKEN`
- **THEN** the session sees `SCRIM_GITHUB_TOKEN` and the value is injected toward `api.github.com`
  only, as before

### Requirement: Placeholder view as the stricter mode

With `run.project-overlay` on, `scrim run` SHALL show project files with placeholders, read-only,
as the `project-overlay` change specifies, and with `run.environment-placeholders` on it SHALL give
inherited secret-looking variables placeholders. A value the session sees only as a placeholder
SHALL NOT be watched on egress.

#### Scenario: Overlay turned on

- **WHEN** a user sets `run.project-overlay: true` and the agent runs `cat .env`
- **THEN** it reads placeholders and the file is read-only, as in 2.2.0

### Requirement: Session values are watched on egress

The tool proxy SHALL scan every request it would send upstream (path, query, header values,
decoded `Authorization: Basic` credentials and the decoded body) for each watched value, in the
forms the data plane guard reads (raw, JSON and URL escaping, base64, hex, configured transforms).
A body that cannot be decoded SHALL be scanned as sent. If the scan fails, the request SHALL be
refused.

#### Scenario: Value in a JSON body

- **WHEN** a program in the session sends `{"q": "<value>"}` to a host the value is not allowed
  toward
- **THEN** the value is found and the request is decided as an egress of that value

#### Scenario: Value base64-encoded in a header

- **WHEN** a program sends the value base64-encoded in a custom header
- **THEN** the value is found

#### Scenario: Dictionary word not watched

- **WHEN** `.env` holds `POSTGRES_PASSWORD=postgres` and a program fetches
  `https://registry.npmjs.org/postgres`
- **THEN** the request is not held

### Requirement: Which session values are watched

A value SHALL be watched on egress when a program of a session can read it in clear, its length is
at least `run.egress-min-length` (default 8), and it is not made of ASCII letters only and shorter
than 12 bytes.

#### Scenario: Personal number

- **WHEN** `.env` holds a 10-digit personal number under `EGN`
- **THEN** it is watched

#### Scenario: Placeholder view

- **WHEN** `run.project-overlay` is on
- **THEN** the project values the session sees as placeholders are not watched

### Requirement: Session values toward allowed hosts

A watched value found in a request toward a host its binding names (a catalog entry for its place,
a catalog credential with the same value, or the host `scrim run` inferred) SHALL pass in any
location of the request without an ask.

#### Scenario: Inferred host

- **WHEN** `.env` holds `ACME_API_KEY` and `ACME_API_URL=https://api.acme.test` and a program sends
  the key in a JSON body to `api.acme.test`
- **THEN** the request is sent unchanged with the value

### Requirement: Session values toward other hosts are decided

A watched value found in a request toward a host its binding does not name SHALL be decided as the
operation `egress` (policy-approvals, "Egress decisions"). The request SHALL be held until the
decision and SHALL be refused with `403` and code `egress_denied`, naming the reference and the
host and never the value, when the decision is not allow. A value found in a streamed body over the
buffering limit toward such a host SHALL cut the request off without an ask.

#### Scenario: Paste to a new host, denied

- **WHEN** a program in the session posts the value to `paste.example` and the user denies the ask
- **THEN** `paste.example` receives nothing and the program gets `403 egress_denied`

#### Scenario: Paste to a new host, allowed always

- **WHEN** the user answers the same ask with "Always"
- **THEN** the request is sent, and later requests with that value to `paste.example`, in this and
  later sessions of the same agent identity, are sent without asking

#### Scenario: Large upload

- **WHEN** a program streams a 100 MiB body holding the value to a host not allowed
- **THEN** the request is cut off and audited as refused
