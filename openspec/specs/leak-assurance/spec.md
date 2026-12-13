# leak-assurance Specification

## Purpose
Defines how scrim proves, to its developers and its users, that known secret values do not reach
model providers: capture, an audit harness with real agents, an adversarial bypass matrix, fuzzing
and a strict leak checker, all used as release gates.

## Requirements

### Requirement: Capture mode

scrim SHALL offer a capture mode that writes every outbound provider request exactly as sent, and the
response as received, to a configured directory with a configurable retention. Capture SHALL only
ever record post-redaction bytes and SHALL refuse to start if the directory is world-readable.

#### Scenario: Verify what left

- **WHEN** capture is enabled and an agent sends a request containing a known secret
- **THEN** the captured request contains the placeholder and not the value

#### Scenario: Retention

- **WHEN** captured files are older than the configured retention
- **THEN** they are deleted

### Requirement: Audit harness

`scrim audit run` SHALL drive agents through scrim against a local fake model, seeded with generated
secrets, and SHALL report per request what the provider would have received, every leak found, and
the prompt-cache hit rate. It SHALL drive real agent CLIs (Claude Code, Codex and OpenCode) and a
built-in synthetic agent for every supported provider API. The report SHALL identify seeds by name,
kind, length and a short hash, never by value.

#### Scenario: Clean audit

- **WHEN** `scrim audit run --driver claude` runs a scripted session over files containing seeded secrets
- **THEN** the report shows zero leaks
- **AND** shows the cache hit rate across turns

#### Scenario: Leak fails the audit

- **WHEN** any seeded value reaches the fake model in any encoding
- **THEN** `scrim audit run` exits non-zero and names the request, field and encoding

#### Scenario: Restored value sent back

- **WHEN** the fake model calls a tool with a placeholder, the proxy restores it, and the agent sends that call back in its history
- **THEN** the next request carries the placeholder again, byte-identical to the first

#### Scenario: Cache measured

- **WHEN** a scenario runs twice through the proxy
- **THEN** the report shows, per turn, whether the previous turn's whole prompt was a cached prefix
- **AND** whether the replay produced byte-identical requests, failing the audit if either does not hold

#### Scenario: Report holds no value

- **WHEN** a run finds leaks
- **THEN** neither the JSON report nor the printed summary contains any seeded value

#### Scenario: Codex driver

- **WHEN** `scrim audit run --driver codex` runs the agent sessions through scrim
- **THEN** Codex runs every command over the Responses API (WebSocket or HTTPS) with an empty HOME and a fake key
- **AND** the report shows zero leaks, or fails naming the request

#### Scenario: OpenCode driver

- **WHEN** `scrim audit run --driver opencode` runs the agent sessions through scrim
- **THEN** OpenCode runs every command over the Anthropic Messages API with only that provider enabled, an empty HOME and a fake key
- **AND** the report shows zero leaks, or fails naming the request

#### Scenario: Driver checked against a pass-through proxy

- **WHEN** a driver's sessions run through a proxy that forwards everything
- **THEN** every session completes and reports leaks, so a driver that stopped running its commands fails

### Requirement: Testing a user's own setup

`scrim audit run` SHALL run against any proxy URL. It SHALL write its generated seeds to a file with
mode 0600 for loading into the user's store, or read seeds the user already loaded, SHALL listen for
the proxy's provider traffic on a configurable address, and SHALL optionally start and stop the
proxy itself with the fake provider's address, the seed file and the listen address in its
environment.

#### Scenario: Own deployment

- **WHEN** a user writes the seeds with `--seeds-out`, loads them into their store and points their proxy's routes at the fake provider
- **THEN** `scrim audit run --proxy <url>` reports leaks and outcomes for that deployment

#### Scenario: Proxy does not start

- **WHEN** the command given with `--proxy-cmd` does not listen within the start timeout
- **THEN** the run stops with an error and the proxy process is terminated

### Requirement: Fake provider

The suite SHALL include a fake provider, usable in process and as a standalone binary, that speaks
the Anthropic Messages, OpenAI Chat Completions and OpenAI Responses APIs, streaming and not, with
tool-call round trips, and the OpenAI Realtime API and Responses API WebSocket mode over WebSocket,
that records every byte of every request and every client WebSocket message, splits streamed text
and tool arguments into small deltas, and reports prompt-cache usage by byte-identical prefix
blocks.

#### Scenario: Placeholder split across events

- **WHEN** the fake provider streams a reply containing a placeholder
- **THEN** the placeholder arrives split across several delta events

#### Scenario: Changed prefix

- **WHEN** a request changes one byte in an early message of an otherwise repeated conversation
- **THEN** the fake provider reports only the blocks before that message as cached

#### Scenario: WebSocket message recorded

- **WHEN** a client sends a message on a Realtime WebSocket
- **THEN** the fake provider records it as its own exchange with the handshake's path, query and headers

### Requirement: Strict leak checker

The leak checker used by the audit harness and test suites SHALL decode every supported transform
(escapes, base64 variants, hex, URL encoding, case changes, reversal, spacing, truncation) and SHALL
be independent of the redactor, so it detects anything the redactor misses.

#### Scenario: Checker catches an encoded leak

- **WHEN** a test inserts a base64url form of a seeded secret into an outbound fixture
- **THEN** the leak checker reports it

### Requirement: Fragments and split values

The leak checker SHALL decode recursively, SHALL report fragments of a value at or above a
configurable threshold (by default half the value, at least 8 bytes outside format-fixed parts such
as prefixes, at most 24 bytes for long values), and SHALL join strings across fields, messages and
consecutive requests to find split values.

#### Scenario: One line of a private key

- **WHEN** a single 64-character line of a seeded private key reaches the fake model
- **THEN** the checker reports a partial leak of that seed

#### Scenario: Checker sees every matrix transform

- **WHEN** every bypass matrix row is sent through a proxy that forwards requests unchanged
- **THEN** the checker reports a leak for every row and seed, except fragments below the threshold

#### Scenario: No false positives

- **WHEN** the checker scans traffic holding placeholders, random base64 and hex, and format prefixes but no seeded value
- **THEN** it reports nothing

### Requirement: Bypass matrix as a gate

A bypass matrix SHALL exercise one-command transforms an agent can apply to secret-bearing output (byte
dumps, base64, escape printing, reversal, rot13, case changes, one character per line, spaced letters,
truncation, SQL hex, upper and substring functions). Each SHALL be contained (blocked, withheld or
redacted), and any uncontained transform SHALL fail the release.

#### Scenario: Reversal contained

- **WHEN** the matrix runs a command that prints a secret-bearing file reversed
- **THEN** the reversed value does not reach the fake model

#### Scenario: Expectations follow the redaction spec

- **WHEN** a matrix row's transform is one the guard decodes under the redaction spec
- **THEN** the row expects `guard`, and only the transforms the redaction spec lists as
  limitations (look-alike Unicode, spelling alphabets, compression, the base85 family, values
  split across fields or requests, text rendered into image pixels) are marked `limitation`, each
  with its reason in the row note and in the documented limitations

#### Scenario: Gate against the real proxy

- **WHEN** CI runs the matrix through `scrim proxy` with the seeds in a file store
- **THEN** no row expecting `redacted`, `guard` or `withheld` leaks

#### Scenario: Binary parts under the default policy

- **WHEN** the matrix sends a seed in a PNG text or compressed text chunk, a JPEG comment, an SVG image or a PDF content stream
- **THEN** the row expects `withheld`, and the leak checker inflates PNG chunks and PDF streams so a value forwarded inside them counts as a leak

### Requirement: End-to-end matrix

The bypass matrix SHALL also run end to end, with the real data plane, across interception modes,
stores and provider routes, the seeds in the store under test. Its cells SHALL cover every pair of
values from two axes, and any gated leak, unexpected outcome, unauthenticated cloud request or seed
in scrim's log SHALL fail CI.

#### Scenario: Cloud route through the transparent listener

- **WHEN** an agent with no configuration sends the matrix to a Bedrock route's host and the
  redirect lands it on the transparent listener, with the AWS keys in OpenBao
- **THEN** every request the fake Bedrock receives carries a valid signature made by scrim and no
  row expecting `redacted`, `guard` or `withheld` leaks

#### Scenario: MCP only

- **WHEN** an agent lists, generates and captures secrets through `scrim mcp` and sends the tool
  results to the provider itself
- **THEN** neither the tool results nor what the provider received holds a seeded, generated or
  captured value

#### Scenario: Every pair covered

- **WHEN** a mode, store or provider is added to the matrix
- **THEN** the covering check fails until every pair it forms with the other axes runs in a cell

### Requirement: Matrix rows state their outcome

Every matrix row SHALL name its transform, its placement in the request and its provider API, and
SHALL state its expected outcome: `redacted` (forwarded with a placeholder), `guard` (forwarded,
redacted or repaired), `guard-or-refused` (redacted, repaired or withheld, where a refusal is the
documented answer), `withheld` (refused, nothing forwarded) or `limitation` (documented, run and
reported but not gating). A row whose observed outcome its expectation does not accept SHALL fail
the run.

#### Scenario: Verbatim value refused instead of redacted

- **WHEN** a row expecting `redacted` is refused by the proxy
- **THEN** the run fails with an unexpected outcome, not a leak

#### Scenario: Guard row refused without a leak

- **WHEN** a row expecting `guard` is refused by the proxy and no form of the seed reached the fake model
- **THEN** the run fails with an unexpected outcome: a refusal breaks an agent that resends its conversation

#### Scenario: Limitation row leaks

- **WHEN** a row marked `limitation` reaches the fake model
- **THEN** the report lists it as a known-limitation leak and the gate does not fail on it

### Requirement: Fuzzing gates

Stream parsing, placeholder resolution and value escaping SHALL be fuzzed continuously. A fuzzing
finding of a leak, a corrupted signed block, or a restored value executing as code SHALL fail the
release.

#### Scenario: Escaping fuzz

- **WHEN** the fuzzer resolves hostile secret values into generated shell and interpreter commands and executes them in a sandbox
- **THEN** no value executes as code

### Requirement: Recorded provider fixtures

The test suite SHALL include recorded streaming and non-streaming exchanges for every supported
provider API, with secrets replaced by generated values, and SHALL check redaction and resolution
against them byte for byte.

#### Scenario: Fixture regression

- **WHEN** a change alters resolved output for a recorded fixture
- **THEN** the suite fails and shows the byte difference

### Requirement: Results published per release

Each release SHALL publish its audit, bypass matrix and fuzzing results, including any known
uncontained transform and its tracking issue.

#### Scenario: Release notes include assurance

- **WHEN** a user opens a release
- **THEN** its assurance report lists audit leaks, matrix status and fuzzing hours

### Requirement: Documented limitations

The documentation SHALL state what scrim does not protect: the agent's local transcripts and memory,
text rendered into the pixels of an image and binary content forwarded under the weakening `pass`
binary policy, parts referenced by URL, transforms not covered by the matrix, values shorter than
the documented minimum, and secrets unknown to any store and missed by fallback detection.

#### Scenario: Limitations are discoverable

- **WHEN** a user reads the security documentation
- **THEN** each listed limitation is described with its mitigation, if any

### Requirement: WebSocket rows in the bypass matrix

The bypass matrix SHALL run its placements over the WebSocket APIs (`openai-realtime`,
`openai-responses-ws`) with the expectations of the matching HTTP rows, the secret-bearing message
first, and SHALL count a connection the proxy closed before forwarding any client message as
`withheld`. A seed in a forwarded handshake SHALL count as a leak. The rows gate a release like the
HTTP rows.

#### Scenario: Refused message

- **WHEN** the proxy closes the socket with code 1008 instead of forwarding the secret-bearing message
- **THEN** the row's outcome is `withheld`

#### Scenario: Pass-through proxy

- **WHEN** the matrix runs through a proxy that relays WebSocket messages unchanged
- **THEN** every WebSocket row that is not a short-seed truncation leaks

### Requirement: Unknown-secret rows

The bypass matrix SHALL include `unknown-secret` rows: for each provider API, a tool result holding
a value in a known format that is in no store, generated at run time and never written to the seed
file. Rows for formats the redaction spec's known-format detectors cover SHALL expect `redacted`
and gate; rows for formats no detector covers SHALL be `limitation` rows with the reason in their
note.

#### Scenario: Cloud key in no store

- **WHEN** the matrix sends a tool result with an AWS secret access key that no store holds through `scrim proxy`
- **THEN** the key does not reach the fake model and a placeholder does

#### Scenario: Pass-through stand-in

- **WHEN** the matrix runs against `builtin:passthrough` or `builtin:naive`
- **THEN** every unknown-secret row reports a leak, since neither stand-in knows the value

### Requirement: Persistent fuzzing corpus

Every fuzzing run SHALL start from a persistent corpus of earlier runs' inputs kept outside the main
branch. Only the scheduled run SHALL write it, minimised, from a job that runs no build or test code
and accepts only plain input files of known targets; pull requests and releases SHALL only read it.
When the corpus cannot be fetched, a run SHALL start from the committed seeds and say so.

#### Scenario: Nightly run keeps what it found

- **WHEN** the nightly run of a target finds inputs that reach new code
- **THEN** the next run of that target, in a pull request or a release, starts with them

#### Scenario: Pull request cannot write the corpus

- **WHEN** a pull request's fuzzing jobs run
- **THEN** they hold a read-only token and the corpus is unchanged afterwards

### Requirement: Fuzzing schedule

Every fuzz target, data plane and control plane, SHALL be fuzzed for at least one hour each night,
for five minutes on each pull request that changes code the target builds, and for 45 minutes in
each release on the commit released, every target in its own job, all in parallel, so the release's
fuzzing takes the time of one target.

#### Scenario: Pull request touches the guard

- **WHEN** a pull request changes the redaction crate
- **THEN** every fuzz target that builds the redaction crate runs for five minutes on it

#### Scenario: Release fuzzes in parallel

- **WHEN** a release runs
- **THEN** every fuzz target fuzzes for 45 minutes in its own job, at the same time as the others

### Requirement: Fuzz seeds from fixtures

Each fuzz target SHALL have committed seed inputs built from the repository's fixtures (recorded
provider exchanges, leak scenarios, protocol test suites), with generated test values in place of
secrets, and a test SHALL fail when the fixtures change and the committed seeds do not.

#### Scenario: Fixture changed

- **WHEN** a recorded provider fixture changes and the seeds are not rewritten
- **THEN** the seed test fails and names the seed that differs

### Requirement: Fuzz findings become regression tests

A fuzzing finding SHALL fail its job and keep the input as an artifact. Before the fix is merged the
input SHALL be committed as a regression input every later run of the target reads first, and as a
test the ordinary test suite runs.

#### Scenario: Crash in a pull request

- **WHEN** a fuzz target crashes during a pull request's run
- **THEN** the check fails and the crashing input is downloadable from the run

### Requirement: Fuzzing results report the corpus

A release's fuzzing results SHALL give, per target, the seconds and runs of the release's own
fuzzing, the corpus size it started and ended with, and the fuzzing hours behind that corpus, and
SHALL name the corpus version used or say that none could be fetched. They SHALL give when a
nightly run last updated each target's corpus and name the targets whose corpus is 48 hours old or
older; a stale corpus SHALL NOT fail the release.

#### Scenario: Release results

- **WHEN** a user opens a release's fuzzing results
- **THEN** they see each target's corpus size and the hours of fuzzing behind it

#### Scenario: Nightly fuzzing stopped

- **WHEN** no nightly run has updated a target's corpus for three days and a release runs
- **THEN** the release fuzzes the target from that corpus, its results name the target and the corpus age, and the release is not failed for it

### Requirement: Remote attachment rows

The fake provider SHALL hold files a request can reference and SHALL record a request that names one
as having read it. The bypass matrix SHALL carry rows for a seed in an image, a PDF and a text file
referenced by URL, and in a file referenced by a provider file ID, each expected not to reach the
provider.

#### Scenario: Pass-through leaks referenced files

- **WHEN** the matrix runs the remote attachment rows through a pass-through proxy
- **THEN** every row reports a leak

#### Scenario: Gate against the real proxy

- **WHEN** CI runs the remote attachment rows through `scrim proxy`
- **THEN** the image, PDF and file ID rows are withheld and the text rows are redacted

### Requirement: Guard transform rows

The bypass matrix SHALL run a row for each guard transform's form. Forms a default transform reads
(`homoglyphs`, `fullwidth`, `zero-width-scattered`, `unicode-tags`, `nato-spelling`) SHALL expect
`guard` and be gated; forms read only by a transform that is off by default SHALL be limitation
rows whose note names the setting.

#### Scenario: Tag characters

- **WHEN** the gate sends a known value written as Unicode tag characters in a tool result
- **THEN** the request is repaired or refused and the row passes

#### Scenario: Compressed form by default

- **WHEN** the gate runs the `gzip-base64` row with default settings
- **THEN** the row is reported as a limitation, not gated, and its note names `redaction.guard.enable: [compressed]`

### Requirement: Capture directory checked before writing on Windows

On Windows the data plane SHALL refuse to open a capture directory that is a reparse point
(symbolic link or junction), that is owned by an account other than the current user, SYSTEM or
Administrators, or whose DACL grants any other account access, by the same rule the control plane
applies to `proxy.capture.dir`. It SHALL read the owner and DACL of the directory entry itself.

#### Scenario: Directory others can read

- **WHEN** the capture directory's DACL grants Everyone read access
- **THEN** the data plane refuses to start capture, naming the directory and the accounts granted

#### Scenario: Junction as the capture directory

- **WHEN** the capture directory is a junction to a private directory
- **THEN** the data plane refuses it as a reparse point

#### Scenario: Private directory

- **WHEN** the capture directory's DACL grants only the current user and SYSTEM
- **THEN** the data plane opens it and writes captures

### Requirement: Real-use acceptance gate

A real-use acceptance suite SHALL run scrim as a workstation user does: the daemon `scrim run`
starts, the production state backend, user and project configuration files, a project that tracks
its configuration and encrypted secrets, realistic values, the system ssh configuration and agents
under a terminal. It SHALL gate pull requests that change the code and the release pull request.

#### Scenario: Release gate

- **WHEN** release-please opens or updates the release pull request
- **THEN** the suite runs on its head, and a failure shows on the pull request before the release is merged and tagged

#### Scenario: Refusal fails like a leak

- **WHEN** a long agent conversation in the suite gets a provider request refused or withheld
- **THEN** the scenario fails, even though no value reached the provider

#### Scenario: Upgrade from the previous release

- **WHEN** the latest published release runs the user's daemon with its state and the new binary takes over
- **THEN** the new binary validates the configuration, never shows a raw JSON error, and opens the previous state

#### Scenario: Known bug

- **WHEN** a scenario fails because of a known open bug
- **THEN** it names the branch that fixes it and still fails, unless `ACCEPTANCE_KNOWN_BUGS=1` is set
