# redaction Specification

## Purpose
Redaction finds every known secret value in traffic bound for a model provider and replaces it with
a deterministic placeholder, checks the result independently, and resolves placeholders in responses
only where the tool policy allows.

## Requirements

### Requirement: Known values are matched

Redaction SHALL match every secret value currently known from the configured stores, wherever it
appears in a request, and SHALL refuse requests while the set of known values has not yet loaded.

#### Scenario: Secret read from a file

- **WHEN** a tool result in the request contains a value stored in a configured store
- **THEN** the forwarded request contains the value's placeholder instead of the value

#### Scenario: Known values not loaded yet

- **WHEN** a request arrives before the known values have loaded from the stores
- **THEN** the request is refused with an error stating redaction is not ready

### Requirement: Encoded variants are matched

Redaction SHALL also match each known value in its JSON-escaped, base64 (standard and URL-safe, at
every byte offset), hexadecimal and URL-encoded forms, and SHALL replace each occurrence with the
placeholder.

#### Scenario: Base64-encoded secret in a log

- **WHEN** a request contains the base64 encoding of a known value embedded at any offset
- **THEN** the forwarded request contains no substring that decodes back to the value

### Requirement: Nested JSON is matched

JSON text inside a JSON string (tool-call `arguments`, a tool result holding `JSON.stringify`
output, an MCP text block wrapping JSON) escapes a value once per level. Redaction SHALL match each
value JSON-escaped up to `redaction.json_depth` times (default 3, accepted 2 to 4), and the guard
SHALL unescape the outgoing bytes as often. Identical escaped forms SHALL be compiled once.

#### Scenario: Value without JSON-escaped characters

- **WHEN** a known value contains no character any JSON escaping style changes
- **THEN** nesting adds no compiled patterns for it

#### Scenario: Inner and outer serialisers differ

- **WHEN** a value's inner levels are escaped in any JSON style redaction matches singly and its
  outer levels in minimal, Go HTML-safe or non-ASCII `\uXXXX` escaping
- **THEN** the redactor replaces it, and other mixes of styles are left to the guard

#### Scenario: Password with quotes in tool-call arguments

- **WHEN** an OpenAI Chat request carries a known value containing `"` and `\` inside a prior tool
  call's `arguments`, and inside a tool result whose JSON holds another JSON string
- **THEN** the forwarded request holds the placeholder at both places and no string, decoded to
  any depth up to `redaction.json_depth`, contains the value

#### Scenario: Nesting the redactor does not compile

- **WHEN** a value reaches the guard JSON-escaped up to `redaction.json_depth` times in any mix of
  styles, including every character as `\uXXXX`
- **THEN** the guard finds it in the matching unescaped view and repairs the escaped bytes, so
  the body stays valid JSON at every level

#### Scenario: Escapes that spell escapes

- **WHEN** a value's escapes are escaped again so that a level's escapes decode only to `\`, `u`
  and hex digits, none of them bytes of any known value (`\u005c\u0075\u0030\u0030\u0030\u0030` for
  `\u0000`)
- **THEN** the guard still unescapes every round up to `redaction.json_depth` and finds the value

#### Scenario: Nesting past the depth

- **WHEN** a value is JSON-escaped more times than `redaction.json_depth`, including when
  backslashes before an escaped form pair with its own and push it one round deeper
- **THEN** the guard is not required to find it except as a fragment, and the documentation lists
  the limitation with `redaction.json_depth` 4 as its mitigation

### Requirement: Short values

Values shorter than the configured minimum length (`redaction.min_length`, default 8 bytes) SHALL
be matched only verbatim and in their complete encodings, never as fragments such as the inner
base64 substring of a longer stream, and the status command SHALL list how many known values fall
below the minimum.

#### Scenario: Eight-character password

- **WHEN** a known value is shorter than the minimum length
- **THEN** it is replaced where it appears whole and the status command reports it as a short value

#### Scenario: Short value inside base64

- **WHEN** a short value is base64-encoded together with other bytes
- **THEN** the encoded stream is not altered, while the base64 encoding of the value alone is replaced

### Requirement: Value floor

Values shorter than the floor (`redaction.short_floor`, default and minimum 4 bytes) SHALL be
protected as whole words (see "Values below the floor are matched as whole words"); only empty
values SHALL be rejected when the value set is built and listed by reference in the status output
as not protected. Values of the floor and longer SHALL be matched inside longer words as well.

#### Scenario: Value below the floor

- **WHEN** a store holds a three-byte value
- **THEN** the value set builds with it, the status command lists no unprotected reference for it,
  and the value is replaced where it stands as a word

#### Scenario: Empty value

- **WHEN** a store holds an empty value
- **THEN** the value set builds without it and the status command names its reference as
  unprotected

### Requirement: Values inside other values

When a known value lies inside another one, raw or in hex form, replacing the shorter value
SHALL NOT leave the rest of the longer one in the outgoing bytes: the redactor SHALL replace the
whole occurrence of the longer value, in any form the guard decodes, with its placeholder, or the
request SHALL be refused.

#### Scenario: Cloud emulator credential inside an API key

- **WHEN** `test` (LocalStack's default credentials) and an API key `sk-test-...` are both known,
  and a tool result holds the key as hex wrapped at 60 columns, `xxd` or `hexdump -C` output, or
  truncated to the part that ends with or starts at the shorter value
- **THEN** the whole occurrence of the key is replaced with the key's placeholder and no run of the
  key's bytes reaches the provider in any form the guard decodes

#### Scenario: Shorter value on its own

- **WHEN** the shorter value appears with bytes on both sides that cannot border it inside an
  encoding of the longer value (spaces in prose, `test_case`)
- **THEN** it is replaced with its own placeholder and the guard is not asked about it

### Requirement: Deterministic placeholders

Each value SHALL map to a placeholder derived from a keyed hash of the value, so the same value
always yields the same placeholder across requests, sessions and replicas sharing the key. The
placeholder SHALL name the secret reference's alias, never the value.

#### Scenario: Same secret in two requests

- **WHEN** the same value appears in two separate requests
- **THEN** both forwarded requests contain the identical placeholder

### Requirement: Placeholder format

Placeholders SHALL use a fixed, documented format with distinctive delimiters that compression and
tokenisation do not split or alter, and SHALL be valid inside JSON strings, shell words and source
code without escaping. The format SHALL be `⟦scrim:<slug>:<vv><tag>⟧` with `⟦` U+27E6 and `⟧`
U+27E7, or `⟦scrim:<slug>:<vv><tag>.<case>⟧` with a case suffix (see "Case survives the round
trip"), at most 96 bytes.

#### Scenario: Placeholder survives a compression proxy

- **WHEN** a placeholder passes through a chained context-compression proxy and back
- **THEN** the placeholder returned by the model is byte-identical and resolves

#### Scenario: Placeholder in a shell command

- **WHEN** a placeholder appears unquoted in a shell word, a JSON string or a YAML plain scalar
- **THEN** it needs no escaping and contains no whitespace or shell metacharacter

### Requirement: Percent-form placeholders

Where only ASCII may go (an HTTP request header value or request target), a placeholder SHALL be
written in its percent form `%E2%9F%A6scrim:<slug>:<vv><tag>%E2%9F%A7`, at most 108 bytes: the
two brackets percent-encoded in either hex case, a case suffix kept before the closing bracket,
nothing else changed. It SHALL resolve wherever the placeholder resolves, the redactor and guard
SHALL treat it as that placeholder, and a value restored in its place SHALL be percent-encoded.

#### Scenario: Placeholder in a request header

- **WHEN** a known value in a request header value is replaced
- **THEN** the header carries the placeholder's percent form, holds only visible ASCII (an RFC 9110 field-value without obs-text), is accepted by a provider front end that rejects obs-text, and resolves to the same entry as the placeholder

#### Scenario: Percent-form placeholder restored

- **WHEN** a model's tool call carries a display value's placeholder in percent form and the tool policy restores it
- **THEN** the tool receives the value percent-encoded in its place

### Requirement: Placeholder fields

The slug SHALL be the reference alias in `[a-z0-9-]`, 1 to 48 bytes, not starting or ending with
`-`. `<vv>` SHALL be the key version as two lowercase hexadecimal digits, `01` to `ff`. `<tag>`
SHALL be the first 8 bytes of `HMAC-SHA256(key, "scrim-placeholder-v1" || 0x00 || value)` as 16
lowercase hexadecimal digits.

#### Scenario: Pinned derivation

- **WHEN** the value `correct horse battery staple` with slug `db-password` is placeholdered under key version 1 with key `0123456789abcdef0123456789abcdef`
- **THEN** the placeholder is `⟦scrim:db-password:0120a7d732ee4c8da2⟧` in every process and on every replica

### Requirement: Format-preserving placeholders

A credential MAY opt in (`placeholder_format: shape`) to a placeholder keeping the value's known
prefix, length and alphabet. The redactor SHALL write it, the resolver SHALL resolve it for every
retained key, one already in the input SHALL be copied byte for byte and never taken for a token
by a detector, and the guard SHALL check for the value as before. Display values and values
without a shape keep the bracket form.

#### Scenario: Client that checks the token prefix

- **WHEN** a GitHub token credential uses `placeholder_format: shape` and a CLI accepts only tokens of the form `ghp_` and 36 characters
- **THEN** the placeholder is `ghp_` and 36 characters, the CLI sends it, and the tool proxy injects the real token toward the bound host

#### Scenario: Guard still catches the value

- **WHEN** a request carries a shaped placeholder and, next to it, the raw value
- **THEN** the value is replaced and the guard finds the value if it is left anywhere, while the placeholder stays byte for byte

#### Scenario: Detector and shaped placeholder

- **WHEN** the agent's text holds a shaped GitHub placeholder and an unknown `ghp_` token
- **THEN** the placeholder is forwarded unchanged and the unknown token is replaced by the detector

### Requirement: Shaped placeholder layout

For a value of 16 to 1,024 visible ASCII bytes, a JWT SHALL become a fixed `alg: none` header,
`{"scrim":"<slug>"}` and drawn base64url characters (its signature's length, at least 22).
Otherwise the longest known token prefix and trailing `=` SHALL be kept (Slack and GitHub
fine-grained separators too), and the rest drawn from `A-Z2-7` after `AKIA` or `ASIA`, else from
the digit and letter classes and other characters the value holds.

#### Scenario: AWS access key id

- **WHEN** an `AKIA` access key id is placeholdered in shape
- **THEN** the placeholder is `AKIA` and 16 characters of `A-Z2-7`

### Requirement: Shaped placeholder draw

Characters SHALL be drawn from the bytes of `HMAC-SHA256(key, "scrim-placeholder-shape-v1" ||
0x00 || u32be(i) || slug || 0x00 || value)` for `i = 0, 1, ...`; a byte `b` SHALL be used when
`b < 256 - 256 mod n` and give character `b mod n` of the `n`-character alphabet. A value whose
drawn positions carry fewer than 64 bits (`count * floor(log2 n)`) has no shape. The control plane
and the data plane SHALL derive the same placeholder, checked by shared vectors.

#### Scenario: Pinned shaped derivation

- **WHEN** the value `ghp_TeStV4lu3N0tR34l0123456789abcdefABCD` with slug `github` is placeholdered in shape under key version 1 with key `0123456789abcdef0123456789abcdef`
- **THEN** the placeholder is `ghp_ViGGu17pAiIX4X4q0Jnc8ybu4sYAj9UXAfnb`, and its last six characters are not a CRC32 checksum of the first thirty

### Requirement: Shaped placeholders are not valid tokens

A shaped placeholder SHALL never carry a valid token checksum: after `ghp_`, `gho_`, `ghu_`,
`ghs_` and `ghr_` with 36 characters, the last character SHALL be drawn again while the last six
are a base62 CRC32 of the first thirty. A shaped placeholder equal to a known value or to another
shaped placeholder SHALL make the snapshot fail.

#### Scenario: Checksum

- **WHEN** two thousand GitHub-style values are placeholdered in shape
- **THEN** no placeholder's last six characters are a CRC32 checksum of its first thirty

### Requirement: Placeholder key rotation

The placeholder key SHALL be versioned. After rotation, new placeholders SHALL use the new key and
placeholders made with retained older keys SHALL still resolve until those keys are retired.

#### Scenario: Conversation spanning a rotation

- **WHEN** the key is rotated during an open conversation
- **THEN** placeholders from before the rotation still resolve in later responses

### Requirement: Fallback detectors

Redaction SHALL run configurable fallback detectors (pattern rules and entropy thresholds) for
secrets not in any store, replacing matches with placeholders. Each detector SHALL be individually
enabled, disabled or tuned in configuration, and the pattern rules SHALL also be switched as a
group (`redaction.detectors.enabled`, `redaction.detectors.disable`,
`redaction.detectors.enable`). An unknown rule name, or a name both enabled and disabled, SHALL be
a configuration error.

#### Scenario: Unknown token matching a pattern

- **WHEN** a request contains a token matching an enabled pattern rule that no store holds
- **THEN** the token is replaced with a placeholder and the audit log records the detector name

#### Scenario: Detector defaults

- **WHEN** no detector settings are configured
- **THEN** every built-in pattern rule except `generic-secret-assignment` is enabled, the entropy detector is disabled, and detector placeholders use the slug `det-<rule>` and never resolve to a value

#### Scenario: Group switch

- **WHEN** `redaction.detectors.enabled` is false
- **THEN** no pattern rule runs, whatever the `enable` and `disable` lists name

#### Scenario: One rule off

- **WHEN** `redaction.detectors.disable` names `slack-webhook-url`
- **THEN** a Slack webhook URL no store holds is forwarded, and every other rule still runs

### Requirement: Independent guard

After redaction, an independent guard SHALL scan the exact outgoing bytes for every known value and
its variants and repair any it finds (see "Guard repair rounds"). The guard SHALL not share
matching logic with the redactor. The one
exception runs the other way: around a match of a value that lies inside another one, the redactor
asks the guard's decoders what they read in its input (see "Values inside other values"); the
guard's check of the outgoing bytes does not depend on it.

#### Scenario: Redactor misses a value

- **WHEN** a known value remains in the bytes after redaction
- **THEN** the guard replaces it
- **AND** the audit log records a guard intervention

#### Scenario: Guard decodes what the redactor does not

- **WHEN** a known value of at least the minimum length reaches the guard upper-cased, JSON-escaped up to `redaction.json_depth` times, percent-encoded, base64-encoded at any alignment (wrapped or not), hex-encoded in any case, or in one of the tool transforms the guard decodes
- **THEN** the guard finds it in the decoded view, replaces the covering bytes with the value's placeholder, and checks the repaired bytes again

#### Scenario: Value bytes inside a genuine placeholder

- **WHEN** the slug or tag of a genuine placeholder (one that resolves with the current keyring) contains the bytes of a known value by coincidence, for example a short value of hex digits inside a tag
- **THEN** the redactor and the guard keep the placeholder byte for byte, and the occurrence is not a surviving value, because every byte of a genuine placeholder is fixed by the keyring, the slug and its own value
- **AND** the same bytes outside a genuine placeholder are replaced or refused like any other occurrence

#### Scenario: A repair leaves another value

- **WHEN** a replacement that is not a genuine placeholder carries another known value
- **THEN** the next round replaces that value too, and the request is forwarded with neither

#### Scenario: Repair cannot complete

- **WHEN** a known value is still present after the last repair round
- **THEN** the guard reports its byte range, and the request is forwarded only once the value's enclosing JSON string is withheld and the guard finds the result clean (see llm-proxy "Values left after repair are withheld"); otherwise it is refused and nothing is forwarded

#### Scenario: Refusal states its reason

- **WHEN** the guard refuses a request, because a value is still present after repair where nothing can be withheld, or because more places need repair than `redaction.guard.max-repairs` allows while `redaction.guard.on-limit` is `refuse`
- **THEN** the refusal message states the reason in plain words, `a value was still present after repair` or `too many places needed repair (N, limit M)` with the count and the limit, names the references of the values involved (at most three, the rest counted), and gives one next step
- **AND** the audit entry and the data plane's log line for the refusal carry the same reason and every reference involved
- **AND** none of them contains a value or any byte of the request

### Requirement: Guard decodes tool transforms

The guard SHALL find a known value of at least the minimum length in the output of tools agents
run over files: reversal, rot13, rot47, base64 of base64, base32, byte dumps joined across lines,
units written one at a time with a fixed separator, runs of byte escapes, and these inside a
base64 text data URL. Repairs SHALL cover a dump's ASCII column and keep JSON valid.

#### Scenario: Reversed value in a tool result

- **WHEN** a tool result holds the output of `rev` over a file containing a known value
- **THEN** the guard replaces the reversed value with the value's placeholder

#### Scenario: Byte dump across lines

- **WHEN** a tool result holds `xxd` output of a known value longer than one dump line
- **THEN** the guard joins the lines, replaces the hex groups and the ASCII column with the
  placeholder, and the body stays valid JSON

#### Scenario: Spaced letters in a header

- **WHEN** a request header carries a known value with a space after every character
- **THEN** the guard repairs the header or the request is refused

### Requirement: Guard fragments

The guard SHALL find any run of at least half a known value (at least the minimum length, at most
24 bytes) or of its reversal, unless the run holds fewer than the minimum length of bytes outside
the value's format-fixed parts (PEM armour, a JWT header and payload start).

#### Scenario: Half a value

- **WHEN** the first half of a 40-byte known value reaches the guard
- **THEN** the guard replaces it, while PEM armour or a JWT header alone is left unchanged

### Requirement: Guard decoder cost

Each transform decoder of the guard SHALL do bounded work per input byte, decode only runs above a
length threshold, see the whole body regardless of how the guard splits work between threads, and
allocate nothing on a clean request once its buffers have grown.

#### Scenario: Value across a worker cut

- **WHEN** a reversed or spaced value straddles the point where the guard splits a large body
  between worker threads
- **THEN** the guard still finds it

### Requirement: Guard decoding limitations

The guard SHALL NOT be required to decode look-alike Unicode (no shell tool produces it, tables
are unbounded), spelling alphabets (unbounded), compressed content (unbounded work per byte), the
base85 family (its alphabet covers most printable text), lower-case base32, other ciphers, or
fragments below the threshold, and the documentation SHALL list each with its reason.

#### Scenario: Documented limitation

- **WHEN** a known value reaches the guard in NATO spelling
- **THEN** the guard is not required to find it and the documentation lists the limitation

### Requirement: Split placeholders in streams

Placeholder resolution SHALL handle placeholders split across stream chunks and events of the same
content block, and SHALL emit an unresolvable fragment unchanged rather than a partial value.

#### Scenario: Placeholder across two chunks

- **WHEN** a placeholder arrives split across two streamed chunks
- **THEN** the agent receives the resolved form exactly once, in order

### Requirement: Signed content is byte-identical

Content the provider signs or verifies on return, such as thinking blocks and their signatures,
SHALL reach the provider again with exactly the bytes the provider produced.

#### Scenario: Thinking block sent back

- **WHEN** an agent sends a prior thinking block and its signature back in a later request
- **THEN** the provider receives the block byte-identical to what it originally emitted

### Requirement: Prompt-cache stability

Redaction of an unchanged conversation prefix SHALL produce byte-identical output on every request,
so provider prompt caching keeps working.

#### Scenario: Repeated prefix

- **WHEN** two consecutive requests share the same conversation prefix
- **THEN** the redacted prefixes are byte-identical

#### Scenario: Placeholder from an earlier turn

- **WHEN** a request carries a placeholder that resolves with the current keyring, and a known value happens to occur inside its text
- **THEN** the placeholder is forwarded byte-identical rather than redacted again

### Requirement: Resolution follows tool policy

Placeholders in responses SHALL be resolved to real values only in tool calls the tool policy
allows. Read, search and shell tools MAY receive values classed as display data; edit and write
tools only values already in the target file; unknown and network-capable tools none.

#### Scenario: Unknown tool

- **WHEN** a model calls a tool the policy does not name, with a placeholder in its arguments
- **THEN** the tool receives the placeholder unresolved

#### Scenario: Write introducing a new value

- **WHEN** a write tool call would put a resolved value into a file that does not already contain it
- **THEN** the value stays a placeholder in that call

#### Scenario: Network-capable tool

- **WHEN** a model calls a web fetch tool with a display value's placeholder in its arguments
- **THEN** the tool receives the placeholder unresolved

### Requirement: Tool roles

Each tool name SHALL map to one role, `read`, `search`, `shell`, `edit`, `write`, `network` or
`none`, from the built-in table (Claude Code, Codex CLI and Gemini CLI tool names) or a tool alias.
Shell and edit decisions SHALL be taken on the complete arguments of the call, and while those
stream in the placeholder SHALL stay. Policy rules SHALL only take a restore away
(policy-approvals "Rules only restrict restore").

#### Scenario: Shell call still streaming

- **WHEN** a shell tool call's arguments are streamed and the proxy cannot hold them until complete
- **THEN** every placeholder in them reaches the tool unresolved

### Requirement: Edit tools keep values already in the file

An edit tool SHALL receive a value only where the same call shows the value is already in the file:
in the text it replaces, or on a context or removed line of the same file in a patch. A write tool
replaces whole files and SHALL receive none.

#### Scenario: Edit keeping a value already in the file

- **WHEN** an edit tool call replaces text containing a display value's placeholder with text that contains the same placeholder
- **THEN** both the replaced and the replacement text receive the value

#### Scenario: Earlier edit creating the replaced text

- **WHEN** one call applies several edits and only an earlier edit's replacement introduces the placeholder that a later edit replaces
- **THEN** the earlier replacement keeps the placeholder

#### Scenario: Patch adding a value

- **WHEN** a patch adds a line with a placeholder that no context or removed line of the same file holds
- **THEN** the added line keeps the placeholder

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

### Requirement: Context-aware escaping

A resolved value SHALL be escaped for every language layer it lands in, including shell words,
heredocs, command substitution, interpreter `-c` strings, SQL literals, JSON and YAML. Where the
resolved output would itself be executed as code, the value SHALL stay a placeholder.

#### Scenario: Value containing shell metacharacters

- **WHEN** a value containing `$(` and quotes is resolved into a shell command
- **THEN** the command treats the value as data and executes nothing from it

#### Scenario: Value restored into tool-call arguments

- **WHEN** a display value containing `"` and `\` is resolved into a tool call's JSON `arguments`
- **THEN** it is escaped for the arguments JSON and again for the response JSON around it, so the
  tool receives the value exactly
- **AND** where the placeholder sits inside a quoted part of an arguments string (JSON nested in
  the string, a quoted shell word), a value that escaping changes stays a placeholder

#### Scenario: Output piped into a shell

- **WHEN** a resolved value would flow into a pipeline that executes its input
- **THEN** the value stays a placeholder

### Requirement: Data-only command lines

A value SHALL be resolved into a shell command only when every command on the line, including
those in substitutions and nested `sh -c` scripts, is a known data-only command, which takes no code
and runs nothing whatever its arguments, or an interpreter program the analyser can vouch for, and
when no command writes to a file that is code. Anything the analyser does not model SHALL keep
every placeholder on the line.

#### Scenario: Value in an interpreter string

- **WHEN** a display value is resolved into `python3 -c 'print("<placeholder>")'`
- **THEN** it is escaped for the Python string literal and then for the single-quoted shell word, and the program prints exactly the value

#### Scenario: Interpreter that evaluates strings

- **WHEN** the placeholder sits in a string the program passes to `exec`, `eval`, `os.system` or an f-string
- **THEN** the value stays a placeholder

#### Scenario: Value written to a code file

- **WHEN** a command that would receive a resolved value redirects its output to a shell start-up file or a script
- **THEN** the value stays a placeholder

### Requirement: Shell positions

Within a data-only command line a value SHALL be resolved only as an argument, a here-string,
heredoc content or an interpreter string literal; never as a command name, assignment, redirection
target or comment, never right after a backslash or `$`, and never starting a word with `-`.

#### Scenario: Value as a command name

- **WHEN** a placeholder is the first word of a shell command
- **THEN** the value stays a placeholder

#### Scenario: Value that would end a heredoc

- **WHEN** a placeholder fills a heredoc line and the value would make that line equal the delimiter
- **THEN** the value stays a placeholder

#### Scenario: Value read as an option

- **WHEN** a display value starts with `-` and its placeholder starts an argument
- **THEN** the value stays a placeholder

### Requirement: Verbatim restore paths

A restore path that inserts values without escaping them SHALL keep every value that would need
escaping at its site.

#### Scenario: Proxy that cannot escape

- **WHEN** a restore path inserts values verbatim and a value needs escaping at its site
- **THEN** the value stays a placeholder rather than being inserted unescaped

### Requirement: Tool aliases

The tool policy SHALL accept aliases that map another agent's tool names onto the built-in tool
roles, and tools without an alias or role SHALL be treated as unknown.

Aliases SHALL be delivered to the data plane in the snapshot (`Snapshot.restore.tools`), each naming
a role and, where the agent's argument names differ, the argument holding the command (shell) or
the replaced and replacement text (edit). An alias SHALL override the built-in table, and the
built-in table SHALL be switchable off.

#### Scenario: Agent with differently named shell tool

- **WHEN** an alias maps an agent's `run_shell` tool to the shell role
- **THEN** placeholders in `run_shell` calls follow the shell rules

### Requirement: Display modes

Users SHALL be able to switch, without restart, between showing resolved values and showing
placeholders in responses the agent displays, for example while screen sharing.

The display mode SHALL travel in the snapshot (`Snapshot.restore.display_mode`), so switching it
takes effect with the next snapshot. A snapshot without restore settings SHALL restore nothing.

#### Scenario: Screen sharing

- **WHEN** the display mode is set to placeholders
- **THEN** text shown to the user keeps placeholders while tool policy resolution continues

#### Scenario: Control plane without restore settings

- **WHEN** the data plane applies a snapshot that carries no restore settings
- **THEN** every placeholder in responses reaches the agent unresolved

### Requirement: Share and reveal

The CLI SHALL offer `share`, which replaces known values in a text or file with placeholders, and
`reveal`, which resolves placeholders in a text or file locally. `reveal` SHALL refuse credential
values unless explicitly allowed by policy.

Credentials SHALL be revealed only when their reference matches a pattern in
`Snapshot.restore.reveal_credential_refs`, a weakening setting. While break-glass deny-all is engaged,
`reveal` SHALL resolve nothing.

#### Scenario: Preparing a bug report

- **WHEN** a user runs `share` on a log file containing known values
- **THEN** the output contains placeholders in place of every known value

#### Scenario: Revealing a credential

- **WHEN** a user runs `reveal` on text holding a credential's placeholder that no reveal pattern names
- **THEN** the placeholder stays and display values in the same text are resolved

### Requirement: Known-format detectors

The built-in pattern rules SHALL recognise secrets in known formats by a distinctive prefix, a key
name or a URL structure, together with an exact alphabet and length (the rule list is in
`docs/configuration.md`, setting `redaction.detectors.disable`). A match SHALL not be glued to a
longer token on either side. No rule SHALL drop a match because a vendor checksum does not verify.

#### Scenario: Cloud key in a .env file

- **WHEN** a tool result holds `AWS_SECRET_ACCESS_KEY=` followed by a 40-character key that no store holds
- **THEN** the key is replaced by a `det-aws-secret-access-key` placeholder and the key name is forwarded as it was

#### Scenario: AWS secret next to its key id

- **WHEN** a line holds an access key id followed, within 200 bytes, by a 40-character base64 value mixing upper case, lower case and digits
- **THEN** both are replaced, the second as `det-aws-secret-access-key`

#### Scenario: Token glued to a word

- **WHEN** a known prefix and body sit inside a longer identifier
- **THEN** nothing is replaced

### Requirement: Value-only detections

A rule that recognises a secret by a key name or inside a URL SHALL replace only the value: the
key name, the assignment, the URL scheme, user and host SHALL be forwarded unchanged. When the
value itself matches a prefix rule, that rule's name SHALL be reported. A URL password that is a
template, a variable, a run of one character or a word documentation uses for a password SHALL not
be replaced.

#### Scenario: Database URL

- **WHEN** a request holds `postgres://app:<password>@db:5432/app` with a password no store holds
- **THEN** only the password becomes a `det-database-url-password` placeholder

#### Scenario: Documentation URL

- **WHEN** a request holds `postgres://user:password@localhost/app` or `postgres://user:${DB_PASSWORD}@db/app`
- **THEN** it is forwarded unchanged

#### Scenario: Token in the user part

- **WHEN** a database URL carries a GitHub token as its user and a password
- **THEN** both are replaced, the token as `det-github-token`

### Requirement: Generic secret assignments

The rule `generic-secret-assignment` SHALL be off by default. When enabled, it SHALL replace the
literal value assigned to a key whose name contains `password`, `passwd`, `secret`, `token` or
`api_key`, and SHALL not replace variables, calls, dotted names, templates, URLs, or values with
fewer than three of lower case, upper case, digits and symbols or without a digit.

#### Scenario: Literal password

- **WHEN** the rule is enabled and a request holds `DB_PASSWORD=` followed by a random literal
- **THEN** the literal is replaced by a `det-generic-secret-assignment` placeholder

#### Scenario: Assignment from code

- **WHEN** the rule is enabled and a request holds `secret_key = settings.SECRET_KEY` or `password = getpass.getpass(prompt)`
- **THEN** nothing is replaced

### Requirement: Detector matching cost

The pattern rules SHALL be found by multi-pattern automata over their anchors (a fixed prefix,
part of a key name, or the `://` of a URL; each at least three bytes), and a rule's regular
expression SHALL run only where one of its own anchors was found. Detection SHALL add no false
positive on the repository's own documentation, specifications and source outside its deliberate
test credentials.

#### Scenario: Many rules, few passes

- **WHEN** every rule is enabled
- **THEN** the anchors fit in at most eight automata of at most 24 patterns, and a request body without secrets runs no rule's regular expression except where one of its anchors occurs

### Requirement: Encoded forms of known formats

When `redaction.detectors.encoded` is true, the pattern rules SHALL also run over the decoded form
of base64 runs (either alphabet), hex runs and percent-encoded text, within bounded run lengths, and
SHALL replace the characters that encode a match with the rule's placeholder, leaving the text
around them unchanged. It SHALL be off by default.

#### Scenario: Token in a Kubernetes secret

- **WHEN** encoded forms are on and a tool result holds `token: ` followed by the base64 of a GitHub token that no store holds
- **THEN** the base64 characters are replaced by a `det-github-token` placeholder and the other keys of the secret are forwarded unchanged

#### Scenario: Encoded forms off

- **WHEN** no detector settings are configured
- **THEN** the base64 of a GitHub token is forwarded unchanged and the bypass matrix row `base64-encoded-token` is a limitation

### Requirement: Entropy detector context

The entropy detector SHALL be switched by `redaction.detectors.entropy.enabled` (off by default)
and tuned by `context`, `threshold`, `min-length` and `min-classes`. With the default `key-name`
context it SHALL only consider values assigned to a key name that says secret, and SHALL skip
pagination, sync and anti-forgery token names, paths, calls and references; `any` SHALL consider
every token.

#### Scenario: Random password in a .env file

- **WHEN** entropy is enabled and a tool result holds `SESSION_SECRET=` followed by a random 20-character value
- **THEN** the value is replaced by a `det-high-entropy` placeholder and the key name is forwarded

#### Scenario: Pagination token

- **WHEN** entropy is enabled with the key-name context and a tool result holds `"nextPageToken": "<random 24 characters>"`
- **THEN** the value is forwarded unchanged

### Requirement: Detector status

`scrim status` SHALL list a `fallback detectors` protection naming how many pattern rules are in
force and whether encoded forms and entropy are on, inactive when `redaction.detectors.enabled`
is false, and `scrim doctor` SHALL report the same as a check.

#### Scenario: Detectors off

- **WHEN** `redaction.detectors.enabled` is false
- **THEN** `scrim status` shows the `fallback detectors` protection inactive and `scrim doctor` warns

### Requirement: Referenced content is scanned before it leaves

Content an agent references by URL SHALL reach the provider only after scrim fetched it and ran the
redactor and the guard over it as over an inline part, so the bytes scanned are the bytes the model
sees. The provider SHALL NOT be left to fetch referenced content unless `redaction.remote-attachments`
is `pass`.

#### Scenario: Text file by URL

- **WHEN** an Anthropic document block references a plain-text URL whose content holds a known value
- **THEN** the provider receives the text inline with the value replaced by its placeholder

#### Scenario: Weakening reported

- **WHEN** `redaction.remote-attachments` is `pass` or `redaction.remote-attachments-allowed-networks` is not empty
- **THEN** `scrim status` and `scrim doctor` list the setting as weakened

### Requirement: Guard transforms

The guard SHALL also read the outgoing bytes through optional transforms switched by name with
`redaction.guard.disable` and `redaction.guard.enable`: `confusables`, `spelled-out` and
`split-fragments` on by default, `base85` and `compressed` off. Turning a default transform off
SHALL be a weakening setting, and an unknown name SHALL be a configuration error.

#### Scenario: Look-alike letters

- **WHEN** a tool result holds a known value with Cyrillic look-alikes for some of its letters
- **THEN** the guard repairs the request and reports the `confusable` view

#### Scenario: Value spelled in the NATO alphabet

- **WHEN** a tool result spells a known value as NATO, digit and symbol words separated by spaces
- **THEN** the guard repairs the request and reports the `spelled` view

#### Scenario: Transform turned off

- **WHEN** `redaction.guard.disable` names `confusables`
- **THEN** the look-alike form passes the guard and `scrim status` lists the setting as weakened

### Requirement: Split value within one request

The guard SHALL treat pieces of a known value of at least the minimum length, found in at least two
places of one request, as the value when together they cover all of it but its last
`min(7, length / 4)` bytes, and SHALL repair each piece. Pieces that arrive in separate requests
SHALL each be checked alone.

#### Scenario: Value in three fields

- **WHEN** a request holds a 26-byte known value split into pieces of 9, 9 and 8 bytes in three fields
- **THEN** each piece is replaced and the request is forwarded repaired

#### Scenario: One short piece

- **WHEN** a request holds a single 9-byte piece of a 26-byte known value
- **THEN** the guard reports nothing

### Requirement: Compressed documents

With `compressed` enabled, the guard SHALL inflate gzip, zlib, zstd, brotli and raw deflate
streams in base64 runs, within 64 MiB per request, and SHALL replace a run whose inflated text holds
a known value.

#### Scenario: gzip piped to base64

- **WHEN** `compressed` is enabled and a tool result holds `gzip -c .env | base64` of a file with a known value
- **THEN** the base64 run is replaced and the guard reports the `compressed` view

### Requirement: Spelled-out values with symbols written as they are

The guard's `spelled-out` transform SHALL keep a run of spelled units when its spelled words
(NATO, digit and symbol words) are at least as many as its single letters and digits; single
symbols written as they are SHALL count for neither, so a value made mostly of symbols is read
like any other. A run made mostly of single letters and digits SHALL be left to the separated
view.

#### Scenario: Password with many symbols spelled out

- **WHEN** a tool result spells a known password of letters, digits and symbols with NATO, digit
  and symbol words, writing symbols that have no word as they are, and fewer than half its units
  are NATO words
- **THEN** the guard repairs the request so that no run of the value's letters and digits of at
  least half their number is left in the spelled text

#### Scenario: Single letters with a word among them

- **WHEN** a body holds single letters separated by spaces with one NATO word among them
- **THEN** the guard does not report the `spelled` view for them

### Requirement: Case variants are redacted

The redactor SHALL match every known value in any ASCII case in its raw, JSON-escaped,
hexadecimal and percent-encoded forms, wherever the value's exact bytes would be matched, including
inside longer words, and SHALL replace each such occurrence with the value's placeholder. Base64
forms SHALL be matched byte for byte. A request SHALL NOT be refused for holding many case variants
of a known value; the guard's repair limit applies to what the redactor leaves.

#### Scenario: Many case variants in one request

- **WHEN** `postgres` is a known value and a request carries `Postgres` 70 times, and
  `POSTGRES_PASSWORD`, `PostgreSQL` and `eltpostgres` besides
- **THEN** the request is forwarded with every occurrence replaced (`<placeholder>_PASSWORD`,
  `<placeholder>QL`, `elt<placeholder>`), the guard finds nothing, and no ASCII case of the value
  is left in the forwarded bytes

#### Scenario: Two values equal but for case

- **WHEN** `Hunter2-pass` and `hunter2-pass` are both known
- **THEN** each exact occurrence is replaced with its own value's placeholder, and other cases with
  the placeholder of the value with the lower id

#### Scenario: Base64 in another case

- **WHEN** a request holds the base64 encoding of a known value with its letters' case changed
- **THEN** those bytes are not replaced, since they decode to other bytes

### Requirement: Values below the floor are matched as whole words

Values shorter than the floor (`redaction.short_floor`, default and minimum 4 bytes) SHALL be
matched in any ASCII case, raw, JSON-escaped and percent-encoded, only where they stand as a whole
word, and the guard SHALL NOT look for them.

#### Scenario: Three-byte password

- **WHEN** `abc` is a known value and a request holds `"pw":"abc"`, `ABC`, `(abc)` and
  `a\nabc` in a JSON string, and `fabric`, `abcd` and `xabc`
- **THEN** the standalone occurrences are replaced with the value's placeholder and `fabric`,
  `abcd` and `xabc` are forwarded unchanged

#### Scenario: Value next to another value

- **WHEN** a whole-word value directly follows a longer known value
- **THEN** whether it stands alone is judged by the longer value's bytes, not by its placeholder

### Requirement: Word boundaries

A whole-word form that starts with an ASCII letter or digit SHALL be preceded by a byte that is not
one, the start of the input, or the end of a JSON escape (`\n`, `\t`, `\r`, `\b`, `\f`,
`\uXXXX`) or percent escape (`%XX`). One that ends with an ASCII letter or digit SHALL be followed
by a byte that is not one or the end of the input. Bytes outside ASCII SHALL count as boundaries.

#### Scenario: Word after an escape

- **WHEN** a JSON string holds a short value right after `\n` or `\u00e9`, or a URL holds it
  right after `%20`
- **THEN** it is replaced

#### Scenario: Symbol at the edge

- **WHEN** a known value `x!` ends with a symbol and a request holds `x!y`
- **THEN** `x!` is replaced, since only its first byte needs a boundary

### Requirement: Case survives the round trip

A placeholder that replaces a value in another ASCII case than the one stored SHALL carry that case
as a suffix before its closing bracket, and resolving it SHALL give the value in that case wherever
a placeholder resolves (restore, injection, the database tool). A placeholder whose exact bytes
matched SHALL be unchanged.

#### Scenario: Shell command restored

- **WHEN** `postgres` is a display value, a request holds `echo $POSTGRES_PASSWORD`, `PostgreSQL` and `pOsTgReS`, and the model writes the placeholders it saw into a tool call that restores them
- **THEN** the tool receives `echo $POSTGRES_PASSWORD`, `PostgreSQL` and `pOsTgReS` byte for byte

#### Scenario: Altered suffix

- **WHEN** a placeholder's suffix is altered
- **THEN** it resolves to the value in some ASCII case, or, when it names a letter the value does not have or the value has no letters, it does not resolve and shields nothing it contains

#### Scenario: Long value

- **WHEN** a value has letters flipped past its 64th letter, and not all its letters are in one case
- **THEN** the placeholder carries no suffix and resolves to the value as stored

### Requirement: Case suffix

The suffix SHALL be `.u` (every letter upper case), `.l` (every letter lower case) or `.<hex>`, 1 to
16 lowercase hexadecimal digits, the last not `0`, naming the letters flipped from the stored
value: letter `i` of the value's ASCII letters is bit `i % 4` of digit `i / 4`. The case SHALL be
read through the form that matched, JSON and percent escapes decoded; hexadecimal and base64 forms
SHALL take no suffix.

#### Scenario: Escaped form

- **WHEN** `pa"ss/Word-x` is a value and a JSON body holds `PA\"SS/WORD-X`
- **THEN** the placeholder carries `.u` and resolves to `PA"SS/WORD-X`

#### Scenario: Hexadecimal form

- **WHEN** the value's hexadecimal form appears in upper-case digits
- **THEN** the placeholder has no suffix: the digits' case is not the value's

### Requirement: Case of a format-preserving value

A format-preserving placeholder has no room for a suffix. Another ASCII case of a value with a
format-preserving placeholder SHALL be replaced with the value's bracket placeholder and suffix;
the value's own bytes SHALL keep the format-preserving placeholder.

#### Scenario: Upper-cased token

- **WHEN** a GitHub token with a format-preserving placeholder appears upper-cased
- **THEN** it is replaced with `⟦scrim:<slug>:<vv><tag>.u⟧`, which resolves to the upper-cased token

### Requirement: Whole words in a stream

A stream redacted chunk by chunk SHALL give the same bytes as the whole stream redacted at once:
the bytes before and after a chunk edge decide whether a short value stands as a word.

#### Scenario: Chunk edge before a short value

- **WHEN** `abc` is a value below the floor and a streamed tool-proxy body holding `xabc` and `abcd` is cut just before or just after `abc`
- **THEN** neither is replaced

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

### Requirement: JSON escapes stay whole

Redaction and the guard's repairs SHALL NOT replace bytes that start or end inside the four hex
digits of a JSON `\uXXXX` escape, so that a redacted JSON body is still valid JSON. Such digits
encode one character and SHALL NOT count as an occurrence of a value.

#### Scenario: PIN made of hex digits and Cyrillic text

- **WHEN** a session value is `0441` and a request carries `с` (the letter `с`) and the
  standalone text `PIN 0441`
- **THEN** the escape is sent unchanged, `PIN 0441` is sent with a placeholder, and the body is
  valid JSON

### Requirement: A redacted JSON body stays valid

Redaction and the guard's repairs SHALL leave a valid JSON body valid: no replacement SHALL start
or end inside a UTF-8 character or a JSON string escape. A guard fragment SHALL count only whole
characters of a value.

#### Scenario: Fragment that would end inside a placeholder bracket

- **WHEN** a session value is `иван€` and a request carries the text `иваниван€`
- **THEN** the value is replaced, `иван` is left as it is, and the body is valid UTF-8 and valid
  JSON

#### Scenario: Match after an escaped backslash

- **WHEN** a session value is `с` and a request carries `\\` followed by `с`
- **THEN** the escaped backslash is kept whole and the body is valid JSON

### Requirement: Runs of multi-word values are redacted

For every known value of several words, the redactor SHALL match every run of the value that the
guard's fragment rule counts (half the value, at least the minimum length, at most 24 bytes), in
any ASCII case, raw and JSON-escaped, and SHALL replace it with the value's placeholder. A value of
several words is printable text with a space inside, of at least the minimum length and at most 64
bytes.

#### Scenario: A name repeated in receipt text

- **WHEN** `Marlowe Quinn`, `MARLOWE QUINN`, `Marlowe, Quinn` and `MARLOWE, QUINN` are known values
  and a request repeats, more than 64 times, `MARLOWE  QUINN` padded with spaces, `Marlowe` followed
  by a run of spaces, and `Marlowe, the account owner`
- **THEN** the request is forwarded with every such run replaced, the guard finds nothing, and no
  case of the first name is left next to a space or comma

#### Scenario: Words alone

- **WHEN** a request holds `Marlowe` or `Quinn` alone, or `Marlowe` and `Quinn` separated only by a
  line break
- **THEN** those bytes are forwarded unchanged, since no run of half the value is present

#### Scenario: Run next to another value

- **WHEN** a run of a multi-word value directly precedes or follows another known value
- **THEN** both are replaced and the guard finds nothing

### Requirement: Own forms before runs

A known value's own forms SHALL take precedence over a run of another value with the same bytes,
and over a run of another value that starts before the own form and ends inside it: the run is
cut where the own form starts.

#### Scenario: Run equal to another value

- **WHEN** a run of one multi-word value has the same bytes as another known value
- **THEN** an occurrence of those bytes is replaced with the other value's placeholder

#### Scenario: Run overlapping the start of another value

- **WHEN** `QUINLAN, MARLOWE` and `marlowe.quinlan.4f2a@corp.example` are known values and a table
  row pads the name with spaces up to the email, so that ` marlowe` (a run of the name, from its
  space) starts one byte before the email and overlaps it
- **THEN** the email is replaced whole with its own placeholder, what is left of the run before it
  is shorter than the guard's fragment length, and the guard finds nothing

### Requirement: Guard repair limit setting

The guard's repair limit SHALL be the setting `redaction.guard.max-repairs` (default 64, 1 to
4096, applied without restart), and what happens past it SHALL be the setting
`redaction.guard.on-limit`: `repair` (default) or `refuse`. Under `repair`, a body that needs
more repairs than the limit SHALL be repaired whole, checked again, forwarded and reported as
degraded; under `refuse` it SHALL be refused. The documentation SHALL say that raising the limit
does not fix values the redactor misses.

#### Scenario: Past the default limit

- **WHEN** `redaction.guard.on-limit` is `repair`, the limit is 64 and a request needs 69 guard repairs
- **THEN** the request is forwarded with all 69 places repaired, the guard finds the forwarded bytes clean, and a degraded event records 69 repairs and the limit 64

#### Scenario: Refuse on limit

- **WHEN** `redaction.guard.on-limit` is `refuse` and a request needs more repairs than the limit
- **THEN** the request is refused with `too_many_repairs`, naming the count and the limit, and nothing is forwarded

#### Scenario: Limit raised

- **WHEN** `redaction.guard.max-repairs` is 200 and a request needs 100 guard repairs
- **THEN** the request is forwarded repaired, each repair is audited and no degraded event is recorded

#### Scenario: Limit out of range

- **WHEN** `redaction.guard.max-repairs` is 0 or 4097
- **THEN** the configuration is refused with an error naming the setting

### Requirement: Repairs counted once per part

Only repairs in parts of a request body that no earlier request under the same snapshot repaired
SHALL count against `redaction.guard.max-repairs`.

#### Scenario: A conversation resends its history

- **WHEN** an agent resends a conversation whose earlier turns needed guard repairs, and appends a turn
- **THEN** only the repairs in the appended turn count against the limit, the earlier turns are forwarded as the same bytes as before, and no number of turns reaches a refusal under `refuse` unless one turn alone passes the limit

### Requirement: Guard repair rounds

The guard SHALL check repaired bytes again and repair what it still finds, up to four rounds in
all, and SHALL report the byte range of any value still present after the last round.

#### Scenario: Value left after every round

- **WHEN** each round's replacements carry another known value, through all four rounds
- **THEN** the guard reports the range of the value still present and does not report the body clean

### Requirement: Guard repairs are deterministic

The guard's repair SHALL be a function of the outgoing bytes and the snapshot only: the same bytes
under the same snapshot SHALL be repaired to the same bytes, whatever earlier requests were seen,
so a resent conversation keeps hitting the provider's prompt cache.

#### Scenario: Thirty turns of one conversation

- **WHEN** a multi-word value is repeated 500 times in a tool result, at the default limit, and the conversation grows for 30 turns, each resent
- **THEN** no turn is withheld, no form of the value is forwarded, each resend is forwarded as the same bytes, and each turn's history is forwarded as the bytes it was forwarded as in the turn before

### Requirement: Bytes before a cut run

When the redactor cuts a run of a value of several words where another value's own form starts, it
SHALL match the bytes the run left before the own form again, and SHALL replace every known value
or run of a value lying whole in them, so that the guard finds nothing the redactor left there.

#### Scenario: Run of another value before the own form

- **WHEN** `Street, Smithers, Smithers` and `Smithers Marlowe` are known values and a request holds
  `Smithers, SMITHERS MARLOWE`, where a run of the first value starts at `Smithers, ` and the
  second value's own form starts inside it
- **THEN** `SMITHERS MARLOWE` is replaced whole, `Smithers, ` is replaced as a run of
  `Smithers Marlowe`, and the guard finds nothing

### Requirement: Short values are whole words

Values shorter than `redaction.min_length` (8 bytes by default) SHALL be matched only as whole
words by the redactor, the guard and the guard's oracle: a letter or digit at an edge of the match
needs a byte that is not one next to it (a genuine placeholder next to such an edge is not one).
They SHALL be matched in textual forms and in the text a binary part carries, not in base64 or
hex, a binary part's bytes, thinking text or protocol headers.

#### Scenario: Short value inside a longer word

- **WHEN** `main` and `3000` are registered and a request carries `domain`, `130005` and `toolu_01mainX`
- **THEN** those words leave unchanged and the guard reports nothing

#### Scenario: Short value standing alone

- **WHEN** `main` and `3000` are registered and a request carries `git checkout main` and `port 3000.`
- **THEN** both are replaced by placeholders

#### Scenario: Short value glued to another value

- **WHEN** a short value runs straight into a longer registered value (`42 42` before
  `42.42.0000@corp.example`)
- **THEN** the redactor judges the edge by the longer value's bytes and leaves the short value, and
  the guard does not count the placeholder next to it as a word boundary

#### Scenario: Short value in a PDF's text

- **WHEN** a seven-byte registered surname is in the text of an attached PDF
- **THEN** the PDF gives way to its text with the surname replaced by a placeholder

#### Scenario: Short value in base64

- **WHEN** a short value occurs by chance in the base64 of an image
- **THEN** the image leaves unchanged
