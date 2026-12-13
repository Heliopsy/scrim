## ADDED Requirements

### Requirement: Protocol tokens stay verbatim

The redactor and the guard SHALL leave the protocol tokens of a request body unchanged on every
API with a codec: protocol keys, the values of identifier keys (roles, types, ids, tool names,
model, media types), JSON numbers and literals, and tool definitions but their descriptions.
Content objects, identifiers a client picks for its user and unknown fields SHALL be redacted and
guarded as before. When the tokens cannot be kept apart, the body SHALL be redacted whole.

#### Scenario: Registered value equal to a role

- **WHEN** `user` is registered and a request carries `"role":"user"` and the text `hi user`
- **THEN** the role leaves unchanged and the text carries a placeholder

#### Scenario: Registered value inside tool call ids

- **WHEN** a short registered value occurs inside the ids of a thousand `tool_use` blocks and their `tool_result` references
- **THEN** every id and reference leaves unchanged and the body is valid JSON

#### Scenario: Registered value equal to a number

- **WHEN** `3000` is registered and a request carries `"max_tokens":3000`
- **THEN** the number leaves unchanged and the body is valid JSON

### Requirement: Protocol headers

The request headers `user-agent`, `x-app` and those starting with `anthropic-` or `x-stainless-`
SHALL be forwarded byte for byte when they hold no long value and no detector match, and redacted
like any header otherwise. The guard SHALL read the other header values, and header names for long
values only.

#### Scenario: Client name holding a short value

- **WHEN** `cli` is registered and the agent sends `user-agent: claude-cli/2.1.0 (external, cli)`
- **THEN** the provider receives the header as sent

### Requirement: Binary parts give way to text

Under the `scan` binary policy, a binary part with a long value or a detector match, or that cannot
be decoded, SHALL be replaced by a text block in place of its content block instead of refusing the
request: a PDF by its extracted text, redacted and guarded; any other part by a note saying it was
held back and why, with no value in it. A part no text block may replace SHALL be refused as
before. Clean parts SHALL leave unchanged, and the same request SHALL give the same bytes.

#### Scenario: PDF naming a registered person

- **WHEN** an agent attaches a PDF whose text holds a registered name
- **THEN** the provider receives a text block with the PDF's text and the name replaced by a placeholder in place of the document

#### Scenario: Screenshot with a value in its metadata

- **WHEN** an agent attaches a PNG whose text chunk holds a registered value
- **THEN** the provider receives a text block saying scrim held back an image and why, and no image

#### Scenario: Image that cannot be decoded

- **WHEN** an agent attaches an image whose data is not valid base64
- **THEN** the provider receives a text block saying scrim could not scan the image and held it back

### Requirement: Thinking sent back

The model's thinking text the agent sends back SHALL NOT be edited. It SHALL be checked on its own
for long values: a block holding one SHALL be dropped from an older assistant turn and SHALL refuse
the request when it is in the current assistant turn (the assistant messages after the last user
message holding anything but tool results). Short values SHALL NOT be looked for in thinking.

#### Scenario: Older thinking left empty

- **WHEN** the dropped thinking block was the only block of its message
- **THEN** a text note stands in its place

#### Scenario: Value in older thinking

- **WHEN** a thinking block of an earlier turn holds a registered value of 8 bytes or more
- **THEN** the provider receives the conversation without that block and every other byte as sent

#### Scenario: Value in current thinking

- **WHEN** a thinking block of the current assistant turn holds a registered value of 8 bytes or more
- **THEN** the request is refused with nothing forwarded and the message says the block is dropped once the user writes again

### Requirement: Binary and thinking verdict cache

The verdicts on binary parts and thinking blocks SHALL be cached for the life of a snapshot, keyed
by the BLAKE3 hash of their bytes (with the media type and text block shape for a part), holding
no value: clean, found, or the text block that replaced the part.

#### Scenario: Next turn with the same PDF

- **WHEN** the next turn of a conversation carries the same PDF
- **THEN** it is not decoded again and the provider receives the same bytes as on the previous turn

## MODIFIED Requirements

### Requirement: Byte-stable request spans

Values of allowlisted configuration fields, the text and signature of thinking blocks, the data of
redacted thinking blocks, encrypted reasoning and compaction content, and binary data SHALL NOT be
changed by the redactor, its fallback detectors or the guard. The guard SHALL NOT read them in the
outgoing body: binary parts are scanned decoded under the binary policy, and thinking text is
checked on its own (Thinking sent back).

#### Scenario: Detector match inside a signature

- **WHEN** a fallback detector would match bytes inside a thinking block signature that the agent sends back
- **THEN** the provider receives the signature byte-identical to what it emitted

#### Scenario: Known value inside an allowlisted field

- **WHEN** an allowlisted configuration field contains a known value
- **THEN** the redactor leaves the field alone and the guard does not repair it

#### Scenario: Short value in image base64

- **WHEN** a registered short value occurs by chance in the base64 data of an image
- **THEN** the provider receives the base64 byte-identical to what the agent sent
