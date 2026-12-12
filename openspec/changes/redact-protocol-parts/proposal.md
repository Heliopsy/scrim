## Why

Ordinary Claude Code content made scrim refuse or corrupt requests, and the provider then
rejected every resend of the conversation:

- With `redaction.binary: scan` (the default) a PDF or screenshot holding a registered value, or
  one scrim could not decode, refused the whole request (`secret_in_binary`,
  `unscannable_content`). The attachment stays in the conversation, so every later turn was
  refused too.
- The guard ran over verbatim spans: thinking text and signatures, redacted thinking data and the
  base64 of images and PDFs. A short value such as `main` occurs in base64 by chance; the guard's
  repair put a placeholder into the base64 or the signed thinking, and the provider answered 400.
- The redactor and the guard rewrote protocol tokens: JSON keys, `role`, `tool_use.id` and
  `tool_use_id`, tool schemas, the model name, numbers, and headers such as `user-agent` and
  `anthropic-beta`. `"role":"user"` with `user` registered became an unknown role; `3000`
  registered turned `"max_tokens":3000` into invalid JSON; four characters inside a tool call id
  broke the pairing of `tool_use` and `tool_result`.
- Values of 4 to 7 bytes matched as substrings, so `main` was replaced inside `domain` and
  `3000` inside `130005`.

## What Changes

- Binary parts under `scan`: a part with a long value or a detector match, or that cannot be
  decoded, no longer refuses the request where the API has a text block that may take its place
  (Anthropic, OpenAI Chat and Responses, Gemini, Bedrock Converse). A PDF gives way to a text
  block with its extracted text, redacted and guarded, headed by a line saying scrim replaced it.
  Any other part gives way to a text block saying scrim held it back and why, with no value in
  it. Clean parts leave unchanged. Parts with no such block (realtime audio, Gemini Live) refuse
  as before. Binary data is scanned for long values and detector matches only.
- Verdicts on binary parts and thinking blocks are cached per snapshot by the BLAKE3 hash of
  their bytes, so the next turn of a conversation does not decode the same PDF again and gets the
  same bytes.
- The guard no longer reads verbatim spans in the request body: configuration fields, signatures,
  redacted thinking data, binary parts (scanned decoded on their own) and thinking text. Thinking
  text is checked on its own for long values: a thinking block with one is dropped from an older
  assistant turn (the provider ignores the thinking of earlier turns); in the current assistant
  turn the request is refused with a message saying so, and the block is dropped once the user
  writes again. Signed thinking bytes are never edited. Short values are not looked for in
  thinking: they are words of text the provider wrote.
- Protocol tokens stay verbatim: per API, the keys of protocol objects, the string values of
  identifier keys (roles, types, ids, tool names, model, media types), every number and JSON
  literal, and the keys and strings of tool definitions other than descriptions. The redactor and
  the guard read them as NUL runs and they are copied back unchanged. Content strings (text, tool
  results, tool inputs, system text) and unknown fields are redacted as before. Identifiers a
  client picks for its user (`user`, `metadata.user_id`) stay content.
- The protocol headers `anthropic-*`, `x-stainless-*`, `user-agent` and `x-app` pass through
  when they hold no long value and no detector match. The guard reads header values, and header
  names for long values only.
- Values shorter than `redaction.min_length` (8 bytes) match only as whole words in the redactor
  and the guard: a letter or digit at the edge of the value needs a byte that is not one next to
  it. They are matched in textual forms (raw, JSON-escaped, nested JSON, percent-encoded) and in
  the text a binary part carries (PDF text, image comments and metadata), not in base64 or hex
  and not in a binary part's bytes. The guard oracle agrees.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `llm-proxy`: protocol tokens and protocol headers stay verbatim; binary parts give way to text
  blocks; thinking checked on its own; verdict cache.
- `redaction`: short values are whole words in the redactor and the guard.

## Impact

- `dataplane/crates/scrim-llm`: `scope.rs` (new), `verdicts.rs` (new), `outgoing.rs`, `head.rs`,
  codecs (`BinaryPart` block, thinking spans), `plan_cache.rs`, `engine.rs` (`find_long`,
  `verdicts`), `core.rs`, `binary.rs`, `testing.rs`.
- `dataplane/crates/scrim-redact`: redactor short-value word filter, guard and oracle whole-word
  checks for short values (`guard.rs`: `stands_alone` in the short-value paths only).
- Supersedes, for parts with a text block, the refusals of the `binary-parts-policy` change, and
  the substring matching of 4 to 7 byte values in `redact-case-variants-short-words`.
