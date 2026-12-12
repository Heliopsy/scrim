## 1. Spec

- [x] 1.1 Deltas for llm-proxy (protocol tokens, protocol headers, binary parts as text, thinking,
  verdict cache) and redaction (short values as whole words)

## 2. Short values

- [x] 2.1 Redactor: values below `min_length` in textual forms only, kept where they stand alone
- [x] 2.2 Guard and oracle: short-value hits kept only where they stand alone; oracle agreement test
- [x] 2.3 `Redactor::find_long` and `Guard::find_long`: long values and detectors only

## 3. Protocol tokens

- [x] 3.1 `scope.rs`: per-API rules and the exempt-span walker
- [x] 3.2 `outgoing.rs`: exempt spans hidden from the redactor and the guard, copied back; whole
  segment on any mismatch
- [x] 3.3 Guard masks verbatim spans; repairs mapped back
- [x] 3.4 `head.rs`: protocol headers; header names checked for long values only
- [x] 3.5 Fast path at base cost: segments redacted unmasked and the guard run on the plain result; the masked path only when a replacement may sit in a protocol token or the guard finds something; its guard pass is a probe (`Guard::is_clean`) that counts and remembers no repairs, so only the masked check counts toward `redaction.guard.max-repairs`

## 4. Thinking

- [x] 4.1 Codecs list thinking spans (Anthropic `thinking`, Gemini thought parts); plan cache keeps the flag
- [x] 4.2 Long value in an older turn drops the block; in the current turn refuses

## 5. Binary parts

- [x] 5.1 `BinaryPart` carries its content block and text block shape in every codec
- [x] 5.2 PDF with a hit gives way to its redacted text; other parts and undecodable parts to a note
- [x] 5.3 Verdict cache per snapshot by BLAKE3

## 6. Tests and docs

- [x] 6.0 Leak matrix: PDF and image placements expect a guard outcome (redacted or repaired), not withheld
- [x] 6.1 Unit tests per case; property test that ids, roles and numbers survive as valid JSON
- [x] 6.2 Integration test with the production engine and a Claude Code request through the proxy
- [x] 6.3 Live run through `scrim proxy` with a fake provider
- [x] 6.4 Docs: configuration, limitations, security model, upgrading
