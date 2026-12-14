## Why

The Bitwarden Secrets Manager adapter's tests embedded an access token, a login response, a bearer
token and ciphertexts from the fake server of bitwarden/sdk-sm, and key derivation vectors from the
tests of bitwarden/sdk-internal. sdk-sm is under the Bitwarden SDK License Agreement, whose section
3.4 forbids copying any part of the SDK; sdk-internal is GPL-3.0 or that same licence. Neither can be
relicensed under scrim's CLA, and the spec required these vectors.

## What Changes

- The adapter's tests use synthetic fixtures written by `internal/stores/bws/internal/fixturegen`,
  which implements the documented protocol steps (access token key derivation, type 2 encrypted
  strings) without the adapter's code, from a fixed seed, so its output is reproducible and checked
  against the committed file.
- The key derivation vectors are computed separately with Python's `hmac` and `hashlib` from
  scrim's own inputs.
- Interoperability with Bitwarden's service is checked by `TestLiveSecretsManager`, skipped unless a
  machine account is given.
- The requirement no longer asks for vectors from the official SDK.

## Impact

- Specs: `secret-stores` (Bitwarden Secrets Manager adapter).
- Code: tests of `internal/stores/bws` only; the adapter is unchanged.
- Docs: `docs/stores/bws.md`.
