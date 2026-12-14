# Tasks

## 1. Fixtures

- [x] 1.1 Fixture generator over synthetic inputs, sharing no code with the adapter; verify:
  `TestFixturesUpToDate`, `TestGenerateIsDeterministic`
- [x] 1.2 Replace the copied token, login response, bearer token and ciphertexts in the fake and the
  crypto tests; verify: `go test -race ./internal/stores/bws/...` (login, MAC and malformed-token
  cases, reads of ciphertext another client wrote)
- [x] 1.3 Key derivation vectors computed with Python; verify: `TestDeriveShareableKeyKnownAnswer`
- [x] 1.4 Opt-in interoperability test against the real service; verify: skipped without
  `SCRIM_BWS_LIVE_TOKEN`
- [x] 1.5 docs/stores/bws.md
