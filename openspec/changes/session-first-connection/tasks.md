## 1. Mint

- [x] 1.1 `localapi.Server.SessionApplied`: a mint without bound configuration waits for it; a failure ends the session and fails the mint; `TestMintWaitsForTheDataPlane`
- [x] 1.2 The daemon waits for a synchronous snapshot push on every mint

## 2. Data plane

- [x] 2.1 A redirected `CONNECT` that proves no live session is refused with 403 `egress_denied`, logged and audited; `an_unproven_redirected_connect_is_refused`

## 3. End to end

- [x] 3.1 `TestSessionNetworkFirstConnection`: with a 5 s push debounce and no project values, the session's first raw connection is asked about as `egress.raw`
- [x] 3.2 Acceptance `TestSSHGit` passes with a 3 s push debounce (failed before with the CI error)
