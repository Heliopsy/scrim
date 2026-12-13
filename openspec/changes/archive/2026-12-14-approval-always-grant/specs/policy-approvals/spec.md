## ADDED Requirements

### Requirement: Always grants apply to later sessions

An "always" answer to an `egress` or `egress.raw` approval SHALL leave a stored grant that covers
the request, and that grant SHALL stay usable for every later session of the same agent identity,
across restarts of scrim, until it is revoked.

#### Scenario: Connection allowed always from a later session

- **WHEN** an `egress.raw` approval for `connection://git.example.org:2222` is approved with
  "always" and the session ends
- **THEN** `scrim grants list` shows an active grant on `connection://git.example.org:2222` that
  never expires
- **AND** a connection to `git.example.org:2222` from a new `scrim run` session of the same user
  goes through without an approval, also after scrim restarts, until `scrim grants revoke` ends the
  grant

### Requirement: Always never degrades to allow once

When an "always" answer cannot leave a grant that covers the request (no known agent identity, no
reference, or a grant the state backend does not keep usable), scrim SHALL refuse the answer with
the reason and leave the approval pending. It SHALL NOT settle the approval as allow-once.

#### Scenario: No grant can be left

- **WHEN** an `egress` approval for a request without a known agent identity is approved with
  "always"
- **THEN** the answer is refused with an error that says no grant can be left and why
- **AND** the approval is still pending, and can be allowed once or denied
