## MODIFIED Requirements

### Requirement: Injection locations

Injection SHALL support placing the credential in a header, a cookie, the query, the path or the
body, as declared per credential, and SHALL refuse a request whose placeholder appears in a
location the credential does not declare. A credential that declares no locations SHALL be
injectable in every location of a request to its bound hosts.

#### Scenario: Placeholder in an undeclared location

- **WHEN** a placeholder for a header-only credential appears in the request body
- **THEN** the request is refused

#### Scenario: No declared locations

- **WHEN** a credential without declared locations is bound to a host and its placeholder appears
  in the body of a request to that host
- **THEN** the upstream receives the real value in the body
