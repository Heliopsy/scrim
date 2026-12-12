## ADDED Requirements

### Requirement: Session DNS names last for the session

`scrim run` SHALL name a redirected connection by the name the session's DNS last gave its address
for as long as the session lives, whatever the DNS answer's TTL, and SHALL replace an address's
name when a newer answer gives it another. The memory SHALL be bounded, forgetting the address used
least recently first.

#### Scenario: Pooled connection hours after the lookup

- **WHEN** a program in the session resolved `github.com` and opens a connection to the address it
  got hours later
- **THEN** the connection is decided by the name `github.com`, so a grant on
  `connection://github.com:22` matches it and an approval names the host, not the address
