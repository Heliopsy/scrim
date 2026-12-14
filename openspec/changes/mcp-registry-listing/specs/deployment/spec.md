## ADDED Requirements

### Requirement: Listed in the official MCP Registry

Each release that is not a pre-release SHALL be published to the official MCP Registry as
`io.github.Heliopsy/scrim` from `server.json`, with the release's version, after the published
release has verified, authenticated by the release workflow's GitHub OIDC token without a stored
secret. The entry SHALL NOT name a package that cannot serve the tools on its own. A version the
Registry already has SHALL be skipped with a notice, never republished.

#### Scenario: Release listed

- **WHEN** release `v3.2.0` is published and verified
- **THEN** the Registry lists `io.github.Heliopsy/scrim` version `3.2.0`

#### Scenario: Rerun after listing

- **WHEN** the release workflow runs again for a version the Registry already lists
- **THEN** the listing job passes with a notice and publishes nothing

#### Scenario: Pre-release not listed

- **WHEN** pre-release `v3.2.0-rc.1` is published
- **THEN** the listing job passes with a notice and the Registry's latest version is unchanged

#### Scenario: Listing metadata checked on every change

- **WHEN** a pull request changes `server.json` so that it fails the Registry's published schema, or
  its name differs from `io.github.<repository owner>/scrim`, or its version differs from
  release-please's
- **THEN** CI fails naming the file
