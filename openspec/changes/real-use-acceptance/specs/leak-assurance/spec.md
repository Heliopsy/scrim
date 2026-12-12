## ADDED Requirements

### Requirement: Real-use acceptance gate

A real-use acceptance suite SHALL run scrim as a workstation user does: the daemon `scrim run`
starts, the production state backend, user and project configuration files, a project that tracks
its configuration and encrypted secrets, realistic values, the system ssh configuration and agents
under a terminal. It SHALL gate pull requests that change the code and every release.

#### Scenario: Release gate

- **WHEN** a release is built
- **THEN** the suite runs against its binaries and a failure stops it before anything is signed

#### Scenario: Refusal fails like a leak

- **WHEN** a long agent conversation in the suite gets a provider request refused or withheld
- **THEN** the scenario fails, even though no value reached the provider

#### Scenario: Upgrade from the previous release

- **WHEN** the latest published release runs the user's daemon with its state and the new binary takes over
- **THEN** the new binary validates the configuration, never shows a raw JSON error, and opens the previous state

#### Scenario: Known bug

- **WHEN** a scenario fails because of a known open bug
- **THEN** it names the branch that fixes it and still fails, unless `ACCEPTANCE_KNOWN_BUGS=1` is set
