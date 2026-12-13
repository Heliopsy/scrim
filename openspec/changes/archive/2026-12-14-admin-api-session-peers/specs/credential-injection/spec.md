## ADDED Requirements

### Requirement: Session view hides the admin socket

When the daemon runs as the agent's user, `scrim run` SHALL hide the daemon's admin socket and
info file from the session like scrim's own files in the namespace view, and SHALL mask the admin
socket with `run.network: proxy-only` although scrim's runtime directory stays reachable. The home
mirror, which cannot hide them, SHALL list them among its gaps instead of refusing the session. The
agent API socket SHALL stay reachable.

#### Scenario: Namespace view

- **WHEN** an agent in a namespace session dials the admin socket by its absolute path
- **THEN** the connection fails, and the agent still reaches the agent API

#### Scenario: Proxy-only network

- **WHEN** `run.network` is `proxy-only` and the admin socket lies in scrim's runtime directory
- **THEN** the socket is in the masked paths `scrim run --print-env` lists, and the agent cannot connect to it

#### Scenario: Home mirror

- **WHEN** the view is the home mirror
- **THEN** the session starts and the plan's gaps say the admin socket and info file stay visible

### Requirement: Warning when approvals can be decided outside a session

When the policy can decide ask, scrim runs as the agent's user, and a session has the home mirror,
no filesystem view, or `run.network: open`, `scrim run` SHALL print a warning and `scrim doctor`
SHALL report a warning finding (`approvals-reach`) that the agent can reach processes outside its
session and get approvals decided there, naming the namespace view with `run.network: proxy-only`
and `scrim install --system --agent-user` as the fixes.

#### Scenario: User install with an open network

- **WHEN** a rule decides ask, the daemon runs as the agent's user and `run.network` is `open`
- **THEN** `scrim run` and `scrim doctor` warn and name both fixes

#### Scenario: Namespace view with proxy-only

- **WHEN** a rule decides ask and sessions get the namespace view with `run.network: proxy-only`
- **THEN** neither warns

#### Scenario: No approval rules or a system service

- **WHEN** no rule and no default decides ask, or the daemon is the system service
- **THEN** neither warns
