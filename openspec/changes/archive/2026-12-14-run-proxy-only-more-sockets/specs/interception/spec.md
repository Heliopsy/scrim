## ADDED Requirements

### Requirement: Proxy-only masks of agents, engines and editor servers

With `run.network: proxy-only`, `scrim run` SHALL cover for the agent the well-known Unix sockets
of container engines, screen, editor servers, gvfs, the accessibility bus, the user's ssh-agent,
gpg-agent and dirmngr, and ssh `ControlMaster` sockets under `~/.ssh`, as well as the socket paths
named by the D-Bus address, container engine host and `SSH_AUTH_SOCK` variables. It SHALL list the
covered paths in `scrim run --print-env` and log them at debug level.

#### Scenario: Sockets the environment points at

- **WHEN** a `proxy-only` session starts with `SSH_AUTH_SOCK`, `DOCKER_HOST` and `DBUS_SESSION_BUS_ADDRESS` pointing at sockets that answer
- **THEN** a process in the session cannot connect to any of them, and with `run.network: open` it can

#### Scenario: Engine and agent sockets in the runtime directory

- **WHEN** a rootless podman API and gpg-agent listen in the agent's `XDG_RUNTIME_DIR`
- **THEN** a process in a `proxy-only` session cannot connect to them

#### Scenario: ssh ControlMaster socket

- **WHEN** an ssh `ControlMaster` socket exists in `~/.ssh` or a directory directly below it when the session starts
- **THEN** it is covered for the agent

### Requirement: Proxy-only keeps scrim's own sockets

The proxy-only masks SHALL NOT cover scrim's runtime directory, the session directory or the
ssh-agent socket the session uses, nor a path that holds one of them.

#### Scenario: Inherited SSH_AUTH_SOCK is scrim's

- **WHEN** the inherited `SSH_AUTH_SOCK` is scrim's ssh-agent, or a listed path lies inside scrim's runtime directory
- **THEN** it is not masked and the session keeps reaching it
