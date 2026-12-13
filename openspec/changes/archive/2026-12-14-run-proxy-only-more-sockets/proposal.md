## Why

`run.network: proxy-only` covers the buses, name resolvers, displays, podman, docker and tmux for
the agent, but other Unix sockets still let a process in the session act outside it
(docs/limitations.md, "How traffic reaches scrim"): containerd, CRI-O, BuildKit, libvirt, LXD and
Incus run containers with the host's network; screen and editor servers (VS Code, Neovim, Emacs)
run commands; the user's ssh-agent and gpg-agent sign with the user's keys, dirmngr fetches from
keyservers, and an ssh `ControlMaster` socket opens a shell on a remote host over a connection that
is already up. A bus or engine at a path an environment variable names
(`DBUS_SESSION_BUS_ADDRESS`, `DOCKER_HOST`, `CONTAINER_HOST`) was not covered either.

## What Changes

- The proxy-only mask list grows: rootful podman, containerd, CRI-O, BuildKit, libvirt, LXD and
  Incus; rootless docker, containerd and BuildKit state directories; the paths in
  `DBUS_SESSION_BUS_ADDRESS`, `DBUS_SYSTEM_BUS_ADDRESS`, `DOCKER_HOST`, `CONTAINER_HOST`,
  `CONTAINERD_ADDRESS`, `BUILDKIT_HOST`, `SCREENDIR`, `NVIM` and `VSCODE_IPC_HOOK_CLI`; screen,
  VS Code IPC, Neovim and Emacs server sockets; gvfs and the accessibility bus; `SSH_AUTH_SOCK`
  (when it is not scrim's), the OpenSSH, GNOME Keyring and gcr agents and the user's `/tmp/ssh-*`
  directories; ssh `ControlMaster` sockets found under `~/.ssh` at start; gpg-agent, dirmngr and
  keyboxd sockets.
- scrim's own paths (its runtime directory, the session directory, the ssh-agent socket the session
  uses) are never masked, nor a path that holds one of them.
- The masked paths are logged at debug level; `--print-env` already lists them.
- Same mechanism as before (a socket covered by `/dev/null`, a directory by an empty read-only
  tmpfs, in the agent's mount namespace); no new setting.

## Impact

- Affected specs: interception (new requirement on what the proxy-only masks cover).
- Affected code: `internal/run/network.go`, `internal/run/network_linux_test.go`.
- Docs: run.md (Agent network), interception.md, limitations.md.
- Behaviour users notice: inside a proxy-only session, signing with their own ssh or gpg keys,
  `gpg`, screen, nerdctl and editor CLIs that talk to a running editor no longer work.
