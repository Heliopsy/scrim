## Why

`scrim run` hid scrim's config files from the session. A repository that tracks the config (or a
link to it, such as `.scrim.yaml` pointing at `_setup/scrim/config.yaml`) showed the file modified in
every session, and `git stash` and `git pull --autostash` failed with "Permission denied". The agent
then chased a change that did not exist. A config that holds only references protects nothing by
being unreadable; what needs protecting is writes, which scrim loads.

## What Changes

- The daemon marks a config file read-only in `GET /v1/own-paths` (`read_only`) when no secret field
  in it holds a literal.
- With the namespace view, `scrim run` mounts a read-only copy of such a file over it instead of the
  empty 0000 file. Writes fail.
- A config file with a literal secret, and every config file under the home mirror and Seatbelt
  views, stays hidden.

## Impact

- Code: `internal/config` (OwnPath.ReadOnly), `internal/localapi`, `internal/agentapi`,
  `internal/fsview`, `internal/run`.
- Specs: credential-injection.
- A 3.0.2 daemon does not send `read_only`; sessions on it keep hiding the file.
