# Upgrading

## `scrim update` and package managers

`scrim update` replaces a binary from a release archive or `scrim install`
([install.md](install.md#upgrading)). A binary a package manager installed is that tool's to upgrade:
overwriting it leaves the tool's records describing a file that is no longer there, and its next
upgrade silently puts the old version back. So `scrim update` refuses, before downloading anything,
and names the package manager and its upgrade command. It recognises them by where the binary lives
once symbolic links are followed. Either path separator matches and the directory names ignore case,
so a Windows path is recognised as one.

| Package manager | Path | Upgrade with |
| --- | --- | --- |
| Homebrew | `/Cellar/`, `/Caskroom/`, `/home/linuxbrew/.linuxbrew/` | `brew upgrade scrim` |
| Scoop | `\scoop\apps\` | `scoop update scrim` |
| WinGet | `\WinGet\Packages\`, `\WinGet\Links\` | `winget upgrade scrim` |
| mise | `/mise/installs/`, or `installs/` under `MISE_DATA_DIR` | `mise upgrade github:Heliopsy/scrim`, or the name in your mise configuration |
| aqua | `/aquaproj-aqua/`, or `AQUA_ROOT_DIR` | `aqua update scrim`, then `aqua install` |
| asdf | `/.asdf/installs/`, or `installs/` under `ASDF_DATA_DIR` | `asdf install scrim latest`, then `asdf set scrim latest` |
| nix | `/nix/store/` | `nix profile upgrade`, or your NixOS or home-manager configuration |
| snap | `/snap/` | `sudo snap refresh scrim` |
| flatpak | `/var/lib/flatpak/`, `~/.local/share/flatpak/` | `flatpak update` |
| the system package manager | `/usr/bin/`, `/usr/lib/`, `/usr/libexec/`, `/bin/` | `apt`, `dnf`, `pacman` or whichever installed it |

`/usr/local/bin` is not on the list: `scrim install --system` copies the binary there. Homebrew's
link in `/usr/local/bin` resolves into its Cellar, so it is still recognised.

## The guard no longer refuses past its repair limit

Up to 3.0.2 the guard refused a request (422 `guard_refused`, `too_many_repairs`) when it needed
more than 64 repairs. An agent such as Claude Code resends the whole conversation every turn, so
once a conversation crossed the limit every later turn failed. Now the guard repairs every place,
sends the request and reports it as degraded: an audit entry `dataplane.guard_degraded`, a notice
and a line in `scrim status` ([troubleshooting.md](troubleshooting.md#degraded-requests)). The
limit is `redaction.guard.max-repairs`. To keep the old behaviour, set
`redaction.guard.on-limit: refuse`.

## Upgrading within 3.x: loopback in the scrim network

In a session with the scrim network, loopback now belongs to the session. Servers the session
starts are reached directly, on the address family they listen on, and a closed port refuses the
connection (before, every loopback port looked open, and a server on `127.0.0.1` reset connections
to `localhost` that tried `::1` first). A service on the host's loopback, such as a database a
container publishes on `127.0.0.1:5432`, is no longer reached without a decision: the first
connection asks (`egress.raw`, `connection://localhost:5432`), and "Always" covers that port from
then on. Sessions in
namespaces of their own get `TMPDIR` under `$XDG_CACHE_HOME/scrim/sessions/<id>/tmp`, removed when
the session ends. IPv6 leaves the session only where the host has an IPv6 route to the internet.
[run.md](run.md#the-scrim-network) has the details.

## Upgrading from 3.0: configuration per repository

One daemon serves the `scrim run` sessions of every repository, and each session now gets its own
repository's configuration ([run.md](run.md#configuration-per-repository)). Restart a daemon that
runs 3.0 (end its sessions, or restart the service): until then a new session runs on that
daemon's configuration, as before, and `scrim run` warns that the daemon predates per-session
configuration.

| Change | 3.0 | Now | Who notices |
| --- | --- | --- | --- |
| The daemon `scrim run` starts | read the configuration of the run that started it (`SCRIM_CONFIG` included), and served every later session with it | reads the user/global configuration only; each session's repository files reach it at mint | a later session from another repository gets its own stores, rules and hidden files instead of the first one's |
| `SCRIM_CONFIG` and `--config` for `scrim run` | replaced the user configuration | name the session's repository files, layered over the user configuration | a setting the user configuration sets and the repository files do not now applies to the session |
| `.scrim.yaml`, `.scrim.local.yaml` | not read | read from the repository `scrim run` starts in when neither `SCRIM_CONFIG` nor `--config` is set | a repository that has them |
| Daemon-wide settings in a repository's files (listeners, state, CA, notifiers, redaction settings) | applied when that run started the daemon | kept at the user configuration's value, with a warning naming each one at session start | move them to `~/.config/scrim/config.yaml` |

Stores, catalog entries, policy rules (`policy.rules-file`, `policy.default`), brokered MCP servers
(`mcp.servers`) and the provider chain (`proxy.chain.*`) in a repository's files keep working, for
that repository's sessions only. Once a session has named them, the daemon hides the repository's
secret files and redacts its stores' values for every session, and keeps doing so across restarts:
the paths of the files are kept in the state, which moves to schema 5. A 3.0 daemon cannot open a
state file a newer daemon has migrated; downgrading needs a new state file. A launcher that sets `SCRIM_CONFIG` to a repository's
`.scrim.yaml` and `.scrim.local.yaml` keeps working unchanged. A repository store or catalog entry
that redefines one of the user configuration's under the same name now refuses the session: rename
it.

## Attachments, thinking, protocol tokens and short values (3.x)

Nothing needs configuring. What changes in requests scrim forwards:

| Change | Before | Now |
| --- | --- | --- |
| Attachment holding a secret, under `redaction.binary: scan` | `422 secret_in_binary`, on every turn after it | a PDF is sent as its text with the secret replaced; another attachment is replaced by a note saying scrim held it back |
| Attachment scrim cannot decode | `422 unscannable_content` | replaced by a note (still refused on realtime audio and Gemini Live) |
| Thinking of an earlier turn holding a value | the guard edited it and the provider rejected the signature | the thinking block is dropped |
| Registered value equal to a role, id, model, number or `user-agent` word | replaced, and the provider rejected the request | left as sent; still replaced in text, tool input and tool output |
| Values of 4 to 7 bytes | replaced inside longer words (`main` in `domain`) | replaced only as whole words |

A value of 4 to 7 bytes that only ever appears inside a longer word is no longer replaced there. If
such a value matters, register it with its surrounding text, or as a value of 8 bytes or more.

## Upgrading within 3.x: when the new version takes over

The daemon `scrim run` starts when none runs serves every session of the user, and keeps the version
it started with until the last of them has ended. A newer `scrim run` started meanwhile uses it and
says so before the agent starts: the daemon's version, this scrim's, and that the new one takes over
once every session using that daemon has ended. It then exits after `run.daemon-idle-timeout` (30
seconds), and the next `scrim run` starts the new version. A daemon run by `scrim proxy` or a
service does not exit on its own: restart it to use the new version.

## Upgrading from 2.x to 3.0: real values in `scrim run` sessions

Before the first 3.x session, end every `scrim run` session and `scrim proxy` still running 2.x
(and restart a service that runs one). Sessions share one scrim daemon per user, and a 3.x `scrim
run` cannot use a 2.x daemon: it refuses to start the agent and names the daemon's pid and version.
The first 3.x session starts a new daemon once the old one has exited.

Programs in a `scrim run` session read the real project files and environment again, as in 1.x,
and scrim watches where the values go instead of hiding them. Nothing needs configuring: this is
the default.

To keep the 2.x behaviour (programs in the session see placeholders, the host's network), set all
three in `~/.config/scrim/config.yaml`:

```yaml
run:
  project-overlay: true            # .env and other project files show placeholders
  environment-placeholders: true   # secret-looking environment variables hold placeholders
  network: open                    # the session uses the host's network, not scrim's
```

or per session: `SCRIM_RUN_PROJECT_OVERLAY=true SCRIM_RUN_ENVIRONMENT_PLACEHOLDERS=true
SCRIM_RUN_NETWORK=open scrim run claude`. Each one can also be set alone; the table says what each
changes.

| Change | 2.x | 3.0 | Who notices | Back to 2.x |
| --- | --- | --- | --- | --- |
| Project files under `scrim run` | read-only copies with placeholders (Linux, namespace view) | the real files, writable; values redacted from the model and watched on egress | nobody needs to act: `psql`, signing keys and other programs that use a value themselves start working | `run.project-overlay: true` |
| Secret-looking inherited variables | placeholders | their real values, registered for redaction and watched on egress | the same | `run.environment-placeholders: true` |
| A session value in a request to a host it is not bound to | the placeholder was sent as text (the request failed upstream) | the request is held and asked about; denied or unanswered: `403 egress_denied` | a script that posts a value to a host scrim does not know: approve it once, `--always`, or add an `egress` allow rule | none needed |
| `run.network` | `open`: the host's network | `auto`: the scrim network on Linux where the host allows it (every connection and DNS query goes through scrim, a connection scrim cannot read to a public address is asked about), else `open` | `systemctl --user`, `systemd-run --user`, D-Bus, GUI programs, tmux and gpg inside the session; servers the session starts are not reachable from your browser; podman pulls images again into a store of the session | `run.network: open` |

What stays as it was: store and catalog credentials (the session holds only their placeholders, and
they are injected toward their bound hosts), every catalog binding (`project://...` entries
included), redaction of provider traffic, and restore of the session's own project values.

Files git tracks unchanged against `HEAD` in the working directory's repository are never hidden
and never shown as read-only copies, `run.project-overlay` included: the repository holds the same
content, and the copy made `git status` show them changed, `git add -A` stage the placeholders, and
`git stash` and `git checkout` fail. A direnv `.envrc` is scanned like a `.env` (its values are
redacted, the session reads the real file) instead of being hidden. See
[run.md](run.md#secrets-in-project-files).

Approvals for egress show as desktop notifications where the daemon has a notification server, so
no notifier needs configuring; answer them there or from another terminal with `scrim approvals
list`, then `scrim approve <id>`, `scrim approve --always <id>` or `scrim deny <id>`
([approvals.md](approvals.md#egress-approvals)). Since 3.1.0 `scrim run` no longer prints them into
the agent's terminal, where they garbled full-screen agents: without a desktop notifier it says so
before the agent starts and lists the approvals asked after the agent exits. An "always" answer is a
grant without expiry on the value's fingerprint and the host, listed by `scrim grants list`.

Approvals also show as a desktop notification (`notify.desktop.enabled: auto`), with Allow and
Deny buttons for sessions on the scrim network, which cannot reach the session bus to press them
([approvals.md](approvals.md#desktop)).

3.1.0 changes three approval defaults; set them back in the configuration if you relied
on the old ones ([approvals.md](approvals.md#settings)):

| Setting | Before | Now | Why |
| --- | --- | --- | --- |
| `approvals.timeout` | `2m` | `90s` | below Claude Code's two-minute Bash tool timeout, so a late answer still reaches the command |
| `ratelimit.approvals.burst` | `10` | `30` | allow-once egress asks again per connection; past the burst asks were refused unseen |
| `ratelimit.approvals.rate` | `60` per hour | `300` per hour | the same |

Identical egress requests waiting at the same time now share one approval and one notification, an
approval whose requests all went away is abandoned, and settled approvals close their desktop
notifications. `scrim approve --latest`, `scrim deny --latest` and `scrim approvals watch` answer
approvals without copying ids.

Under the scrim network every connection of the session is checked, whether or not the program
uses `HTTPS_PROXY` ([run.md](run.md#the-scrim-network)). Where the host cannot give it (macOS,
Linux without unprivileged user namespaces) `run.network: auto` is `open`: a program that ignores
`HTTPS_PROXY` reaches hosts directly, and `scrim run` says so. If that matters more to you than
programs that use a value themselves, keep the 2.x behaviour with the settings above
([limitations.md](limitations.md#real-values-in-the-session)).

## Upgrading from 1.x to 2.0

2.0 makes `scrim run` hide more from the agent and refuse more by default. Most setups upgrade by
replacing the binary; this page lists what behaves differently, who notices, and the setting that
restores the 1.x behaviour where one exists. Replace the binary as in
[deploy/workstation.md](deploy/workstation.md#upgrade-and-roll-back) or
[service.md](service.md), then run `scrim doctor`: it warns about each item below that applies to
your configuration.

State carries over. 2.0 migrates the SQLite and PostgreSQL schemas forward (a per-session chain
column), and 1.x refuses the newer schema, so a rollback to 1.x needs the state database moved aside.

### What changed

| Change | 1.x | 2.0 | Who notices | Back to 1.x |
| --- | --- | --- | --- | --- |
| Project files under `scrim run` | readable as they are, values redacted on the wire | shown read-only with placeholders (namespace view, Linux); values injected only toward their bound hosts | a program in the session that uses a project value itself (a JWT signing key, a database password) | `run.project-overlay: false` |
| Inherited environment variables with secret-looking names (`GITHUB_TOKEN`, `*_API_KEY`) | passed to the agent as they are | placeholders; values injected only toward their bound hosts | a program in the session that uses such a value itself, a launcher that copies one into another variable | `run.environment-placeholders: false`, or bind it in the catalog (`project://$env#NAME`) |
| Other projects' `.env` files and those of parent directories | readable | hidden from the session | an agent or script that reads a sibling project's `.env` | narrow `run.fs-view-hide` |
| Secret values shorter than 8 bytes in project files | shown | replaced by placeholders in the overlay and redacted everywhere, like longer values (2.2.0; 2.0 and 2.1 masked them with asterisks and did not redact them elsewhere) | a short PIN in a `.env` the agent needs to read | `run.project-overlay: false` |
| Session view on macOS (`run.fs-view: auto`) | home mirror | Seatbelt profile: hidden files are unreadable by any path | a tool that reads a hidden credential file at its absolute path, an agent that runs its own Seatbelt sandbox | `run.fs-view: home` |
| Admin API callers | any process of scrim's user | never a process of a `scrim run` session | approving from a terminal inside the session | none: approve from a terminal outside it |
| Kubernetes service accounts no rule maps | an agent named after the account (`derive`) | unknown callers | agents in pods without an `identity.kubernetes.agents` mapping | `identity.kubernetes.unmapped: derive` |
| Agent writes to stores that cannot check the agent's identity | allowed | refused | agents with their own store identity writing to `awssm`, `ssm`, `azkv`, `infisical`, `doppler`, `onepassword` | `identity.refuse-unchecked-writes: []` |
| Path settings with `~/` or `${NAME}` | kept as written | expanded; an unset variable is an error | a path that contains `${` literally | write the path without it |
| `run.network: proxy-only` | container engine, D-Bus and agent sockets reachable | masked | `podman`, `systemctl --user` or `ssh-add` inside a proxy-only session | `run.network: open` |
| Agent hooks (`scrim install --hooks`) | PostToolUse and UserPromptSubmit | also PreToolUse (Claude Code, Codex) and BeforeTool (Gemini CLI) | `scrim status` shows the hooks as changed until you reinstall them | none needed: no tool rule, no change |

#### Project files

The largest change. Before the agent starts, `scrim run` scans the working directory for files
secrets are usually written into (`.env`, `*.tfvars`, `application*.yml`, compose files, ...). In
1.x it only added their values to the redaction set. In 2.0, with the namespace view on Linux, the
agent and every program it starts see a read-only copy with a placeholder in place of each value,
and scrim swaps the real value back in only on HTTPS requests to the host the value is bound to: a
catalog entry's `hosts`, or a host inferred from the key's name (`STRIPE_SECRET_KEY` toward
`api.stripe.com`). `scrim run` lists each value and its hosts, or "unbound", before the agent
starts.

What keeps working: `npm test` or `curl` calling an API with a key from `.env`. What stops working:
a value the program uses itself, such as a signing secret, an encryption key or a database password
sent over a database protocol. Options, from narrowest to widest:

- bind the value to its host in the catalog when scrim inferred none
  ([catalog.md](catalog.md)),
- list the file with `all-keys:` in `run.project-files` if a value was missed, or remove it from
  the scan's reach if it should stay as is ([run.md](run.md#secrets-in-project-files)),
- set `run.project-overlay: false` to show project files as they are, as 1.x did. Their values are
  still redacted on the wire.

On macOS, Windows and Linux hosts without unprivileged user namespaces there is no overlay: a
project file a hide pattern matches is unreadable on macOS and readable elsewhere, as before.

#### Environment variables

`scrim run` treats inherited variables whose name says they hold a secret like values in project
files: the agent gets a placeholder, and scrim puts the value back only on HTTPS requests to the
host the value is bound to, inferred from the name (`GITHUB_TOKEN` toward `api.github.com`) or set
in the catalog with `ref: project://$env#NAME`. `scrim run` lists each variable and its hosts before
the agent starts. Provider key variables the agent sends its own key in are left alone, and a
variable a `proxy.credentials.*` `env:` reference names gets that credential's placeholder
([run.md](run.md#secrets-in-the-environment)).

#### The macOS session view

`run.fs-view: auto` used the home mirror on macOS in 1.x, which hides files only from programs that
find them through `$HOME`. 2.0 applies a Seatbelt profile (`sandbox-exec`) instead, so a hidden
file is unreadable by any path. Seatbelt does not nest: an agent that starts its own Seatbelt
sandbox (Codex's `--sandbox`) fails inside the session, and Seatbelt cannot show a replacement file
at a path, so a credential file a tool profile replaces is hidden and the tool reads the replacement
through the variable the profile sets. See [run.md](run.md#seatbelt-view-macos).

#### Approvals and the admin API

With a user-level install the agent runs as scrim's own user, and in 1.x the admin socket accepted
any process of that user, so an agent could approve its own requests. 2.0 refuses every process of
a `scrim run` session on the admin API, with or without the session token, and audits each
refusal as `tool.admin`. Run `scrim approve` from a terminal outside the session. `scrim run`
warns when a session could still reach the admin API another way (a user service, a container
engine); for approvals that hold against the agent, use `run.fs-view: namespace` with
`run.network: proxy-only`, or run scrim as its own user: `sudo scrim install --system
--agent-user $USER` ([approvals.md](approvals.md#admin-api), [limitations.md](limitations.md)).

#### Identity defaults

Covered in [identity.md](identity.md#upgrading-from-1x), with the environment variables and Helm
values.

### New in 2.0, nothing to change

These are new and off, or change nothing until you configure them:

- **Tool-call rules.** With the hooks installed, `op == "tool.call"` rules deny or hold an agent's
  tool calls for approval ([approvals.md](approvals.md#tool-call-approvals)). Without such rules
  nothing changes.
- **Provider keys by reference.** `proxy.credentials.*` keeps the agent's own API key or OAuth
  token in scrim; the agent gets a per-session placeholder
  ([run.md](run.md#provider-keys-by-reference)).
- **Your own SSH keys.** `~/.ssh/id_*` shows only its public half in the session, and ssh and git
  over SSH work through scrim's agent, decided by policy, also with `ssh -i` and `IdentityFile`
  naming a key that has no `.pub` ([ssh-agent.md](ssh-agent.md#your-own-keys)).
- **Brokered MCP servers.** `mcp.servers` runs servers that need a secret, a display or their own
  network outside the session ([agent-tools.md](agent-tools.md#brokered-mcp-servers)).
- **Gemini CLI preset**, **per-session chained proxy** (`--chain`), **writable sops stores and
  sops stores defined by a list of files**, **project-scoped hooks** (`scrim install --hooks
  --project`), **exec broker scripts with a shebang and read-only directories**, and an **AppArmor
  profile** for Ubuntu hosts that restrict unprivileged user namespaces (`sudo scrim install
  --apparmor`).

The full list is in the [changelog](../CHANGELOG.md).
