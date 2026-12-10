# Workstation

One developer, one machine, agents started by hand. `scrim run` starts scrim when it is not
running, wraps the agent and stops scrim again when the agent exits, so nothing runs in the
background unless you want it to.

Use this when you run Claude Code, Codex, OpenCode, Gemini CLI or another agent on your own laptop or desktop. If several
people or unattended jobs share the machine, see [vm.md](vm.md) instead.

Files: [`deploy/examples/workstation/`](../../deploy/examples/workstation/).

## Prerequisites

- Linux or macOS, amd64 or arm64, for `install.sh` and the commands below. Windows is supported
  with fewer features: install with the PowerShell steps in
  [install.md](../install.md#windows), which lists what runs there.
- `curl`, `tar`, `sha256sum` (or `shasum` on macOS) and
  [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 2.4 or later.
- `~/.local/bin` on your `PATH`.

## Install

[`install.sh`](../../deploy/examples/workstation/install.sh) downloads a release, checks the
signature over `checksums.txt` against the release workflow's identity, checks the archive against
the signed checksums and installs the binary into `~/.local/bin`. Nothing is installed when either
check fails.

<!-- x-release-please-start-version -->
```sh
curl -fsSLO https://raw.githubusercontent.com/Heliopsy/scrim/main/deploy/examples/workstation/install.sh
less install.sh                      # read it before you run it
VERSION=3.0.1 bash install.sh
```

The last lines it prints:

```text
Verified OK
scrim_3.0.1_linux_amd64.tar.gz: OK
scrim 3.0.1 (commit: <commit>, built: <date>, linux/amd64)
```
<!-- x-release-please-end -->

Without `VERSION`, the script installs the release it was last updated for, which on `main` is the
latest one.

`PREFIX=/usr/local` installs into `/usr/local/bin` instead (run it with `sudo`). The steps are the
same as in [install.md](../install.md), which also covers the provenance check.

## Configure

Put [`config.yaml`](../../deploy/examples/workstation/config.yaml) at `~/.config/scrim/config.yaml`:

```yaml
apiVersion: scrim.dev/v1
kind: Config

stores:
  local:
    kind: env
    prefix: SCRIM_SECRET_
    redact:
      - local://SCRIM_SECRET_GITHUB_TOKEN

catalog:
  entries:
    github:
      ref: local://SCRIM_SECRET_GITHUB_TOKEN
      hosts: [api.github.com]
      placeholder: SCRIM_GITHUB_TOKEN
      inject: ["header:Authorization"]
```

The env store reads secrets from scrim's own environment, so the example works without a secret
store. The target names the variable; `local://SCRIM_SECRET_*` also works and redacts every
variable with that prefix.
A redact target that loads nothing stops `scrim proxy` at start-up with an error naming it, so
export the variable before starting scrim. For daily use, point a store at OpenBao, Infisical or
Vaultwarden ([stores](../stores/README.md)) and redact a folder of it.

```sh
mkdir -p ~/.config/scrim
cp config.yaml ~/.config/scrim/config.yaml
scrim config validate
```

## Trust scrim's CA

The forward proxy terminates TLS toward the hosts a credential is bound to. `scrim run` gives each
agent a CA bundle of its own, so this step is only needed for tools you start outside `scrim run`
with `HTTPS_PROXY` pointing at scrim, and for browsers:

```sh
scrim ca install --user --dry-run   # what it would change
scrim ca install --user
```

It writes `~/.local/share/scrim/scrim-ca.pem` and `ca-bundle.pem`, adds the CA to the login
keychain on macOS and to `~/.pki/nssdb` on Linux when that exists, and prints the variables to
export. [ca.md](../ca.md) has the details and rotation.

## Run an agent

```sh
export SCRIM_SECRET_GITHUB_TOKEN=...   # from your password manager
scrim run -- claude
scrim run -- codex
```

`scrim run` sets the base URLs, the forward proxy, the CA bundle, the MCP registration and a
session token for that one process. `scrim run --print-env -- claude` shows all of it without
starting anything; [run.md](../run.md) has the full list per agent.

To keep scrim running between agents, run it as a service. On Linux, `scrim install --user`
([service.md](../service.md)) or the plain user unit in [vm.md](vm.md#user-service) does that;
`scrim run` then uses that daemon and leaves it running when the agent exits. macOS has no
installer yet: run `scrim proxy` from a launchd agent of your own. On Windows, start `scrim proxy`
from a shell.

## A working setup

The steps above get one agent running. This section adds what a typical day needs, each part
optional. Put the pieces in the same `~/.config/scrim/config.yaml`; `scrim config validate` checks
them and `scrim doctor` says what is still missing.

### The four agents

```sh
scrim run -- claude
scrim run -- codex
scrim run -- opencode
GEMINI_API_KEY=... scrim run -- gemini
```

Each preset points the agent at scrim and registers scrim's MCP server
([run.md](../run.md#environment-contract)). Claude Code and Codex keep their own sign-in. OpenCode
keeps `opencode auth login`; the session enables only the Anthropic, OpenAI and Google providers.
Gemini CLI works with an API key only: a Google account sign-in talks to an endpoint scrim does not
serve, so the session selects the key, and stdio MCP servers start only in a trusted folder
(`gemini trust`).

### Provider keys out of the agent's reach

By default each agent holds its provider key and could print it. Give the key to scrim instead and
the agent gets a placeholder that works only through scrim and only while the session lives:

```yaml
proxy:
  credentials:
    anthropic-oauth: file:~/.config/scrim/claude-oauth-token   # from `claude setup-token`
    openai-api-key: file:~/.config/scrim/openai-key
    gemini-api-key: file:~/.config/scrim/gemini-key
```

Claude Code's subscription login and Codex's ChatGPT sign-in refresh their tokens and cannot be held
this way; use `claude setup-token` and an OpenAI API key
([run.md](../run.md#provider-keys-by-reference)).

### Launchers and local proxies

A launcher script that picks a profile and exports the agent's key from a variable of its own
(`export CLAUDE_CODE_OAUTH_TOKEN="$WORK_CLAUDE_TOKEN"`) keeps working: name that variable in the
reference, `anthropic-oauth: env:WORK_CLAUDE_TOKEN`, and inside the session it holds the
placeholder, so the launcher exports the placeholder. Start the launcher under scrim, not the other
way round:

```sh
scrim run --agent claude -- my-claude-launcher -p "fix the failing test"
```

A context-compression proxy such as caveman belongs behind scrim, on its chain
([run.md](../run.md#chained-proxies)):

```yaml
proxy:
  chain:
    url: http://127.0.0.1:8787/w/claude
```

A launcher that exports its own `ANTHROPIC_BASE_URL` (to caveman, say) does not move Claude Code off
scrim: the preset pins the route with `--settings` ([run.md](../run.md#claude-code-claude)), as long as
the launcher passes its arguments on (`claude "$@"`). Codex takes its base URL from `-c
openai_base_url`, which applies to the built-in `openai` provider only: a launcher that picks
another `model_provider` sends Codex's requests to that provider's `base_url`.

### Project `.env` files

Nothing to configure. On Linux with the namespace view the agent sees each project file with
placeholders in place of the values, read-only, and scrim puts the real value back on HTTPS
requests to the value's host, so `npm run dev` or `pytest` calling an API keeps working. `scrim run`
prints each value and the hosts it goes to before the agent starts. Bind a value whose host scrim
could not infer in the catalog:

```yaml
catalog:
  entries:
    stripe:
      ref: project://.env#STRIPE_SECRET_KEY
      hosts: [api.stripe.com]
```

A value the program uses itself (a signing key, a database password) stays a placeholder; see
[run.md](../run.md#secrets-in-project-files) for the options.

### git over SSH

Nothing to configure either. The session cannot read `~/.ssh/id_*`, and ssh and git over SSH work
through scrim's ssh-agent, which signs with those keys or with the keys your own ssh-agent holds.
Encrypted key files are served when your agent holds them: `ssh-add` them first. To limit where the
keys may log in, write a rule ([ssh-agent.md](../ssh-agent.md#your-own-keys)):

```yaml
rules:
  - name: own-keys-github-only
    decision: deny
    when: op == "ssh.sign" && ssh.source == "user" && ssh.kind == "userauth" && dest.host != "github.com"
```

### MCP servers that need a secret or a display

An MCP server the agent starts runs inside the session and cannot read the files scrim hides. Declare
it in scrim instead; scrim starts it outside the session with its secrets and bridges it into every
agent's MCP configuration ([agent-tools.md](../agent-tools.md#brokered-mcp-servers)):

```yaml
mcp:
  servers:
    tracker:
      command: ~/go/bin/tracker-mcp
      env:
        TRACKER_TOKEN: {secret: "file:~/.config/tracker/token"}
      network: direct
    browser:
      command: ~/.local/bin/browser-mcp
      display: true
      network: direct
```

Remove the same servers from the agents' own MCP configuration, or keep the names the same:
`scrim run` replaces a project `.mcp.json` server of the same name and says so.

### Rules for tool calls

With scrim's hooks installed, a rule can deny an agent's tool call or hold it for your approval:

```sh
scrim install --hooks                  # Claude Code, Codex and Gemini CLI, for this user
scrim install --hooks --project        # Claude Code, for the project in this directory only
```

```yaml
rules:
  - name: push-protected
    decision: ask
    reason: Pushes to protected branches need a human
    when: >-
      op == "tool.call" && tool.name == "Bash" &&
      tool.input.command.matches("git push( .*)? (origin )?(main|master)( |$)")
```

Approve from a terminal outside the session with `scrim approvals list` and `scrim approve <id>`:
the admin API refuses every process of a `scrim run` session
([approvals.md](../approvals.md#tool-call-approvals)).

### What scrim run tells you

Before the agent starts, `scrim run` prints a `protections:` summary: the session view, the project
files shown with placeholders, the network mode, and what is not covered. Read it once per project.
A tool that fails in the session because a file is hidden is listed there; the fix is a stand-in
from this section, not turning the view off.

## Verify

Start the daemon by hand in one terminal, with capture mode on:

```sh
SCRIM_SECRET_GITHUB_TOKEN=example-a71c90e2fb3d44c8 scrim proxy --capture=$HOME/scrim-capture
```

Write `--capture=DIR` with the `=`: the flag's value is optional, so `--capture DIR` reads `DIR`
as a second argument and fails.

In another terminal:

```sh
scrim status      # Interception lists base-url and forward-proxy; Data plane shows "1 values"
scrim doctor      # every check passes, exit status 0
```

`scrim status` reports `DEGRADED` while break-glass, capture mode or direct-egress blocking are
inactive. On a workstation direct egress is never blocked, so that line stays.

Send a canary request: the fake value in a message, an invalid API key, straight to the base URL.
Anthropic refuses the key with 401, and the capture shows what it received:

```sh
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9790/anthropic/v1/messages \
  -H 'x-api-key: not-a-real-key' -H 'anthropic-version: 2023-06-01' \
  -H 'content-type: application/json' \
  -d '{"model":"claude-sonnet-4-5","max_tokens":16,"messages":[{"role":"user","content":"my token is example-a71c90e2fb3d44c8"}]}'
grep -c example-a71c90e2fb3d44c8 ~/scrim-capture/*.request.body    # 0
grep -o '⟦scrim:github:[0-9a-f]*⟧' ~/scrim-capture/*.request.body  # the placeholder
```

Then check that an agent's tool traffic is identified and the credential is injected. With a real
token in `SCRIM_SECRET_GITHUB_TOKEN` this prints `200`; the command only ever holds the placeholder:

```sh
scrim run -- sh -c 'curl -s -o /dev/null -w "%{http_code}\n" \
  -H "Authorization: Bearer $SCRIM_GITHUB_TOKEN" https://api.github.com/user'
```

The same request through the forward proxy without `scrim run` comes from an unknown caller and is
refused with `403 policy_denied`, which shows the proxy is in the path and the built-in injection
rule only serves identified agents. Stop the daemon with Ctrl-C and delete `~/scrim-capture` when
you are done.

## Upgrade and roll back

Fetch the current `install.sh` as above and run it with the new version:

<!-- x-release-please-start-version -->
```sh
VERSION=3.0.1 bash install.sh        # keeps the old binary as ~/.local/bin/scrim.prev
mv ~/.local/bin/scrim.prev ~/.local/bin/scrim   # roll back
```
<!-- x-release-please-end -->

State in `~/.local/state/scrim` (SQLite, placeholder key, CA) carries over. A newer scrim migrates
the SQLite schema forward and an older one refuses a newer schema, so after a rollback across a
schema change move `~/.local/state/scrim/state.db` aside. Restart the user service if you run one.

## Uninstall

```sh
scrim ca uninstall --user            # reverts exactly what ca install recorded
rm ~/.local/bin/scrim ~/.local/bin/scrim.prev
rm -r ~/.config/scrim ~/.local/state/scrim ~/.local/share/scrim
```
