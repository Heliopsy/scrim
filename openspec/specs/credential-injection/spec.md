# credential-injection Specification

## Purpose
Credential injection lets an agent use a credential without holding it. The credential stays a
placeholder in the agent's commands and is swapped in only on outbound connections to the hosts it
is bound to.

## Requirements

### Requirement: Credentials are bound to destinations

Every credential SHALL declare the hosts it may be sent to, and MAY further restrict methods and
paths. A credential with no binding SHALL never be injected anywhere.

#### Scenario: Credential without binding

- **WHEN** a request carries the placeholder of a credential that has no destination binding
- **THEN** the request is refused and the audit log records the unbound credential

### Requirement: Injection only toward bound hosts

The HTTPS tool proxy SHALL replace a credential placeholder with the real value only on requests to
a host, method and path the credential is bound to, and SHALL refuse any request carrying that
placeholder to any other destination.

#### Scenario: Token sent to its own API

- **WHEN** an agent sends a request to `api.github.com` with the GitHub credential placeholder
- **THEN** the upstream receives the real token and the agent's command never contained it

#### Scenario: Token sent to another host

- **WHEN** an agent sends the GitHub credential placeholder to a host it is not bound to
- **THEN** the request is refused and nothing is sent to that host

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

### Requirement: Interception certificate authority

scrim SHALL generate its own certificate authority for TLS interception, keep its private key out
of agents' reach, support rotation with an overlap period, and export only the public certificate
for trust installation.

#### Scenario: CA rotation

- **WHEN** the CA is rotated
- **THEN** connections made with the previous CA keep working until the overlap period ends

#### Scenario: Client trusting only the previous CA

- **WHEN** a client that trusts only the previous CA connects during the overlap period
- **THEN** the handshake succeeds through a cross certificate, and fails once the overlap ends

#### Scenario: Chain builders that match key identifiers

- **WHEN** an OpenSSL-based client (curl, git, Python, Node.js) that trusts only the previous CA
  connects during the overlap period
- **THEN** the cross certificate's subject key identifier is the one the leaf's authority key
  identifier names, its authority key identifier names the previous CA, and the client accepts the
  chain

#### Scenario: Restart during an overlap

- **WHEN** scrim restarts while a rotation's overlap period is running
- **THEN** it uses the same current CA and keeps the previous one until the recorded end of the overlap

#### Scenario: Operator-supplied CA

- **WHEN** `tool-proxy.ca.cert-file` and `tool-proxy.ca.key` name an operator's CA certificate and key reference
- **THEN** scrim uses that CA, never rotates it, and warns before it expires

#### Scenario: CA key readable by others

- **WHEN** the generated CA's key file is readable by group or others
- **THEN** scrim refuses to use it and names the file, without printing its content

### Requirement: Private upstream roots

The data plane SHALL trust the system roots for upstream TLS, plus the roots of a PEM bundle named by
`dataplane.upstream-ca-file`, in the LLM proxy and the tool proxy alike, for API hosts with a private
CA and TLS-inspecting corporate proxies. A bundle that is set but unreadable, or holds no
certificate, SHALL stop the data plane from starting rather than leave the trust silently missing.

#### Scenario: Internal API host

- **WHEN** a credential is bound to a host whose certificate is issued by a private CA named in
  `dataplane.upstream-ca-file`
- **THEN** the tool proxy verifies the host against that CA and injects the credential

#### Scenario: Bundle missing

- **WHEN** `dataplane.upstream-ca-file` names a file that does not exist
- **THEN** the data plane does not start, so nothing is served

### Requirement: Pinned certificates fail closed

When a client refuses the interception certificate, scrim SHALL not fall back to passing the
connection through uninspected, and SHALL report the refusing destination in status and the audit
log.

#### Scenario: Client with certificate pinning

- **WHEN** a client pins the upstream certificate and rejects the interception certificate
- **THEN** the connection fails and the destination is listed as unsupported in status

### Requirement: Response capture

Capture rules SHALL store a configured field of a matching response (for example a newly created
token) into a configured store reference and replace it with that reference's placeholder before
the agent receives the response. If storing fails, the field SHALL be withheld.

#### Scenario: Creating an API token

- **WHEN** an agent's request matches a capture rule and the response contains a new token
- **THEN** the token is written to the configured store and the agent receives its placeholder

#### Scenario: Store write fails during capture

- **WHEN** the store write for a captured field fails
- **THEN** the agent receives the response with the field withheld and an error marker

### Requirement: Destination is the connection

The tool proxy SHALL check bindings against the host and port it actually connects to (the CONNECT
target or the absolute-form URI), SHALL refuse a request whose `Host` header, `:authority` or TLS
server name names a different host, and SHALL match path bindings after removing dot segments.

#### Scenario: Host header pointing elsewhere

- **WHEN** an agent opens a tunnel to a bound host and sends a request whose `Host` header names
  another host
- **THEN** the request is refused as misdirected and nothing is sent upstream

#### Scenario: Dot segments in the path

- **WHEN** a credential is bound to `/v1/*` and the agent requests `/v1/../admin` with its placeholder
- **THEN** the request is refused because the effective path is `/admin`

### Requirement: Plain HTTP injection is opt-in

A credential SHALL only be injected into plain `http://` requests when its binding explicitly allows
plain HTTP, a setting named for what it weakens.

#### Scenario: Bound host over plain HTTP

- **WHEN** an agent sends a credential placeholder to its bound host over `http://` and the binding
  does not allow plain HTTP
- **THEN** the request is refused as an unbound destination

### Requirement: Injection follows the decision table

After a credential's binding allows a request, the tool proxy SHALL decide the injection with the
decision table (`op` `inject`, with the credential's reference, name, store and class, the
destination host, method and path, and the caller) before anything is substituted. A deny SHALL
refuse the whole request with status 403 and code `policy_denied`. An ask SHALL hold the request for
the control plane's answer, bounded as every ask is, and the data plane SHALL NOT cache a grant.

#### Scenario: Deny rule on a bound host

- **WHEN** a credential is bound to `api.github.com` and a rule denies `op == "inject"` for `dest.path` `/admin`
- **THEN** a request to `https://api.github.com/admin` carrying its placeholder is refused with `policy_denied` and nothing is sent upstream

#### Scenario: Approval answered, then asked again

- **WHEN** an ask rule covers an injection and the control plane allows the first request
- **THEN** the first request is injected, and the next one is asked about again

#### Scenario: Approval times out

- **WHEN** an ask rule covers an injection and no answer arrives within the ask timeout
- **THEN** the request is refused with `policy_denied` and nothing is sent upstream

### Requirement: Injection works out of the box

The system SHALL ship a built-in rule, `builtin.inject-bound`, allowing `op == "inject"` for an
identified agent after the configured rules, so deny and ask rules still win. Injection is only
decided after the binding matched, so it allows exactly injection toward bound hosts.
`policy.builtin.inject` SHALL select allow (default), ask or off; the rule SHALL appear in the
compiled snapshot, and `builtin.` rule names SHALL be reserved.

#### Scenario: Default configuration

- **WHEN** `policy.default` is deny, no rule mentions `inject`, and a `scrim run` agent sends a request with a credential placeholder to a host the credential is bound to
- **THEN** the credential is injected, and the same request to an unbound host is refused

#### Scenario: Unknown caller

- **WHEN** a process without a session sends the same request through the forward proxy
- **THEN** the injection is refused with `policy_denied`

#### Scenario: Built-in rule switched off

- **WHEN** `policy.builtin.inject` is off and no rule allows `inject`
- **THEN** nothing is injected

### Requirement: Documented refusals

Every refusal and withheld response from the tool proxy SHALL carry a stable error code in an
`x-scrim-error` header and a JSON body, SHALL name credentials only by alias, and SHALL be recorded
in the audit log without any value.

#### Scenario: Agent reads the refusal

- **WHEN** a request is refused because its placeholder is not bound to the destination
- **THEN** the agent receives status 403 with code `unbound_destination` and the credential alias,
  and the audit entry names the alias and destination

#### Scenario: Signature not made with the placeholder

- **WHEN** a SigV4 request names a credential's placeholder access key id and is signed with another secret
- **THEN** the agent receives status 403 with code `signature_invalid` naming both credentials by alias

### Requirement: Unresolved placeholders are refused

A request toward a host with bound credentials that carries a placeholder no credential with a
value resolves (generated in any form the proxy reads, reference, or declared for a catalog
credential not loaded yet) SHALL be refused with 503 `credential_unavailable`, audited, and SHALL
send nothing upstream. Only the exact placeholder grammar SHALL count.

#### Scenario: Store not loaded yet

- **WHEN** a catalog credential bound to `api.acme.test` with placeholder `SCRIM_ACME_KEY` has no value yet and a tool sends `SCRIM_ACME_KEY` to `api.acme.test`
- **THEN** the request is refused with 503 `credential_unavailable` and audited
- **AND** nothing reaches `api.acme.test`, so the placeholder is never sent as text

#### Scenario: Unknown generated or reference placeholder

- **WHEN** a request toward a bound host carries `⟦scrim:<slug>:<code>⟧` (or its percent form) or `{{scrim:<ref>}}` that matches no credential with a value
- **THEN** it is refused with 503 `credential_unavailable` and nothing is sent

#### Scenario: Look-alike text passes

- **WHEN** a request toward a bound host carries text such as `⟦scrim:acme⟧`, `{{scrim:not a ref}}` or the word scrim
- **THEN** it is forwarded unchanged

### Requirement: Bodies too large to rewrite

Request bodies above the configured buffering limit SHALL be streamed unmodified and cut off if a
placeholder appears in them, and an encoded oversized body toward a host with bound credentials
SHALL be refused. The upstream's answer to a cut-off request SHALL not reach the agent.

#### Scenario: Placeholder in a large upload

- **WHEN** an agent uploads a body larger than the buffering limit with a placeholder near its end
- **THEN** the upload is cut off before the placeholder leaves scrim and the agent receives
  `body_too_large`

### Requirement: Protocol upgrades are relayed after a decision

The tool proxy SHALL NOT read an upgraded stream (for example WebSocket). A protocol upgrade from a
client that proves a `scrim run` session SHALL be decided as `egress.raw` toward
`connection://host:port`; when allowed it SHALL be sent upstream without the client's proxy
credentials and relayed byte for byte after the server's `101`. An upgrade from any other client
SHALL be refused with `upgrade_unsupported`.

#### Scenario: WebSocket handshake to a provider host

- **WHEN** an agent sends a WebSocket upgrade request through the forward proxy to `api.openai.com`
- **THEN** the LLM proxy serves it and redacts every message, as llm-proxy "WebSocket connections" requires

#### Scenario: WebSocket handshake

- **WHEN** a client that proves no session sends a WebSocket upgrade request through the tool proxy
- **THEN** the request is refused with `upgrade_unsupported`

#### Scenario: kubectl exec in a session

- **WHEN** `kubectl exec` in a `scrim run` session upgrades its connection to the API server and
  the `egress.raw` decision allows it
- **THEN** the handshake reaches the server without `Proxy-Authorization` and the upgraded stream
  passes both ways untouched

#### Scenario: Upgrade to a private address

- **WHEN** a session upgrades a connection to an address that is private and not loopback
- **THEN** no `egress.raw` decision is asked and the upgrade is relayed

#### Scenario: Denied upgrade

- **WHEN** the `egress.raw` decision for an upgrade is denied
- **THEN** the client receives 403 `egress_denied` and nothing is sent upstream

### Requirement: Exec broker

The exec broker SHALL run commands on an agent's behalf under a separate operating-system identity,
with requested secrets in the command's environment. Only commands on the secret's allow list SHALL
run; others SHALL be refused or sent for approval per policy.

#### Scenario: Allowed command

- **WHEN** an agent asks the broker to run `psql` with the database credential and `psql` is allowed
- **THEN** the command runs with the credential in its environment and the agent's process never holds it

#### Scenario: Command not on the allow list

- **WHEN** an agent asks the broker to run a command not on the secret's allow list
- **THEN** the broker refuses it or asks for approval, as the policy decides

### Requirement: Exec broker requests name secrets by placeholder

An agent SHALL name the command, not a path, and SHALL put placeholders where secrets belong: in the
environment, and in arguments or on standard input only where the command's allow-list entry permits
it. The broker SHALL refuse a request in which a placeholder names no credential with a value, and
a request that names no secret.

#### Scenario: Placeholder that names nothing

- **WHEN** a request carries a placeholder that matches no credential with a value
- **THEN** the broker refuses it and runs nothing

#### Scenario: Placeholder where the entry does not allow one

- **WHEN** a request puts a placeholder in an argument and the command's entry injects into the environment only
- **THEN** the broker refuses it and runs nothing

### Requirement: Exec broker decisions

Each secret a brokered command would receive SHALL be decided as `op == "exec"` through the control
plane's gate, with `tool.name` the command name and `tool.command` the command line with
placeholders. For a command on the secret's allow list the default decision SHALL be allow; deny and
ask rules SHALL still apply.

#### Scenario: Ask rule on a command

- **WHEN** an ask rule matches `op == "exec"` for the command
- **THEN** the command runs only after a person approves, and is refused when the approval is denied

#### Scenario: Deny rule on an allowed command

- **WHEN** a deny rule matches `op == "exec"` for a command on the secret's allow list
- **THEN** the broker refuses it

### Requirement: Exec broker identity

A brokered command SHALL start from scrim, outside the agent's process tree and file system view,
with an environment built only from the broker's settings and the variables the command's entry lets
the agent set. It SHALL never run as root, and never as the calling agent's operating-system user
unless a weakening setting allows it.

#### Scenario: Command runs as another user

- **WHEN** scrim runs as root with `exec.user` set and an agent of another user asks for an allowed command
- **THEN** the command runs as `exec.user` with the secret, and a process of the agent's user cannot read the command's environment

#### Scenario: Same user as the agent

- **WHEN** the command would run as the calling agent's own user and `exec.allow-same-user` is not set
- **THEN** the broker refuses it and runs nothing

### Requirement: Exec broker environment is guarded

An agent SHALL never set, through the broker, a variable that makes the dynamic loader, a shell or a
common tool run code or read configuration the agent chose, whatever the command's entry allows.

#### Scenario: Loader variable

- **WHEN** a request sets `LD_PRELOAD`
- **THEN** the broker refuses it and runs nothing

### Requirement: Exec broker output is redacted

The exec broker SHALL redact known values and their encoded variants from command output before
returning it, and SHALL refuse to run commands that transform secret-bearing output (byte dumps,
encoders, reversers, character splitting) when they are applied to a secret.

#### Scenario: Attempt to base64 the environment

- **WHEN** an agent asks the broker to run a command that encodes the environment
- **THEN** the broker refuses it and the audit log records the blocked transform

#### Scenario: Command prints the secret

- **WHEN** an allowed command prints the injected secret on standard output and standard error and exits with status 7
- **THEN** the agent receives both streams with the secret replaced by its placeholder, and exit status 7

### Requirement: Exec broker withholds what it cannot redact

Standard output and standard error SHALL each pass the data plane's redactor and then a separate
check of the broker's own for the injected values. A stream that is larger than the output limit,
cannot be redacted, still holds a value after redaction or is not text SHALL be withheld whole,
never cut or repaired. The exit status SHALL always be returned.

#### Scenario: Encoded output the redactor misses

- **WHEN** an allowed command prints an encoding of the secret that the redactor does not replace
- **THEN** the broker withholds that stream and says why

#### Scenario: Redaction unavailable

- **WHEN** the redactor fails on a command's output
- **THEN** the output is withheld and only the exit status is returned

### Requirement: Exec broker refuses shells and interpreters

Shells, interpreters and programs that run other programs SHALL be refused like transforms, whatever
the allow list or policy says, and SHALL not be accepted as allow-list entries. A program that starts
with `#!` SHALL be treated as the interpreter its first line names, resolved and executed by the
broker with the script as its argument, never handed to the kernel to resolve.

#### Scenario: Shell with an allow rule

- **WHEN** a rule allows every `exec` and an agent asks the broker to run `sh -c`
- **THEN** the broker refuses it and audits the blocked transform

#### Scenario: Script found in exec.path

- **WHEN** a rule allows every `exec` and an agent names a script in `exec.path` whose first line is `#!/usr/bin/env python3` or `#!/bin/sh`
- **THEN** the broker refuses it and audits the blocked transform

### Requirement: SSH agent

scrim SHALL act as an SSH agent offering keys from configured stores. Agents SHALL be able to sign
with a key but never read it, and policy MAY require approval for each signature. `scrim run`
SHALL point the session's `SSH_AUTH_SOCK` at a socket that holds no key and forwards every request
to the control plane as the session, replacing an inherited agent.

#### Scenario: Git push over SSH with approval

- **WHEN** an agent's SSH client requests a signature with a key whose policy requires approval
- **THEN** the signature is produced only after a human approves, and refused on timeout

#### Scenario: Denied signature fails the push

- **WHEN** a human denies the approval for the signature of a `git push` over SSH
- **THEN** the agent answers SSH_AGENT_FAILURE, the push fails and the server is unchanged

#### Scenario: Session socket

- **WHEN** `scrim run` starts an agent with `run.ssh-agent` on
- **THEN** `SSH_AUTH_SOCK` names a socket in the session directory, readable by the user only, and
  the control plane sees each request as that session

### Requirement: SSH signatures are decided with what they sign

Each signature SHALL be decided by policy as operation `ssh.sign` with the key's catalog entry,
the session, and what the data says: an SSH login's user, an SSHSIG namespace, the key's
fingerprint, and the server's verified host key. Data that is neither a login nor an SSHSIG blob
SHALL be refused.

#### Scenario: Login to a named host

- **WHEN** an OpenSSH client binds to a server whose host key is listed as `git.example.com` in
  `ssh-agent.known-hosts` and asks to sign its login as `git`
- **THEN** rules see `ssh.user == "git"`, `ssh.host_key` and `dest.host == "git.example.com"`

#### Scenario: Login for another session

- **WHEN** the login to sign carries another session identifier than the connection's binding
- **THEN** the signature is refused before policy and the refusal is audited

#### Scenario: Arbitrary data

- **WHEN** a caller asks the agent to sign bytes that are not an SSH login or an SSHSIG blob
- **THEN** the signature is refused

### Requirement: SSH host keys come from verified bindings

The agent SHALL trust a server's host key only from a `session-bind@openssh.com` whose signature
over the session identifier verifies, and only for a login that carries that session identifier.
The host key SHALL get a name only from known_hosts files the operator configures.

#### Scenario: Unbound client

- **WHEN** a client that sends no session binding asks to sign a login
- **THEN** rules see an empty `ssh.host_key` and `dest.host`

### Requirement: SSH agent offers only what policy may allow

The agent SHALL list a key only when policy could allow or ask for a signature with it on that
connection, evaluating with the attributes a list cannot know (user, kind, namespace) unknown, and
SHALL list nothing while break-glass deny-all is on. Every signature SHALL still be decided on its
own.

#### Scenario: Key for another host

- **WHEN** the only rule for a key allows logins to `github.com` and the connection is bound to
  another host
- **THEN** the key is not listed

### Requirement: SSH agent cannot be changed or forwarded

The agent side SHALL NOT add, remove or replace keys, or lock or unlock the agent. A connection
bound with `is_forwarding` SHALL be refused for every list and signature.

#### Scenario: Agent forwarding

- **WHEN** a remote host reaches the agent through `ssh -A`
- **THEN** its binding is refused and so is every request on that connection

### Requirement: SSH signatures are audited

Every signature, allowed, denied or refused before policy, SHALL leave an audit entry with the
key's reference, the rule, the outcome and the parsed login or namespace and fingerprints. No
audit entry, error, log line or API response SHALL contain key material.

#### Scenario: Signature audit

- **WHEN** an agent signs a login as `git` through scrim's agent
- **THEN** the audit log records `ssh.sign` with the user, key and host key fingerprints and the
  rule that decided

### Requirement: Database auth proxies

scrim SHALL offer local PostgreSQL and MySQL endpoints that accept the agent's connection without a
password and authenticate to the real database with the bound credential. A connection to an
unbound database SHALL be refused.

#### Scenario: Agent connects to a database

- **WHEN** an agent connects to the local database endpoint for a configured database
- **THEN** the session is authenticated upstream and the agent never receives the password

### Requirement: Database proxy login and transport

A database proxy SHALL answer the agent's handshake itself and SHALL log in to the server with the
configured user and the password from its reference (SCRAM-SHA-256 or MD5 for PostgreSQL,
caching_sha2_password or mysql_native_password for MySQL). It SHALL require TLS toward the server
and verify the certificate and host name unless the database is configured as
`insecure-plaintext`, and it SHALL never send the password in clear outside TLS.

#### Scenario: Server certificate does not verify

- **WHEN** the server presents a certificate that does not chain to the configured CA or does not
  name the host
- **THEN** the agent's connection is refused with a message naming the database and no login is
  attempted

#### Scenario: Full authentication without TLS

- **WHEN** a MySQL server configured `insecure-plaintext` asks for caching_sha2_password full
  authentication
- **THEN** scrim refuses the login instead of sending the password

### Requirement: Database password from a store reference

A password given as a store reference SHALL be a redact target of the store its scheme names, loaded
and refreshed with that store, and SHALL be read through that store's refresher at each login after
the connection is authorized, so a rotated value is used by the next login. A reference that names
no configured store SHALL stop start-up.

#### Scenario: Password from a store reference

- **WHEN** a database's password is `files://db-password` and the file store holds it
- **THEN** the value is in the redaction set before any login, the proxy logs in with it, and after
  the secret is rotated and the store refreshed the next login uses the new value while the old one
  stays redacted

### Requirement: Database proxy authorization

Every proxy connection SHALL be decided as `database.auth` for the caller the transport
identifies (peer credentials on a Unix socket, the owner of the client socket on a loopback TCP
connection) before scrim logs in, with approvals waited for and the decision audited. A proxy SHALL
be attachable to any listener, so an edge forwarder can hand it connections.

#### Scenario: Connection denied by policy

- **WHEN** no rule allows `database.auth` for the caller
- **THEN** the client receives an error naming the rule and scrim does not connect to the server

### Requirement: The password never reaches the agent through a proxy

A database proxy SHALL check every server message for the database password before relaying it and
SHALL close the session instead of relaying a message that carries it. It SHALL refuse a client's
request to change the session user. Configured database passwords SHALL be in the redaction set.

#### Scenario: Password stored in a table

- **WHEN** an agent selects a row whose text contains the database password
- **THEN** the session is closed with a scrim error and no byte of the password reaches the agent

#### Scenario: MySQL change user

- **WHEN** a client sends COM_CHANGE_USER on a proxied connection
- **THEN** it receives an error and the session stays logged in as the configured user

### Requirement: Read-only database tool

scrim SHALL offer a read-only database tool that turns placeholders inside string literals into
bound parameters carrying real values, rejects writes and multiple statements, enforces row and
time limits, and returns results redacted.

#### Scenario: Query by placeholder

- **WHEN** an agent queries with a placeholder inside a string literal
- **THEN** the database receives the real value as a bound parameter, never as SQL text

#### Scenario: Write attempt

- **WHEN** an agent submits a data-modifying statement to the database tool
- **THEN** the statement is refused and not executed

### Requirement: Database tool statement checks

The database tool SHALL accept one statement whose first keyword is a read (SELECT, WITH, VALUES,
TABLE, SHOW, EXPLAIN, and DESCRIBE for MySQL), SHALL refuse write keywords outside literals and
comments, MySQL executable comments and placeholders outside plain string literals, and SHALL run
the statement in a read-only transaction with a statement timeout.

#### Scenario: Write inside a function

- **WHEN** an agent runs `SELECT f()` where `f` inserts a row
- **THEN** the read-only transaction refuses it and the table is unchanged

### Requirement: Database tool placeholder binding

A placeholder SHALL be bound only when it is the current placeholder of a value scrim holds, its
credential is bound to the database host (display values excepted) and the injection policy allows
it for the caller.

#### Scenario: Placeholder of a credential bound elsewhere

- **WHEN** an agent's query carries the placeholder of a credential not bound to the database host
- **THEN** the query is refused naming the reference and the host, and nothing is sent

### Requirement: Database tool output is redacted

Results and database error messages SHALL pass the redactor and the guard before the agent sees
them; when that fails the output SHALL be withheld.

#### Scenario: Server error quoting a bound value

- **WHEN** the server's error message quotes a bound value (an invalid cast)
- **THEN** the agent receives the error with the placeholder in place of the value

### Requirement: Placeholder credentials for command-line tools

`scrim run` and the Kubernetes injection SHALL provision, per configured tool profile, the
environment variables and generated config files a CLI reads its credentials from (for example
`GH_TOKEN`, an AWS config, a kubeconfig, `.npmrc`, `.netrc`, a container registry auth file). They
SHALL contain placeholders only, and SHALL be removed when the session ends.

#### Scenario: gh with a placeholder token

- **WHEN** an agent started with `scrim run` runs `gh pr list`
- **THEN** `GH_TOKEN` holds a placeholder, the request to `api.github.com` carries the real token
- **AND** no file or environment variable in the agent's session contains the real token

#### Scenario: Generated kubeconfig

- **WHEN** the `kubectl` profile is enabled for a cluster credential
- **THEN** `KUBECONFIG` points at a generated file whose token is a placeholder and whose server
  traffic is injected by scrim

### Requirement: Built-in tool profiles

The system SHALL ship tool profiles for at least git, gh, glab, aws, gcloud, az, kubectl, helm,
terraform and OpenTofu, docker and podman registries, npm, pnpm, pip and twine, cargo, hcloud,
doctl, psql, mysql and ssh, each declaring where the tool reads credentials, which hosts it talks
to and which injection or proxy mode it needs. Profiles SHALL be overridable and extendable in
configuration.

#### Scenario: Custom profile

- **WHEN** configuration adds a profile for an in-house CLI reading `ACME_TOKEN` and calling
  `api.acme.internal`
- **THEN** that CLI works through scrim like a built-in profile

#### Scenario: Override a built-in profile

- **WHEN** configuration sets `tool-profiles.docker.params.username: robot`
- **THEN** the docker profile keeps its built-in variables and files and writes `robot` as the
  registry user name

### Requirement: Tool profile selection

`scrim run` SHALL apply the tool profiles `run.profiles` names, where `auto` (the default) stands for
every profile a resolved catalog credential fills by naming it in its tools list (`gh`, or
`aws.secret-access-key` for a slot other than the first) and `none` applies none, plus the profiles
they require. A profile whose required credential is not filled SHALL NOT be applied, and
`scrim run` SHALL name the missing catalog tools entry.

#### Scenario: Automatic selection

- **WHEN** the catalog maps `github` with `tools: [gh, git]` and nothing else names a profile
- **THEN** `scrim run` applies the gh and git profiles and no other

#### Scenario: Required credential missing

- **WHEN** an entry names `aws` and no entry names `aws.secret-access-key`
- **THEN** the aws profile is not applied and `scrim run` warns that no entry names
  `aws.secret-access-key`

### Requirement: Tool profiles stay within their tool

A tool profile SHALL NOT set or remove a variable `scrim run` owns (proxy, trust, session and
`SCRIM_` variables, `HOME`, `PATH`, `XDG_RUNTIME_DIR`). Two profiles setting one variable to
different values SHALL refuse the session. Profiles SHALL only be applied when the forward proxy
runs, because their placeholders are injected there.

#### Scenario: Profile sets a proxy variable

- **WHEN** a configured profile sets `HTTPS_PROXY`
- **THEN** the configuration is rejected naming the profile and the variable

### Requirement: Catalog entries take their tool profile's binding

A catalog credential that names a tool profile slot and declares no hosts SHALL be bound to the
hosts that slot declares, and its injection locations SHALL default to the slot's. One that declares
no placeholder SHALL get the declared placeholder `SCRIM_<NAME>` (its name upper-cased, other
characters as underscores), unique like any declared placeholder. `scrim catalog show` SHALL mark
the fields derived this way.

#### Scenario: Entry without hosts

- **WHEN** the catalog maps `github: {ref: bao://kv/agents/github#token, tools: [gh]}`
- **THEN** the credential is bound to `api.github.com`, `github.com` and `uploads.github.com`
- **AND** `GH_TOKEN` in the session holds `SCRIM_GITHUB`, which the tool proxy swaps for the token
  toward those hosts only

### Requirement: Testing tool profiles

`scrim profiles test` SHALL run each installed profile's test command with an empty home directory,
the profile applied with sample placeholders, and decoys placed at the tool's fixed credential paths
and in the variables the profile removes. It SHALL fail when the tool prints a decoy or not the
generated placeholder, and SHALL never read or send a real credential.

#### Scenario: Tool ignores its override variable

- **WHEN** a kubectl profile no longer sets `KUBECONFIG` and `~/.kube/config` holds a decoy
- **THEN** `scrim profiles test kubectl` fails, naming the decoy read

### Requirement: Re-signing for signed request protocols

For protocols where the client signs requests with the secret (AWS SigV4 first), the tool proxy
SHALL discard the client's signature made with the placeholder and re-sign the request with the real
credential toward bound endpoints only. A request that cannot be re-signed SHALL be refused.

#### Scenario: aws CLI with placeholder keys

- **WHEN** the agent runs `aws s3 ls` with placeholder access keys
- **THEN** scrim re-signs the request with the real keys and S3 accepts it
- **AND** a request signed for an unbound account or region is refused

#### Scenario: Caller identity against LocalStack

- **WHEN** the agent runs `aws sts get-caller-identity` with placeholder keys through the tool proxy toward a LocalStack endpoint the credentials are bound to
- **THEN** LocalStack sees the real access key id, and the agent sees its placeholder where the response names it

### Requirement: SigV4 requests are signed with the placeholder

An AWS secret access key credential SHALL name its access key id credential and MAY restrict
regions and services. A request whose SigV4 access key id is that credential's placeholder SHALL
use both credentials, with their bindings and injection decisions; its signature SHALL be verified
as sent with the secret's placeholders, refused with `signature_invalid` when none made it and with
`unbound_destination` for a region or service not allowed.

#### Scenario: Signed with another secret

- **WHEN** a request names the access key id placeholder but is signed with a secret that is not a placeholder of the bound secret
- **THEN** it is refused with `signature_invalid` and nothing is sent upstream

#### Scenario: Region not allowed

- **WHEN** a request signed with the placeholder keys names `eu-west-1` and the credential allows only `us-east-1`
- **THEN** it is refused with `unbound_destination` naming the region, and nothing is sent upstream

### Requirement: SigV4 forms and payloads

After substitution the tool proxy SHALL sign the request again with the real access key id and
secret, keeping the client's URI canonicalisation and payload mode, for the `Authorization`
header and presigned query forms, body hashes, `UNSIGNED-PAYLOAD` and a substituted session token.
Signed headers the proxy removes SHALL leave the signed header list.

#### Scenario: Presigned URL

- **WHEN** a presigned URL made with the placeholder keys is fetched through the tool proxy
- **THEN** the upstream receives it with the real access key id and a signature made with the real secret, and the same URL sent directly is refused by the upstream

#### Scenario: Body changed by substitution

- **WHEN** an S3 request with a body hash has a placeholder substituted in its body
- **THEN** `x-amz-content-sha256` and the signature cover the body as sent

### Requirement: Chunk-signed bodies are re-chained

For a chunk-signed body (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`, with or without a signed trailer),
the tool proxy SHALL verify every chunk and trailer signature against the placeholder chain and
replace it with the real chain, buffered or streamed, and SHALL refuse a placeholder inside a
chunk-signed or `aws-chunked` body.

#### Scenario: Chunk-signed upload

- **WHEN** an upload with a chunk-signed body larger than the buffering limit is sent through the tool proxy
- **THEN** every chunk and trailer signature the upstream receives chains from the real seed signature, and a chunk signed with another secret cuts the upload off

### Requirement: Signing credentials are never sent as text

A secret access key with `aws_sigv4` and a client certificate credential SHALL only be used by
the tool proxy, never substituted into a request as text.

#### Scenario: Secret placeholder sent as text

- **WHEN** a request carries the secret access key's placeholder in a header
- **THEN** it is refused with `undeclared_location`

### Requirement: Format-preserving placeholders

A credential MAY be configured to use a placeholder that keeps the real secret's prefix, length and
alphabet, for clients that validate a token's shape before sending it. Format-preserving
placeholders SHALL still be unique, deterministic and recognised by the redactor and the guard
(redaction spec "Format-preserving placeholders"), and the tool proxy SHALL treat them exactly like
any other placeholder of the credential.

#### Scenario: Client that checks the token prefix

- **WHEN** a CLI rejects tokens that do not start with `ghp_`
- **THEN** the format-preserving placeholder starts with `ghp_` and the CLI sends it

#### Scenario: Shaped placeholder toward another host

- **WHEN** a client sends a credential's format-preserving placeholder to a host the credential is not bound to
- **THEN** the request is refused with `unbound_destination`, as for any placeholder

### Requirement: Client certificates toward upstreams

When an upstream authenticates clients with certificates (for example a Kubernetes API server or a
database requiring mTLS), scrim SHALL present the client certificate from the store on the upstream
connection. The private key SHALL never be written to the agent's filesystem.

#### Scenario: kubectl with certificate authentication

- **WHEN** a cluster credential is a client certificate and key stored in a store
- **THEN** kubectl reaches the API server through scrim, which presents the certificate upstream

#### Scenario: Placeholder certificate in a kubeconfig

- **WHEN** kubectl's kubeconfig holds the placeholder certificate and key, the scrim CA and the tool proxy as `proxy-url`, and the cluster's admin certificate is the credential bound to the API server
- **THEN** `kubectl get nodes` succeeds as the admin, and the kubeconfig holds no part of the real key

### Requirement: Placeholder client certificates

The agent's configuration SHALL hold a placeholder certificate: a self-signed certificate over an
Ed25519 key whose seed is `SHA-256("scrim-placeholder-cert-v1" || 0x00 || placeholder)` for one of
the credential's placeholder strings. Only on a tunnel toward a host a client certificate
credential is bound to SHALL the tool proxy ask the agent for a client certificate, never
requiring one.

#### Scenario: Host without a certificate credential

- **WHEN** a client holding a placeholder certificate opens a tunnel to a host no client certificate credential is bound to
- **THEN** the proxy does not ask for a certificate and the request is handled as usual

### Requirement: Client certificate use follows bindings

A request on a connection that presented a credential's placeholder certificate SHALL count as
using that credential: its binding and the injection decision apply, and the real certificate
SHALL be presented upstream on a connection used for that certificate only. Without the
placeholder certificate no client certificate SHALL be presented upstream.

#### Scenario: Another certificate

- **WHEN** the agent presents a certificate that is no credential's placeholder certificate
- **THEN** nothing is presented upstream and the API server sees an anonymous client

#### Scenario: Path outside the binding

- **WHEN** a request on a connection with the placeholder certificate goes to a path the credential is not bound to
- **THEN** it is refused with `unbound_destination` and nothing is sent upstream

### Requirement: Edge forwarder for local sockets

Where scrim runs centrally, an edge component in the agent's pod or host SHALL expose the local
endpoints tools expect (the ssh-agent socket, database ports on localhost, the exec broker) and
forward them to the central instance over an authenticated, encrypted channel. The edge SHALL hold
no secret values: signing keys, database passwords and the secrets of brokered commands stay in the
central instance.

#### Scenario: ssh in a pod with central scrim

- **WHEN** an agent pod runs `git push` over SSH and scrim runs as a central deployment
- **THEN** the edge forwarder provides `SSH_AUTH_SOCK` in the pod and signatures are made by the
  central instance

#### Scenario: Database through a forwarded port

- **WHEN** a client in the pod connects to the forwarded localhost port of a configured database
  with only a placeholder as its password
- **THEN** the central instance decides `database.auth` for the pod's agent, logs in with the
  password from its store and relays the session; the password never reaches the pod

#### Scenario: Exec broker from a pod

- **WHEN** an agent in the pod calls the exec broker through the forwarded agent API socket
- **THEN** the command runs in the central instance with the real value and the pod receives the
  output with the value replaced by its placeholder

### Requirement: Edge channel identifies the pod

The edge channel SHALL be TLS 1.3 to a listener whose certificate chains to the edge CA, verified
against that CA only: never the interception CA and never the system roots. Every connection and
agent API request SHALL carry the pod's projected service account token, read from its file each
time; the central instance SHALL verify it with TokenReview, accept nothing else, and treat the
verified agent as the caller for policy, approvals, grants and audit exactly as on the proxy.

#### Scenario: Signature policy per pod

- **WHEN** a pod's signature request is for a login no rule allows for its service account
- **THEN** the central instance refuses the signature, the push fails and the refusal is audited as
  that pod's agent

#### Scenario: Token refused

- **WHEN** the forwarder presents a token the cluster does not accept, a session token, or the token
  of a service account no rule maps
- **THEN** the central instance refuses the connection, audits the refusal without the token, and
  nothing is forwarded to a key, database or command

#### Scenario: Another certificate

- **WHEN** the edge listener's address answers with a certificate the edge CA did not sign, or one
  for another name
- **THEN** the forwarder does not send the token and refuses the local connection

#### Scenario: Certificate from the interception CA

- **WHEN** the edge listener's address answers with a certificate the interception CA signed
- **THEN** the forwarder does not send the token and refuses the local connection

### Requirement: Edge forwarder fails closed

When the central instance is unreachable, its certificate does not verify, or it refuses or cannot
check the token, the edge forwarder SHALL refuse the local connection or request. Nothing SHALL be
served locally instead.

#### Scenario: Central scrim unreachable

- **WHEN** the central instance cannot be reached
- **THEN** the forwarder closes ssh-agent and database connections and answers agent API requests
  with `unavailable`, and serves them again once it is back without a restart

#### Scenario: TokenReview unreachable

- **WHEN** the central instance cannot reach the cluster to verify the token
- **THEN** it refuses the connection as unavailable instead of serving it unidentified

### Requirement: Environment overrides before file tricks

A tool profile SHALL point the tool at its generated placeholder config through the tool's own
override variable when one exists (for example `AWS_SHARED_CREDENTIALS_FILE`, `KUBECONFIG`,
`DOCKER_CONFIG`, `GH_CONFIG_DIR`, `NPM_CONFIG_USERCONFIG`, `PGPASSFILE`, `TF_CLI_CONFIG_FILE`,
`CLOUDSDK_CONFIG`, `AZURE_CONFIG_DIR`), and SHALL use a filesystem view only for tools without one.

#### Scenario: Tool with an override variable

- **WHEN** the docker profile is enabled
- **THEN** `DOCKER_CONFIG` points at a generated directory whose auth entries are placeholders

#### Scenario: Inherited credential variable

- **WHEN** the caller's environment holds `GITHUB_TOKEN` or `AWS_SECRET_ACCESS_KEY` with a real
  value and the gh or aws profile is applied
- **THEN** the variable is removed from the agent's environment, and the tool reads the placeholder
  from the profile's variable or generated file

### Requirement: Session filesystem view for fixed paths

On Linux, `scrim run` SHALL be able to start the agent in an unprivileged user and mount namespace
where configured credential paths (the applied tool profiles' fixed paths such as
`~/.aws/credentials`, and `run.fs-view-hide` such as `~/.ssh/id_*`), in `$HOME` and in the
password-database home, show placeholder versions or are hidden, and the rest of the home stays as
it is. The real files SHALL not be readable from the session.

#### Scenario: Tool that ignores environment overrides

- **WHEN** a tool reads `~/.aws/credentials` directly from the home directory in the password
  database
- **THEN** inside the session it reads the placeholder version and its requests are injected

#### Scenario: Real file hidden

- **WHEN** the agent runs `cat ~/.ssh/id_ed25519` inside the session
- **THEN** the file is absent or unreadable and the agent is pointed at `SSH_AUTH_SOCK`

### Requirement: Filesystem view integrity

A hidden path SHALL be an empty, unreadable, read-only file or directory. The agent SHALL run with
no capabilities, so it cannot unmount the view. If any part of the view cannot be set up, `scrim
run` SHALL refuse to start the agent (exit 125) rather than start it with a partial view.

#### Scenario: Agent tries to remove the view

- **WHEN** the agent unmounts `~/.aws/credentials`, directly or from a user namespace of its own
- **THEN** the unmount fails and the path still shows the placeholder version

#### Scenario: View cannot be set up

- **WHEN** a mount of the view fails, or the helper that sets it up does not run
- **THEN** `scrim run` exits 125 and the agent is not started

### Requirement: Filesystem view selection

`run.fs-view` SHALL select `auto` (the default: the namespace where the host allows it, the Seatbelt
view on macOS where `sandbox-exec` works, the fallback elsewhere), `namespace` (refuse to start the
agent when the host has no unprivileged user namespaces), `seatbelt` (refuse to start the agent when
`sandbox-exec` does not work), `home` (the fallback) or `off`. A session with no configured path
present SHALL start without a namespace.

#### Scenario: Namespace required on a host without one

- **WHEN** `run.fs-view` is `namespace` and the host forbids unprivileged user namespaces
- **THEN** `scrim run` refuses to start the agent, naming the reason, and `scrim doctor` fails the
  `run-fs-view` check

#### Scenario: Seatbelt required where sandbox-exec does not work

- **WHEN** `run.fs-view` is `seatbelt` and `sandbox-exec` is missing or cannot apply a profile
  (inside another Seatbelt sandbox)
- **THEN** `scrim run` refuses to start the agent, naming the reason, and `scrim doctor` fails the
  `run-fs-view` check

### Requirement: Filesystem view fallback without namespaces

Where neither mount namespaces nor the Seatbelt view are available (macOS without a working
`sandbox-exec`, restricted containers), scrim SHALL fall back to a session home directory that
mirrors the real one except configured credential paths, and SHALL report in status which tools may
still read the real files because they bypass `HOME`. On macOS, `scrim run` SHALL warn that hidden
files stay readable by their absolute paths.

#### Scenario: macOS session without sandbox-exec

- **WHEN** `scrim run` starts an agent on macOS where `sandbox-exec` does not work
- **THEN** `HOME` points at the session directory, `scrim run` prints a warning naming the reason,
  and `scrim status` lists the fallback and its gaps

#### Scenario: macOS session

- **WHEN** `scrim run` starts an agent on macOS where `sandbox-exec` works, with `run.fs-view` left
  at `auto`
- **THEN** the agent runs under the Seatbelt view, and `scrim status` names it with its gaps

### Requirement: Session home mirror

The session home SHALL link every other entry to the real home, so the agent's writes there land in
the real files, and SHALL move the XDG base directory variables that point into the real home along
with `HOME`. `scrim run` SHALL print the fallback and its gaps before the agent starts, and `scrim
doctor` SHALL warn about it with the fix.

#### Scenario: Linux host without user namespaces

- **WHEN** `scrim run` starts an agent on a Linux host whose AppArmor policy forbids unprivileged
  user namespaces, with `run.fs-view` left at `auto`
- **THEN** the agent gets the session home, `scrim status` names the reason, and `scrim run` and
  `scrim doctor` give `sudo <path of scrim> install --apparmor` as the fix

### Requirement: Credential helpers

The system SHALL provide credential helpers for tools that support them (git credential helper,
docker credential helper, AWS `credential_process`, kubectl exec plugin) returning placeholders by
default, or short-lived scoped credentials only where policy allows it and with the grant recorded.
A helper SHALL answer only from what the session's tool profiles generated, SHALL NOT read a store or
the home directory's credential files, and SHALL NOT store a credential a tool hands it.

#### Scenario: git asks its credential helper

- **WHEN** git pushes over HTTPS and calls the scrim credential helper
- **THEN** the helper returns a placeholder and the push succeeds through the tool proxy

#### Scenario: docker login with a typed password

- **WHEN** a client whose registry configuration names the scrim docker credential helper asks it to
  store a credential other than the placeholder it returns
- **THEN** the helper refuses and nothing is stored

#### Scenario: kubectl exec plugin

- **WHEN** the kubectl profile's helper is on and kubectl calls the API server
- **THEN** the exec plugin returns an ExecCredential holding the placeholder, the kubeconfig holds no
  token, and the request is injected toward the bound host

#### Scenario: AWS credential_process

- **WHEN** the aws profile's helper is on
- **THEN** the AWS CLI obtains placeholder keys from scrim's `credential_process` and the generated
  credentials file holds none

#### Scenario: Helper outside a session

- **WHEN** the docker credential helper runs without a session's generated configuration
- **THEN** it knows no credentials and returns none, even if the home directory holds a docker
  configuration with real ones

### Requirement: Tools that print their own credentials

Commands that print stored credentials (for example `aws configure get`, `gh auth token`,
`kubectl config view --raw`, docker credential helpers called directly) SHALL only ever print
placeholders inside a session, and any real value they emit SHALL be redacted from tool output.

#### Scenario: Agent asks gh for its token

- **WHEN** the agent runs `gh auth token`
- **THEN** the output is a placeholder

### Requirement: Secrets in project files

The system SHALL scan the session's working directory for secret values in files such as `.env*`,
`*.tfvars` and application config, register every value under a secret key for redaction whatever
its length or strength, and watch those files for changes. `scrim doctor` SHALL report such values
as a pass. Moving a value into a configured store and replacing it in the file with a reference
SHALL stay optional, and nothing is moved or rewritten without confirmation.

#### Scenario: Unregistered secret in .env

- **WHEN** a project's `.env` contains an API key that no store holds
- **THEN** scrim redacts it from LLM traffic from the start of the session
- **AND** `scrim doctor` reports it as a pass, counting the values and files, with no fix to apply

#### Scenario: Default password in .env

- **WHEN** a project's `.env` holds `POSTGRES_PASSWORD=postgres`
- **THEN** `postgres` is registered for redaction like any other value

#### Scenario: Value written while the agent runs

- **WHEN** the agent or the user adds a secret value to a project file during the session
- **THEN** the rescan registers it and later requests carry its placeholder

#### Scenario: Move only after confirmation

- **WHEN** the user runs `scrim project move` and answers no
- **THEN** the store and the file are unchanged
- **AND** after a yes the value is written to the store and the file holds a `{{scrim:<ref>}}`
  reference in its place

#### Scenario: Placeholder copied into a project file

- **WHEN** a project file holds a placeholder scrim generated
- **THEN** the scan does not take it for a value

### Requirement: Project values in force before the first request

Values found in project files SHALL be in force in the data plane before the agent's first request,
SHALL be redacted from every provider request whatever their length, and SHALL leave the redaction
set when the session ends. Every value a session registers SHALL be watched on egress, and a value
the session sees as a placeholder SHALL be injected only toward the hosts its binding names. If the
values cannot be registered, `scrim run` SHALL NOT start the agent.

#### Scenario: Registration fails

- **WHEN** the values found in project files cannot be added to the redaction set
- **THEN** `scrim run` refuses to start the agent

#### Scenario: Session ends

- **WHEN** the session that registered project values ends or is swept
- **THEN** the values are wiped and the next snapshot no longer holds them

#### Scenario: Short value redacted

- **WHEN** `.env` holds `POSTGRES_PASSWORD=postgres` and the agent prints the file
- **THEN** the provider receives a placeholder in place of `postgres`

### Requirement: User-declared placeholders

Users SHALL be able to declare their own placeholder strings (for example `SCRIM_GITHUB_TOKEN` or
`{{scrim:bao://kv/agents/github#token}}`) and map each to a secret reference and its bound hosts, so
hand-written config files can carry readable placeholders. Declared placeholders SHALL be substituted
on the wire exactly like generated ones and SHALL be unique across the configuration.

#### Scenario: Placeholder written into a config file

- **WHEN** `config/app.yaml` contains `api_key: SCRIM_ACME_KEY` and a tool sends it to the bound host
- **THEN** the request leaves scrim with the real key in place of `SCRIM_ACME_KEY`
- **AND** the tool and the agent behave as if the real key were configured

#### Scenario: Duplicate declaration

- **WHEN** two secrets declare the same placeholder string
- **THEN** configuration validation fails and names both

### Requirement: Substitution in any declared part of the request

For a credential whose configuration allows it, the tool proxy SHALL substitute its placeholder
anywhere in the request (URL, headers, cookies, form, JSON or multipart body), decompressing and
recompressing bodies, recomputing lengths and content digests, and re-signing where the protocol
requires. A body it cannot rewrite safely SHALL be refused, never sent with the placeholder replaced
partially.

#### Scenario: Gzip-compressed JSON body

- **WHEN** a tool uploads a gzip-compressed JSON document containing a placeholder to its bound host
- **THEN** the upstream receives a valid gzip body with the real value and a correct length

#### Scenario: Unsupported body encoding

- **WHEN** the placeholder sits inside a body encoding scrim cannot rewrite
- **THEN** the request is refused with an error naming the encoding

### Requirement: Tool proxy responses are redacted

Every response returned through the tool proxy SHALL be scanned for known values in headers and
bodies, including streamed and compressed bodies, and each value SHALL be replaced with its
placeholder before the agent receives it, so an API that echoes a credential back shows the agent
the same placeholder it sent. A response that cannot be scanned SHALL be withheld.

#### Scenario: API echoes the credential

- **WHEN** an API's error message repeats the Authorization header it received
- **THEN** the agent sees the placeholder in the error, not the real token

#### Scenario: Created resource returns its secret

- **WHEN** a tool creates a webhook whose response includes the signing secret already held in a store
- **THEN** the agent receives the placeholder for that secret

#### Scenario: Echo of a declared placeholder

- **WHEN** an agent sends `SCRIM_ACME_KEY` and the API echoes the injected key back
- **THEN** the agent sees `SCRIM_ACME_KEY`, the placeholder it sent

#### Scenario: Captured token returned again

- **WHEN** a capture rule stored a token and a later response from any host contains the same token
- **THEN** the agent receives its placeholder, even before the next snapshot includes the value

### Requirement: Edge certificate authority

The edge listener's certificate SHALL be issued by an edge CA with its own key pair that issues
nothing else. scrim SHALL either generate it, rotating it with an overlap like the interception CA
and constraining it to the edge listener's names, to server certificates and to no further CA; or
use an operator-supplied edge CA by reference, never rotate it, and check that it can issue a
certificate for the edge listener's names.

#### Scenario: Generated edge CA

- **WHEN** scrim starts with the edge listener on and no edge CA configured
- **THEN** it generates an edge CA in its own directory whose name constraints permit only the
  configured edge names, and a certificate it issues for any other host or address does not verify

#### Scenario: Edge names change

- **WHEN** scrim starts with edge names the generated edge CA is not constrained to
- **THEN** it rotates the edge CA, keeping the previous one in the exported bundle until the overlap
  ends

#### Scenario: Operator edge CA that cannot issue for the names

- **WHEN** the operator-supplied edge CA's name constraints do not permit an edge name
- **THEN** scrim refuses to start and names the setting

### Requirement: Edge CA never shares the interception CA's key

scrim SHALL refuse to start when the edge CA has the interception CA's key or would be kept in the
interception CA's directory.

#### Scenario: Shared key refused

- **WHEN** the configured edge CA has the interception CA's key, or its directory is the
  interception CA's
- **THEN** scrim refuses to start and names the setting

### Requirement: Edge upgrade window

A weakening setting, off by default, SHALL let the edge listener serve a forwarder that does not
announce the edge CA a certificate from the interception CA, so pods started before the edge CA
keep working until they restart. scrim SHALL log a warning while it is on, and a forwarder that
announces the edge CA SHALL always get the edge CA's certificate.

#### Scenario: Upgrade window

- **WHEN** the upgrade-window setting is on and a forwarder from before the edge CA, which trusts
  the interception CA and does not announce the edge CA, connects
- **THEN** it gets a certificate from the interception CA, while a current forwarder still gets the
  edge CA's certificate and refuses the interception CA's

#### Scenario: Window closed

- **WHEN** the setting is off and a forwarder from before the edge CA connects
- **THEN** its handshake fails and it refuses every local connection

### Requirement: Session filesystem view hides scrim's own files

The daemon SHALL report, to a local user that may mint sessions and never to a session, the paths it
reads secrets or key material from: `file:` reference targets, config files, key and state
directories, store files. `scrim run` SHALL hide each one the agent's user can read. A readable one
the view cannot hide (outside `$HOME` in the home mirror, or holding a path the session needs) SHALL
refuse the start unless `run.fs-view-allow-readable-own-files` is set.

#### Scenario: Vaultwarden master password file

- **WHEN** scrim runs as the agent's user with `unlock: file:~/.config/scrim/vw-master` and the
  agent runs `cat` on that file inside a namespace session
- **THEN** the read fails, and the session still reaches the agent API

#### Scenario: System service

- **WHEN** scrim runs as a system service whose files are mode 0600 under its own user
- **THEN** the files are not covered, since the agent's user cannot read them

#### Scenario: Home mirror with a key outside the home

- **WHEN** the view is the home mirror and the agent's user can read a key file of scrim's outside
  `$HOME`
- **THEN** `scrim run` exits 125 naming the file and the weakening setting

#### Scenario: Asked by a session

- **WHEN** a session token asks the daemon for its own paths
- **THEN** the request is refused

### Requirement: Own paths follow the effective configuration

A setting or store field SHALL count as one of scrim's own paths only while the effective
configuration makes scrim read it. The default path of a feature that is off SHALL NOT count.

#### Scenario: Pod without Kubernetes identity

- **WHEN** scrim runs in a pod with `identity.kubernetes.enabled` off and the pod's service account
  token is readable at the default `identity.kubernetes.token-file`
- **THEN** the token is not one of scrim's own paths and `scrim run` starts the agent

#### Scenario: Kubernetes identity on

- **WHEN** `identity.kubernetes.enabled` is on
- **THEN** `identity.kubernetes.token-file` is one of scrim's own paths

### Requirement: AppArmor user namespace restriction diagnosed

After a permission failure of the namespace view or the proxy-only namespace, with
`kernel.apparmor_restrict_unprivileged_userns` at 1, scrim SHALL decide from its own AppArmor label
and the scrim profiles in `/etc/apparmor.d` whether the restriction is the cause, and SHALL name it
with the one-time fix for the binary that ran, `sudo <path> install --apparmor`. Disabling the
restriction SHALL be only the alternative; other failures SHALL NOT be blamed on AppArmor.

#### Scenario: Ubuntu without a profile

- **WHEN** `scrim run` with `run.fs-view: namespace` starts on Ubuntu 24.04 with the restriction on and no profile for the scrim binary
- **THEN** it exits 125 naming the restriction, the binary's path and `sudo <path> install --apparmor`

#### Scenario: Moved binary

- **WHEN** a scrim profile exists for `/home/bob/.local/bin/scrim` and a copy at another path probes
- **THEN** the cause names the copy's path and the path the existing profile covers, and the fix names the copy

#### Scenario: Profile written but not loaded

- **WHEN** scrim's profile for the binary is in `/etc/apparmor.d` but not loaded
- **THEN** the cause says so and the fix is `sudo apparmor_parser -r` with the profile's file

#### Scenario: Not the restriction

- **WHEN** the probe fails for another reason, or the restriction is off
- **THEN** no AppArmor cause or fix is reported

### Requirement: AppArmor fix shown where the view is reported

`scrim run` SHALL print the AppArmor fix with the fallback warning or the refusal, `scrim status`
SHALL show it with the filesystem view and the agent network, and `scrim doctor` SHALL give it as
the fix of `run-fs-view` and `run-network`.

#### Scenario: Doctor on Ubuntu

- **WHEN** `scrim doctor` runs on Ubuntu 24.04 with the restriction on and no profile for the binary
- **THEN** `run-fs-view` warns with `sudo <path> install --apparmor` as the fix

### Requirement: Session ssh-agent serves the user's own keys

`scrim run` SHALL serve the user's own ssh keys through the session's ssh-agent: each private key
file the session filesystem view hides under a home's `.ssh`, and each key in the ssh-agent that
`SSH_AUTH_SOCK` named when the session started. The launcher SHALL sign outside the session, only
after the control plane allowed the signature as `ssh.sign` with `ssh.source == "user"`, and no key
material SHALL enter the session or reach the control plane.

#### Scenario: Push with a hidden key

- **WHEN** the namespace view hides `~/.ssh/id_ed25519`, its `.pub` is visible, and the agent runs
  `git push` over SSH with `IdentityFile ~/.ssh/id_ed25519` and `IdentitiesOnly yes`
- **THEN** `cat ~/.ssh/id_ed25519` in the session shows only the key's public half, the push
  succeeds, and the audit log has an allowed `ssh.sign` for that key's fingerprint and the session

#### Scenario: SSH commit signing

- **WHEN** the agent runs `git commit -S` with `gpg.format ssh` and `user.signingkey` naming the
  hidden key file or `key::<public key>`
- **THEN** the commit is signed through scrim's agent and `git verify-commit` accepts it

### Requirement: A served key file shows its public half

Where the session filesystem view can replace a file, each hidden private key file whose key the
session ssh-agent serves SHALL be shown read-only as one authorized_keys line built from the parsed
public key, with no private key material. Every other hidden file SHALL stay hidden.

#### Scenario: ssh -i names a hidden key without a .pub

- **WHEN** the namespace view hides `~/.ssh/id_work`, which has no `.pub` beside it, scrim's agent
  serves six other hidden keys too, and the agent runs `ssh -i ~/.ssh/id_work host true` against a
  server allowing six authentication attempts
- **THEN** ssh offers the agent's `id_work` key first and logs in, and reading `~/.ssh/id_work` in
  the session gives its public key line, which cannot be written

#### Scenario: A view that cannot replace a file

- **WHEN** the session runs in the macOS Seatbelt view, which can deny a file but not replace it
- **THEN** every hidden key file stays hidden there

#### Scenario: A hidden file scrim cannot serve

- **WHEN** a hidden file under `~/.ssh` looks like a private key but does not parse, or is a legacy
  encrypted PEM key without a readable `.pub`
- **THEN** it stays hidden (reading it fails in the session) and `scrim run` names it at start

### Requirement: Encrypted user keys go through the user's agent

An encrypted key file SHALL be used only through the user's own agent, and `scrim run` SHALL name
each encrypted key that agent does not hold.

#### Scenario: Encrypted key not in the user's agent

- **WHEN** a hidden key file is encrypted and the user's own agent does not hold it
- **THEN** `scrim run` names the key at start and the session's agent does not offer it

### Requirement: User key signatures are decided and audited

Only a `scrim run` session SHALL get decisions about user keys. Each decision SHALL go through the
policy gate and be audited with the key's fingerprint and the session, never the data signed.

#### Scenario: Denied by a rule

- **WHEN** a deny rule matches a signature with the user's key
- **THEN** nothing is signed and ssh fails with `Permission denied (publickey)`

#### Scenario: Asked by another caller

- **WHEN** a caller that is not a `scrim run` session asks about user keys
- **THEN** the request is refused

### Requirement: The user's own ssh keys work out of the box

The system SHALL ship a built-in rule, `builtin.user-ssh-keys`, allowing
`op == "ssh.sign" && ssh.source == "user"` for a `scrim run` session, after the configured rules,
so deny and ask rules still win. `policy.builtin.user-ssh-keys` SHALL select allow (default), ask
or off.

#### Scenario: Default configuration

- **WHEN** no rule names `ssh.sign` and a session signs a login with the user's own key
- **THEN** the signature is allowed by `builtin.user-ssh-keys`, for any host

#### Scenario: Switched off

- **WHEN** `policy.builtin.user-ssh-keys` is `off` and `policy.default` is `deny`
- **THEN** the session's agent offers none of the user's keys

### Requirement: Project file overlay

With `run.project-overlay` on (the default) and the namespace view, `scrim run` SHALL show the agent
each project file in which the scan found a value as a read-only copy, identical to the file as
scanned except that each value is replaced by a placeholder that resolves for it. The real file SHALL
NOT be readable from the session. If a copy cannot be written before the start, `scrim run` SHALL
refuse to start the agent.

#### Scenario: Agent reads .env

- **WHEN** the agent runs `cat .env` on a file holding `export OPENAI_API_KEY=<value>`, a comment and
  `DATABASE_URL=postgres://app:<password>@db:5432/app`
- **THEN** it reads the same lines with placeholders in place of the key and of the password only,
  the URL still parses, and no value appears

#### Scenario: Agent edits an overlaid file

- **WHEN** the agent writes to an overlaid file
- **THEN** the write fails with a read-only file system error and the real file is unchanged

### Requirement: Overlay placeholder form

The placeholder in a copy SHALL be the catalog's declared placeholder, else the format-preserving
one, else the bracket form, the first that the value's place in the file holds unchanged; inside a
URL it SHALL be URL-safe or the bracket form percent-encoded.

#### Scenario: Short value in a URL

- **WHEN** a DSN's password has no format-preserving placeholder
- **THEN** the copy holds the bracket placeholder percent-encoded and the DSN still parses

### Requirement: Overlay follows the files

Rescans SHALL rewrite a copy whose file changed, in place, and a file that holds values for the
first time SHALL be overlaid and named on `scrim run`'s output. Without the namespace view the files
SHALL stay as they are and `scrim run` SHALL say they are not hidden.

#### Scenario: Value added outside the session

- **WHEN** the user adds a value to an overlaid file outside the session
- **THEN** after the next rescan the agent reads the new line with a placeholder

#### Scenario: Agent writes a new file with a value

- **WHEN** the agent creates `.env.local` holding a secret value during the session
- **THEN** after the rescan the file is shown with a placeholder, read-only, and `scrim run` prints a
  line naming it

#### Scenario: Host without the namespace view

- **WHEN** `scrim run` starts on macOS
- **THEN** the files are not overlaid, their values are redacted, and `scrim run` prints that project
  files are not hidden and why

### Requirement: Project values are injected toward their bound hosts

A project value's binding SHALL be, in order: the catalog entry whose reference is
`project://<file>#<key>` or `project://<file>`; the catalog credential bound to hosts whose current
value is the same; the hosts `scrim run` inferred from the project as `scrim catalog suggest` does;
or none, and then it SHALL be injected nowhere and a request carrying its placeholder refused. A
catalog entry for one key SHALL NOT bind other keys of the same file.

#### Scenario: Program sends the placeholder to its bound host

- **WHEN** a program in the session reads `ACME_API_KEY` from the overlaid `.env`, whose
  `ACME_API_URL` names `api.acme.test`, and sends it in a header to `api.acme.test`
- **THEN** `api.acme.test` receives the real value

#### Scenario: Placeholder sent elsewhere

- **WHEN** the same placeholder is sent to another host, or the placeholder of an unbound value is
  sent anywhere
- **THEN** the request is refused and nothing reaches the host

#### Scenario: Catalog entry for the place

- **WHEN** the catalog has `stripe: {ref: project://.env#STRIPE_SECRET_KEY, hosts: [api.stripe.com], placeholder: SCRIM_STRIPE_KEY}`
- **THEN** the copy shows `SCRIM_STRIPE_KEY` for that key, it is injected toward `api.stripe.com`,
  and the file's other keys keep their own bindings

### Requirement: Only scrim run registers project values

The daemon SHALL accept a session's project values, their host hints, and answer with their
placeholders and bindings, only from the session's root process (the `scrim run` that minted it, by
PID and start time), and SHALL refuse and audit the call from any other process holding the session
token, the agent and its children included.

#### Scenario: Agent registers a guess

- **WHEN** the agent uses the session token from its environment to register a value
- **THEN** the call is refused with `forbidden`, nothing is registered, and the session's set is
  unchanged

### Requirement: Overlay listed before the start

`scrim run` SHALL print, before the agent starts, each overlaid file and key with its bound hosts
and where the binding came from, or "unbound", never a value.

#### Scenario: Listing before the start

- **WHEN** `scrim run` starts an agent in a project with overlaid files
- **THEN** it prints each file and key with its hosts and where they came from, or "unbound"

### Requirement: Home-wide hide patterns

`run.fs-view-hide` SHALL accept `**` path segments matching any number of directories, matching
regular files only. The default SHALL hide `**/.env`, `**/.env.*` and `**/*.env` except files ending
in the example suffixes the project scan skips. Project files the scan read SHALL NOT be hidden by
these patterns, and a file created after the session started SHALL NOT be hidden.

#### Scenario: Another project's .env

- **WHEN** the agent runs in `~/code/a` and runs `cat ~/code/b/.env` with the default configuration
- **THEN** the read fails, and `~/code/b/.env.example` stays readable

#### Scenario: Virtual environment named .env

- **WHEN** a directory `~/code/py/.env` holds a Python virtual environment
- **THEN** it is not hidden

### Requirement: Home-wide hide walk is bounded

`**` patterns SHALL be matched against one breadth-first walk of the home directory that does not
follow symbolic links, skips dependency, build, cache and tool directories, and stops at 8 levels,
200,000 entries, 2,000 matches or 3 seconds; `scrim run` SHALL then say how many levels were walked
completely and that files beyond the bound are not hidden.

#### Scenario: Large home directory

- **WHEN** the walk reaches its time bound
- **THEN** the session starts and `scrim run` prints that the walk stopped early

#### Scenario: Large tool directory before the projects

- **WHEN** a directory sorting before `~/code` holds more entries than the bound, deep below home
- **THEN** `~/code/b/.env` is still hidden, because shallower levels are walked first

### Requirement: Covered paths replaced outside the session

In the namespace view, a path the view covers that is replaced, removed and created again outside
the session SHALL be covered again within a second by a keeper process in the session's namespaces
that only `scrim run` can instruct. If the keeper cannot cover it, `scrim run` SHALL stop the agent.

#### Scenario: Editor saves .env outside the session

- **WHEN** the user's editor writes a new `.env` and renames it over the overlaid one
- **THEN** within a second the agent reads the copy again, with a placeholder for the new value

#### Scenario: Keeper killed

- **WHEN** the keeper is gone and a covered path is replaced outside the session
- **THEN** `scrim run` prints a warning and stops the agent

### Requirement: Extra project files

`run.project-files` SHALL add project-relative patterns, `**` matching any number of directories,
to the files the scan reads and the overlay covers. An entry prefixed `all-keys:` SHALL make every
value in matching files secret, except empty values, references, placeholders, booleans and
punctuation.

#### Scenario: Value under a plain name

- **WHEN** `run.project-files` holds `all-keys:**/.envrc` and `deploy/.envrc` holds `export STRIPE=<value>`
- **THEN** the agent reads `deploy/.envrc` with a placeholder for that value

### Requirement: Secret values of any length are redacted

A value under a secret key in a project file SHALL be registered for redaction and shown in the
overlay with its placeholder however short it is. The scan SHALL skip only what is not a secret
value: empty values, references and placeholders, booleans, sops ciphertext, one repeated
character, punctuation, paths and template text (`placeholder`, `your-token`). Weak or default
passwords, including `changeme`, `password` and `secret`, SHALL NOT be skipped.

#### Scenario: Short password

- **WHEN** a `.env` holds `DB_PASSWORD=hunter2`
- **THEN** the value is registered for redaction
- **AND** the agent reads `DB_PASSWORD=` followed by its placeholder

### Requirement: Values the data plane does not redact are named

When the data plane reports a registered project value as not redacted (an older data plane refuses
values shorter than 4 bytes), `scrim run` SHALL still start the agent, SHALL warn naming each such
value's file, line and key but never its value, and the overlay SHALL show that value as asterisks.

#### Scenario: Value the data plane does not redact

- **WHEN** a `.env` holds `PIN_SECRET=q7z` and the data plane reports that value as not redacted
- **THEN** `scrim run` warns that `.env:1 PIN_SECRET` is NOT redacted
- **AND** the agent reads `PIN_SECRET=***`

### Requirement: Dotenv files are read in full

The scan SHALL read `.env`, `.env.*`, `*.env` and `.envrc` files as dotenv: quoted values spanning
lines, `export`, spaces around `=`, `KEY: value`, CRLF, a byte order mark, comments and repeated keys,
taking wherever parsers disagree the reading that leaves no part of a value in the copy.

#### Scenario: PEM key across lines

- **WHEN** a `.env` holds a double-quoted private key over several lines and the same key twice
- **THEN** the copy holds one placeholder in its place, every occurrence is replaced, and no line of
  the key is left

### Requirement: Files the scan cannot parse are hidden

A project file the scan cannot read with confidence (a dotenv line that is not `KEY=VALUE`, an
unclosed quote, a multi-line quoted value the parsers read differently, a secret key whose value is
a YAML block) SHALL be hidden from the session, not overlaid, and named by `scrim run`.

#### Scenario: Unclosed quote

- **WHEN** a `.env.local` holds a quoted value that never closes
- **THEN** reading it in the session fails and `scrim run` names the file and the reason

### Requirement: Working directory and its parents are checked

`scrim run` SHALL check the working directory and every directory above it up to `/` directly, and
hide each dotenv file and each file matching a hide pattern there, whatever the bounds of the home
walk. Outside `$HOME` the home mirror SHALL list such files as not covered.

#### Scenario: Parent .env with a bounded walk

- **WHEN** the home walk stops at its bound and the agent runs in `~/code/app`
- **THEN** `~/code/.env` and `~/.env` are still unreadable in the namespace view

### Requirement: Hide patterns at absolute paths

`run.fs-view-hide` SHALL accept absolute patterns. A `**` one SHALL be walked from the directories
before its first wildcard, with the home walk's bounds, and SHALL be refused when that leaves only
`/`.

#### Scenario: Whole filesystem

- **WHEN** `run.fs-view-hide` holds `/**/.env`
- **THEN** the configuration is refused with an error saying it would walk the whole filesystem

#### Scenario: Server directory

- **WHEN** `run.fs-view-hide` holds `/srv/**/.env` and `/srv/app/.env` exists
- **THEN** it is unreadable in the namespace view

### Requirement: Protections reported before the start

`scrim run` SHALL print before the agent starts which protections are active and which are not:
project files overlaid or not, the filesystem view, and the network. With the overlay active and the
network open, it SHALL say that services outside the session can read the real files and that
`run.network: proxy-only` closes this.

#### Scenario: Overlay with the open network

- **WHEN** `scrim run` starts an agent with overlaid files and `run.network` at its default
- **THEN** it prints that commands can read the real files through outside services and that
  `run.network: proxy-only` closes this

### Requirement: sops ciphertext is not a secret

The scan SHALL skip a value of the exact sops ciphertext form `ENC[<cipher>,data:,iv:,tag:,type:]`
and the metadata sops writes into a file, so such values are neither redacted, overlaid nor offered
to `scrim project move`. A value that only resembles that form SHALL still be found.

#### Scenario: sops-encrypted .env

- **WHEN** every value of a `.env` is sops ciphertext and it holds sops's `sops_*` metadata
- **THEN** the scan finds nothing in it and it is not overlaid

#### Scenario: Lookalike

- **WHEN** a `.env` holds `API_TOKEN=ENC[<plain text>]` that is not sops ciphertext
- **THEN** the value is found

### Requirement: Secrets in the environment

With `run.environment-placeholders` on (the default), `scrim run` SHALL register the value of each
inherited variable whose name says it holds a secret and whose value the project scan would register
under such a key, bind it as a project value with the host inferred from its name as a hint, and give
the agent the placeholder scrim returns in place of the value. Every registration of the session's
values SHALL include them. If they cannot be registered, `scrim run` SHALL NOT start the agent.

#### Scenario: GITHUB_TOKEN exported in the shell

- **WHEN** the user's shell exports `GITHUB_TOKEN` and runs `scrim run`
- **THEN** the agent's `GITHUB_TOKEN` holds a placeholder, the value is redacted from the session's
  requests and injected toward `api.github.com`, and `scrim run` prints `GITHUB_TOKEN` with that host

#### Scenario: Rescan keeps environment values

- **WHEN** a project file changes while the agent runs and its values are registered again
- **THEN** the new registration still holds the environment values

#### Scenario: Not a project

- **WHEN** `scrim run` starts in the home directory, which is not scanned
- **THEN** the environment values are still registered and replaced

#### Scenario: Registration of environment values fails

- **WHEN** the environment values cannot be added to the redaction set
- **THEN** `scrim run` refuses to start the agent and names `run.environment-placeholders`

#### Scenario: Turned off

- **WHEN** `run.environment-placeholders` is false
- **THEN** inherited variables reach the agent unchanged and nothing is registered for them

### Requirement: Environment variables left as they are

`scrim run` SHALL leave the variables it sets or removes itself, `SCRIM_*` variables and the provider
key variables an agent sends its own key in as they are. It SHALL list each replaced variable with
its hosts or "unbound" before the agent starts, and SHALL never print or log a value.

#### Scenario: Agent's own LLM key unchanged

- **WHEN** the environment holds `ANTHROPIC_API_KEY` and scrim holds no `anthropic-api-key`
  credential
- **THEN** the agent gets `ANTHROPIC_API_KEY` unchanged and keeps working with its own key

#### Scenario: Short or non-secret values

- **WHEN** a variable named like a secret holds fewer than 8 characters, a path or a boolean
- **THEN** it reaches the agent unchanged and is not registered

### Requirement: Every file reference in the configuration is one of scrim's own files

The files scrim reports as its own, and `scrim run` hides from sessions, SHALL include the target of
every `file:` reference anywhere in the configuration: secret settings and secret fields, entries of
map and list settings, and any field of a collection instance, nested values included (an MCP
server's `env` or `args` item `{secret: file:...}`). The path SHALL be expanded as when scrim
resolves the reference.

#### Scenario: MCP server secret file

- **WHEN** `mcp.servers.local.env.TOKEN` is `{secret: "file:${HOME}/.config/mcp/token"}` and a
  session runs under the namespace view
- **THEN** the session cannot read that file, and the daemon still can

#### Scenario: Per-agent store credential file

- **WHEN** `identity.store-credentials` maps `bao/agent-a` to `file:/srv/creds/a`
- **THEN** `/srv/creds/a` is listed among scrim's own files

### Requirement: Exec broker scripts with a checked interpreter

A script SHALL run only from an allow-list entry whose `interpreter` names the same file as the
script's first line, never with a shell or a program that runs or prints others. The broker SHALL
refuse a first line that uses `env` with options, assignments, a path or several words, names a
relative path, a missing interpreter or another script, and a script or interpreter that a user
other than root or scrim's own could replace.

#### Scenario: Allow-listed script

- **WHEN** an entry's `path` is a script starting with `#!/usr/bin/env python3` and its `interpreter` is `/usr/bin/python3`
- **THEN** the broker runs `/usr/bin/python3` with the script and the agent's arguments

#### Scenario: Script names another interpreter

- **WHEN** an entry's `path` is a script whose first line names another interpreter than the entry's `interpreter`, or the entry has none
- **THEN** the broker refuses it and runs nothing

#### Scenario: env with options

- **WHEN** an allow-listed script starts with `#!/usr/bin/env -S`, `-i` or an assignment
- **THEN** the broker refuses it and runs nothing

#### Scenario: Script others can replace

- **WHEN** an allow-listed script, or a directory above it, is writable by other users
- **THEN** the broker refuses it and runs nothing

### Requirement: Exec broker read-only directories

An allow-list entry MAY name directories the command can read but not write (`read-only-dirs`). On
Linux the broker SHALL start such a command in a mount namespace of its own in which each directory
the broker resolved, with every mount below it, is read-only and cannot be made writable again by
the command or a namespace it creates.

#### Scenario: Command writes in a read-only directory

- **WHEN** a command whose entry lists its working directory in `read-only-dirs` writes a file there or remounts it
- **THEN** the write fails with a read-only file system error and the remount is refused, while reads succeed

#### Scenario: Directory swapped after the check

- **WHEN** the path of a read-only directory names another directory by the time the namespace is set up
- **THEN** the command does not run

### Requirement: Exec broker read-only directories fail closed

The broker SHALL not run a command with `read-only-dirs` when the mount namespace cannot be set up,
and configuration validation SHALL refuse the field on platforms without mount namespaces.

#### Scenario: Namespace unavailable

- **WHEN** a command has `read-only-dirs` and the mount namespace cannot be set up
- **THEN** the command does not run

#### Scenario: Other platforms

- **WHEN** `read-only-dirs` is set on macOS
- **THEN** configuration validation fails naming the field

### Requirement: Seatbelt view on macOS

On macOS, `scrim run` SHALL be able to start the agent under `sandbox-exec` with a generated
Seatbelt profile that allows everything except reading or writing the hidden set (the
`run.fs-view-hide` patterns, the tool profiles' fixed paths, scrim's own files, the admin socket and
the daemon info file) and connecting to the admin socket. The profile SHALL hold for every process
the agent starts.

#### Scenario: Hidden file by its absolute path

- **WHEN** an agent in a Seatbelt session runs `cat` on `~/.ssh/id_ed25519` by its absolute path,
  directly, through a child of a child, by its path under `/System/Volumes/Data` or in upper case
- **THEN** every read fails, and the agent API still answers the session

#### Scenario: Admin socket

- **WHEN** a process in the session connects to scrim's admin socket or reads the daemon info file
- **THEN** the connection and the read fail

#### Scenario: Replaced path

- **WHEN** a tool profile replaces `~/.aws/credentials` with a generated file
- **THEN** the real file is hidden, and the aws CLI reads the generated file through the variable
  the profile sets

### Requirement: Seatbelt rules match every path to a hidden file

The Seatbelt profile SHALL deny each hidden path by the path given, its resolved real path and its
path under `/System/Volumes/Data`, in either letter case, and SHALL keep the directories above it
from being renamed or removed. It SHALL translate each `run.fs-view-hide` pattern exactly: `**`
matches any number of directories, and a `!` pattern uncovers only exact matches of earlier patterns.
A pattern it cannot translate exactly SHALL refuse the start.

#### Scenario: Patterns with ** and !

- **WHEN** `run.fs-view-hide` holds `**/.env` and `!.ssh/id_*.pub` besides `.ssh/id_*`
- **THEN** a `.env` file in a project below the home directory cannot be read, a directory named
  `.env` can, and `~/.ssh/id_ed25519.pub` stays readable

#### Scenario: Untranslatable pattern

- **WHEN** `run.fs-view-hide` holds a pattern the translation cannot express exactly, such as the
  character class `[a-Z]`
- **THEN** `scrim run` exits 125 naming the pattern, and the agent is not started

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

### Requirement: Any-host binding

A binding's host pattern `*` SHALL match every host on the scheme's default port, and `*:*` every
host on any port. Such a binding SHALL be accepted by configuration validation and by the data
plane, and its credential SHALL be injected toward any destination the rest of the binding
(methods, paths, policy) allows.

#### Scenario: Value bound to every host

- **WHEN** a catalog entry binds `project://.env` with `hosts: ["*"]` and the agent sends the
  placeholder of one of its values to `https://bin.example.test`
- **THEN** the upstream receives the real value

#### Scenario: Pattern forms

- **WHEN** a binding names `*.*` or `**`
- **THEN** configuration validation refuses it as not a host name

### Requirement: Real values in the session

With `run.project-overlay` and `run.environment-placeholders` off (the defaults), `scrim run` SHALL
let programs in the session read the real project files and SHALL pass the real values of
inherited secret-looking variables, while still registering every such value for redaction before
the agent starts. Store and catalog credentials SHALL keep reaching the session as placeholders,
injected toward their bound hosts.

#### Scenario: Program reads .env

- **WHEN** a program in the session reads `DATABASE_PASSWORD` from the project's `.env` and logs in
  to a database with it
- **THEN** it reads the real value and the login succeeds
- **AND** a provider request that carries the program's output holds a placeholder in place of the
  value

#### Scenario: Inherited variable

- **WHEN** the user's shell exports `HCLOUD_TOKEN` and runs `scrim run`
- **THEN** a program in the session sees the real token in `HCLOUD_TOKEN`
- **AND** the token is redacted from provider requests

#### Scenario: Catalog credential keeps its placeholder

- **WHEN** a catalog entry binds `bao://kv/agents/github#token` to `api.github.com` and declares
  `SCRIM_GITHUB_TOKEN`
- **THEN** the session sees `SCRIM_GITHUB_TOKEN` and the value is injected toward `api.github.com`
  only, as before

### Requirement: Placeholder view as the stricter mode

With `run.project-overlay` on, `scrim run` SHALL show project files with placeholders, read-only,
as the `project-overlay` change specifies, and with `run.environment-placeholders` on it SHALL give
inherited secret-looking variables placeholders.

#### Scenario: Overlay turned on

- **WHEN** a user sets `run.project-overlay: true` and the agent runs `cat .env`
- **THEN** it reads placeholders and the file is read-only, as in 2.2.0

### Requirement: Session values are watched on egress

The tool proxy SHALL scan every request it would send upstream (path, query, header values,
decoded `Authorization: Basic` credentials and the decoded body) for each watched value, in the
forms the data plane guard reads (raw, JSON and URL escaping, base64, hex, configured transforms).
A body that cannot be decoded SHALL be scanned as sent. If the scan fails, the request SHALL be
refused.

#### Scenario: Value in a JSON body

- **WHEN** a program in the session sends `{"q": "<value>"}` to a host the value is not allowed
  toward
- **THEN** the value is found and the request is decided as an egress of that value

#### Scenario: Value base64-encoded in a header

- **WHEN** a program sends the value base64-encoded in a custom header
- **THEN** the value is found

#### Scenario: Dictionary word not watched

- **WHEN** `.env` holds `POSTGRES_PASSWORD=postgres` and a program fetches
  `https://registry.npmjs.org/postgres`
- **THEN** the request is not held

### Requirement: Which session values are watched

A value SHALL be watched on egress when a `scrim run` session registered it (a project value or an
inherited environment value), its length is at least 8 bytes, and it is not made of ASCII letters only and shorter than 12 bytes.

#### Scenario: Personal number

- **WHEN** `.env` holds a 10-digit personal number under `EGN`
- **THEN** it is watched

#### Scenario: Catalog credential

- **WHEN** a store credential is bound in the catalog and the session holds its placeholder only
- **THEN** it is not watched; the injection rules bind it

### Requirement: Session values toward allowed hosts

A watched value found in a request toward a host its binding names (a catalog entry for its place,
a catalog credential with the same value, or the host `scrim run` inferred) SHALL pass in any
location of the request without an ask.

#### Scenario: Inferred host

- **WHEN** `.env` holds `ACME_API_KEY` and `ACME_API_URL=https://api.acme.test` and a program sends
  the key in a JSON body to `api.acme.test`
- **THEN** the request is sent unchanged with the value

### Requirement: Session values toward other hosts are decided

A watched value found in a request toward a host its binding does not name SHALL be decided as the
operation `egress` (policy-approvals, "Egress decisions"). The request SHALL be held until the
decision and SHALL be refused with `403` and code `egress_denied`, naming the reference and the
host and never the value, when the decision is not allow. A value found in a streamed body over the
buffering limit toward such a host SHALL cut the request off without an ask.

#### Scenario: Paste to a new host, denied

- **WHEN** a program in the session posts the value to `paste.example` and the user denies the ask
- **THEN** `paste.example` receives nothing and the program gets `403 egress_denied`

#### Scenario: Paste to a new host, allowed always

- **WHEN** the user answers the same ask with "Always"
- **THEN** the request is sent, and later requests with that value to `paste.example`, in this and
  later sessions of the same agent identity, are sent without asking

#### Scenario: Large upload

- **WHEN** a program streams a 100 MiB body holding the value to a host not allowed
- **THEN** the request is cut off and audited as refused

### Requirement: ssh reads the system configuration in a session

With the namespace view, `scrim run` SHALL show the system ssh client configuration
(`/etc/ssh/ssh_config` and the files in `/etc/ssh/ssh_config.d`) as read-only copies owned by the
session's user, so that OpenSSH's ownership check of included configuration files passes inside the
session's user namespace.

#### Scenario: systemd's ssh drop-in on OpenSSH 10

- **WHEN** `/etc/ssh/ssh_config.d` holds a root-owned file and a session runs `ssh` or `git` over ssh
- **THEN** ssh reads its configuration and connects instead of failing with "Bad owner or
  permissions"

### Requirement: Sessions read scrim's config files read-only

With the namespace view, `scrim run` SHALL show each of scrim's config files whose secret fields
hold no literal as a read-only copy of its content, mounted over the file, and SHALL hide a config
file with a literal secret. A process in the session SHALL NOT be able to write a config file.

#### Scenario: Repository that tracks the scrim config

- **WHEN** a repository tracks the config file scrim was started with, the file holds only
  references, and a session runs `git status` and `git stash`
- **THEN** git does not report the config file as modified and the stash succeeds

#### Scenario: Agent edits its policy

- **WHEN** a process in the session writes the config file
- **THEN** the write fails and the file outside the session is unchanged

#### Scenario: Literal secret in the config

- **WHEN** a secret field in the config file holds a literal
- **THEN** the session cannot read the file

### Requirement: Direnv files are project files

The project scan SHALL read `.envrc` and `*.envrc` files: `export KEY=VALUE` and `KEY=VALUE` lines
as in a dotenv file, and in every other line, a direnv command, each `NAME=VALUE` word. A command
line SHALL NOT make the file unparsed; a quote that does not close on its line SHALL. The session
SHALL read the real file.

#### Scenario: Tracked .envrc with commands

- **WHEN** a repository tracks an `.envrc` holding `use flake` and `export DEPLOY_TOKEN=<value>`
- **THEN** the value is registered for redaction before the agent starts
- **AND** inside the session `cat .envrc` prints the real file and `git status --porcelain` prints
  nothing

#### Scenario: Assignment in a command line

- **WHEN** an `.envrc` line reads `env SERVICE_TOKEN='<value>' make dev`
- **THEN** the value is registered for redaction

### Requirement: Files git tracks unchanged stay as they are

A file that git tracks unchanged against `HEAD` in the working directory's repository, or in one of
its worktrees, SHALL NOT be hidden by the session filesystem view (by a hide pattern, the check of
the working directory's ancestors or because the scan could not parse it) and SHALL NOT be
overlaid, also with `run.project-overlay` on. `scrim run` SHALL list such files before the agent
starts. A file tracked with changes against `HEAD`, or untracked, SHALL be hidden or overlaid as
before.

#### Scenario: Commit from the session

- **WHEN** a repository tracks `compose.yml` holding `POSTGRES_PASSWORD: postgres` and the agent
  edits it and runs `git add -A && git commit`
- **THEN** the commit holds the real file with the edit, not placeholders
- **AND** `git stash`, `git stash pop` and `git checkout` work in the session

#### Scenario: Overlay on

- **WHEN** `run.project-overlay` is on and the same file is tracked unchanged
- **THEN** the session reads and writes the real file, its values are redacted, and `scrim run`
  says it is tracked by git and unchanged

#### Scenario: Tracked file with local changes

- **WHEN** a tracked `.env.prod` differs from `HEAD` when the session starts
- **THEN** it is hidden as any other `.env` file

### Requirement: Symbolic links to project files

The project scan SHALL read a project file that is a symbolic link to a regular file inside the
working directory, naming its values after the link, and SHALL NOT read one leading outside it. The
hide walk and the check of the working directory's ancestors SHALL hide a symbolic link that
matches by the file it leads to; a link to a directory SHALL NOT be followed.

#### Scenario: Linked .env inside the project

- **WHEN** `.env` links to `env/dev.vars` in the same project
- **THEN** its values are registered for redaction and the session reads the real file

#### Scenario: Linked .env outside the project

- **WHEN** `.env` links to a file outside the working directory
- **THEN** reading `.env` in the session fails

### Requirement: Project roots are walked first

The home walk for `**` hide patterns SHALL walk the working directory's git repository and its
worktrees before the rest of the home directory, each to 8 levels below itself, with entry and time
bounds of their own, skipping only version control, `node_modules`, compiler caches and
virtualenvs. `.worktrees` SHALL NOT be skipped anywhere.

#### Scenario: Worktree .env

- **WHEN** the agent runs in a repository whose `.worktrees/x/.env` is not tracked
- **THEN** reading it in the session fails

#### Scenario: Deep repository in a large home

- **WHEN** the repository lies 8 levels below home and the rest of home exceeds the entry bound
- **THEN** the `.env` files of the repository are still hidden

### Requirement: Covered paths that vanish before they are mounted

When a covered path the namespace view planned to hide or replace no longer exists when the view is
mounted, or when the keeper covers it again, `scrim run` SHALL skip that path, log it at debug
level and start or keep running the agent. Every other covered path SHALL still be covered, and any
other mount failure SHALL still refuse the start.

#### Scenario: Directory removed between planning and mounting

- **WHEN** the home walk plans to hide `~/proj/.env` and another process removes `~/proj` before
  the view is mounted
- **THEN** the session starts and the other hidden files cannot be read from it

#### Scenario: Covered path removed while the session runs

- **WHEN** a covered file is removed with its directory while the session runs
- **THEN** the keeper skips it and the agent keeps running

#### Scenario: Mount fails over a path that still exists

- **WHEN** a mount of the view fails for a covered path that still exists
- **THEN** `scrim run` exits 125 and the agent is not started
