# Configuration

Every scrim setting has one dotted key, for example `approvals.timeout`. The same key names it in
the config file, as an environment variable and, for settings an operator changes per invocation,
as a flag. `scrim config show --effective` reports every setting under that key with the source
of its value.

| Source | Example |
|---|---|
| Config file | `approvals: {timeout: 60s}` or `approvals.timeout: 60s` |
| Environment | `SCRIM_APPROVALS_TIMEOUT=60s` |
| Flag | `--approvals-timeout 60s` |

The environment variable is `SCRIM_` followed by the key upper-cased, with `.` and `-` as `_`. The
flag is the key with `.` as `-`. The [reference](#settings-reference) at the end lists every
setting.

## Precedence

From lowest to highest:

1. built-in default
2. profile (`profile`, see [Profiles](#profiles))
3. config files, later files over earlier ones, except settings a more general file
   [enforces](#enforcing-settings)
4. environment variables
5. flags

`scrim config show --effective` names the winning source of each value: `default`,
`profile:<name>`, `file:<path>:<line>`, `env:<VARIABLE>` or `flag:--<name>`.

## Config files

A config file is YAML and declares its format version:

```yaml
apiVersion: scrim.dev/v1
kind: Config

approvals:
  timeout: 60s
log:
  level: info
proxy:
  upstream:
    anthropic: http://127.0.0.1:9000
```

A file without `apiVersion` and `kind`, or with an `apiVersion` this release does not read, is
rejected with an error naming the file and the supported versions. Nested and dotted keys mix
freely: `log.level: info` at the top level is the same setting as `log: {level: info}`. Setting
the same key twice in one file is an error.

### Where scrim looks

1. the file given with `--config`
2. otherwise `SCRIM_CONFIG`, which may hold several paths separated by `:` (`;` on Windows), applied
   in order
3. otherwise the first file that exists of `$XDG_CONFIG_HOME/scrim/config.yaml` (only when
   `XDG_CONFIG_HOME` is an absolute path), `~/.config/scrim/config.yaml` (when `HOME` is set) and
   `/etc/scrim/config.yaml`

A path given explicitly must exist. When no file is found, defaults, the environment and flags
apply.

`scrim run` reads its session's configuration differently: the user/global file of step 3 first,
then the repository's own files (`--config` or `SCRIM_CONFIG` when set, else `.scrim.yaml` and
`.scrim.local.yaml` of the repository), and the daemon it uses runs on step 3 alone. See
[run.md](run.md#configuration-per-repository).

### Includes

A file can pull in other files after its own settings:

```yaml
apiVersion: scrim.dev/v1
kind: Config
include:
  - conf.d                      # every *.yaml and *.yml file, in lexical order
  - local/*.yaml                # a glob, may match nothing
  - {path: site.yaml, optional: true}
```

Paths are relative to the including file. A plain path must exist unless marked `optional`. Each
file applies its own settings and then its includes, depth first, so a drop-in overrides the file
that includes it. Sections and map settings merge key by key; scalars and lists are replaced.
Include cycles, nesting deeper than 16 levels and more than 256 files are errors. Included files
declare `apiVersion` and `kind` too.

### Enforcing settings

Config files come in layers, from the most general: the system file (`/etc/scrim/config.yaml`),
the user's (`~/.config/scrim/config.yaml`, or the files `--config` and `SCRIM_CONFIG` name), and for
a `scrim run` session the repository's (`.scrim.yaml`, `.scrim.local.yaml`). By default a more
specific layer overrides a more general one: a repository's file can change anything the user's
sets, policy included. A file can lock settings against every layer below its own with a top-level
`enforce` list:

```yaml
apiVersion: scrim.dev/v1
kind: Config
enforce:
  - policy            # a section: every policy.* setting
  - redaction.binary  # one setting
  - stores.vault      # one store; `stores` locks the whole collection
policy:
  default: ask
```

An entry is a setting key, a section (`policy`, `redaction`), a collection (`stores`), an instance
(`stores.vault`) or a field of one (`stores.vault.address`). An entry that names none of them is an
error. A locked setting keeps the value of the layer that locked it, or the default when that layer
does not set it. A value a lower layer sets for it is ignored with a warning naming the key, the
file that set it and the file that locked it; for a session, `scrim run` prints it at start and the
session starts. A lower layer cannot unlock: its own `enforce` list only binds the layers below it.
Locking `policy` (or `policy.rules-file`) in the user file keeps a repository's rules out entirely:
its sessions are decided by the user's rules.

The system file is read for its `enforce` list even when a user file exists, which otherwise
shadows it: only the settings it locks apply from it, so `/etc/scrim/config.yaml` can hold a
setting every user of the machine gets. A shadowed system file without `enforce` is not read.
`enforce` binds config files only: the environment and flags are the invoking user's and still
override, and so does a file a command is given with `--config` over the system file's
unlocked settings.

### Unknown keys

A key scrim does not know is an error naming the key and the closest known one:

```text
aprovals.timeout (file:/etc/scrim/config.yaml:4): unknown setting "aprovals.timeout" (did you mean "approvals.timeout"?)
```

With `config.strict: false` (or `SCRIM_CONFIG_STRICT=false`) unknown keys are warnings instead.

## Environment encoding

Scalars are written as they are in the file: `true`, `42`, `1.5`, `90s`. Durations use Go syntax
(`300ms`, `90s`, `1h30m`).

Lists take a JSON array, or comma-separated items with `\,` for a literal comma and `\\` for a
backslash:

```sh test env
SCRIM_NETWORK_UPSTREAM_PROXY_NO_PROXY='["127.0.0.1","localhost"]'
SCRIM_NETWORK_UPSTREAM_PROXY_NO_PROXY='127.0.0.1,localhost'
```

Maps take a JSON object or `key=value` pairs separated by commas. One entry of a map is set by
adding its name to the variable, lower-cased words with `_` for `-`; it merges into the map from
the lower layers, while the whole-map variable replaces it:

```sh test env
SCRIM_AUDIT_LOKI_LABELS='{"env":"prod","team":"platform"}'
SCRIM_AUDIT_LOKI_LABELS_ENV=prod
```

The JSON forms round-trip every value a file can hold. A `SCRIM_` variable that names no setting,
and is not under a [collection](#collections)'s prefix, is ignored without a warning.

## Collections

Some sections hold any number of named instances whose fields the owning component defines, such
as secret store instances:

```yaml
stores:
  bao-prod:
    kind: openbao
    address: https://bao.example.com
    token: file:/run/secrets/bao-token
```

Instance names are lower-case words separated by dashes. A field is addressed as
`stores.bao-prod.token`. From the environment:

- `SCRIM_STORES` holds a JSON object of instances and replaces the collection;
- `SCRIM_STORES_BAO_PROD_TOKEN` overrides a field already set by a file or by `SCRIM_STORES`, keeping
  its type;
- a variable that extends the name of a known instance adds a string field to it.

A variable under a collection's prefix that matches no known instance is reported as a warning,
since the instance name cannot be recovered from it.

## Paths and variables

Settings and collection fields that hold a file or directory path, and the path of a `file:`
reference, can be written relative to the home directory or with environment variables, so one
config file works for several users and machines. The [reference](#settings-reference) marks these
settings with a "Path" row and each collection's "Path fields".

| Written | Becomes |
|---|---|
| `~` or a leading `~/` | `$HOME` |
| `${NAME}` | the environment variable `NAME` |
| `${XDG_CONFIG_HOME}`, `${XDG_DATA_HOME}`, `${XDG_STATE_HOME}`, `${XDG_CACHE_HOME}` | the variable, or when it is unset, empty or not absolute, `~/.config`, `~/.local/share`, `~/.local/state` and `~/.cache` |

```yaml
apiVersion: scrim.dev/v1
kind: Config
stores:
  infra:
    kind: sops
    root: ~/src/infra/secrets
    age-identity: file:${XDG_CONFIG_HOME}/sops/age/keys.txt
policy:
  rules-file: ${HOME}/.config/scrim/rules.yaml
```

The same forms work in the environment (`SCRIM_STORES_INFRA_ROOT='~/src/infra/secrets'`) and in
flags; quote them so the shell passes them on unchanged.

The variables are scrim's own environment. A variable that is unset or empty, `~` without an
absolute `HOME`, and a value that expands to a relative path are errors naming the setting and
where it was set: start-up stops, `scrim config validate` reports them and a reload is rejected.
scrim never substitutes an empty string. `$NAME` without braces, `~user` and a `~` that does not
start the value are kept as written, and `${XDG_RUNTIME_DIR}` has no default.

Only paths are expanded. Other strings, `env:`, `cred:` and store references, literal secrets and
the values any reference resolves to are used as written. A `file:` reference outside a secret
setting or field, such as a `{secret: file:...}` value of `mcp.servers.<name>.env`, keeps its form
in the configuration and expands when scrim resolves it (for an MCP server, when the server starts),
so an unset variable there is reported then. `admin.url` and
`databases.<name>.listen` are expanded only in their `unix:/path` form. Config file locations
(`--config`, `SCRIM_CONFIG`) and `include` paths are not settings and are not expanded.

The form is `${NAME}`, not `${env:NAME}`: `env:NAME` is a secret reference, whose value scrim
redacts and never shows. A variable in a path is not secret; the expanded path appears in
`scrim config show`, in `scrim status` (as `path <key> = <expanded> (written <form>)` under
Configuration) and in error messages. `${env:NAME}` in a path is an error that names the right
form.

When the environment differs:

- A running daemon expands with the environment it was started with. A reload reads the config
  files again but not the environment, so changing a variable takes a restart.
- `scrim status`, `scrim config show` and the other commands expand with the environment of the
  command you run, which can differ from the daemon's.
- The system service (`scrim install --system`) runs as the `scrim` user with
  `HOME=/var/lib/scrim`, `XDG_STATE_HOME=/var/lib` and `XDG_RUNTIME_DIR=/run`, so `~/` and
  `${XDG_CONFIG_HOME}` there point below `/var/lib/scrim`, not into your home. Use absolute paths
  in `/etc/scrim/config.yaml`.

## Secret-valued settings

Settings that hold credentials take a reference, which scrim resolves at start-up and on every
reload:

| Reference | Reads |
|---|---|
| `env:NAME` | the environment variable `NAME` |
| `file:/absolute/path` | the file, without one trailing newline; the path may use `~/` and `${NAME}` ([Paths and variables](#paths-and-variables)) |
| `cred:NAME` | the systemd credential `$CREDENTIALS_DIRECTORY/NAME` (`LoadCredential=`) |
| `<scheme>://<path>[#field]` | a secret store instance, for example `bao://kv/scrim#token` |

A reference that cannot be resolved (missing file, unset variable, empty value, store error) stops
start-up or rejects the reload, naming the setting and the reference. scrim never falls back to an
empty value.

A store reference is read from the store instance its scheme names each time the configuration is
built: at start-up, so the store has to be reachable then, and on every reload, so a rotated value
applies with the next reload (or the next restart, for a setting that needs one). Commands that
send one of these values to the daemon or a backend (`scrim approve` and the other admin commands,
`scrim status`, `scrim ca` with the operator CA key) read it from the store themselves. A store's
own credentials can be references into another store, but not into the store itself or around a
cycle of stores; see [stores](stores/README.md).

A literal value is accepted with a warning naming the setting, except for settings marked
"literals rejected" in the reference, which refuse it. Outputs never contain a resolved value:
`scrim config show` prints `[scrim:redacted]` with the reference form, and a literal appears as
`<literal>`. User information in a store reference (`postgres://user:pass@host`) is masked as
`***@`.

Every value a secret-valued setting or collection field resolves to is in the redaction set, so an
agent that finds one of scrim's own credentials (the admin or metrics token, a notifier or audit
sink credential, the Valkey, NATS or PostgreSQL password, a signing key) cannot send it to a model
provider. The password inside `state.postgres.dsn` and each key of a PEM bundle are redacted on
their own too, and so are the JWT and seed in `nats.credentials-file` and, with Kubernetes identity
on, scrim's service account token in `identity.kubernetes.token-file`. They are redacted under the
`scrim-config` slug and never injected. A reload replaces a rotated value; the two files are read
again when they change, and the previous value stays redacted until the next change. A value
shorter than 8 bytes is left out, since it would be replaced wherever those bytes occur, and a
warning names the setting.

`scrim config validate` resolves `env:`, `file:` and `cred:` references and checks store references
for syntax, and store credentials for references into themselves or cycles; it does not contact
stores.

## Profiles

A profile is a preset of defaults for a deployment shape: `local` (the default), `k8s` and `ci`.
Select one with `profile: ci`, `SCRIM_PROFILE=ci` or `--profile ci`. A profile sits just above the
built-in defaults, so any value it sets can be overridden by a file, the environment or a flag. The
reference lists the values each profile sets. A profile never enables a weakening setting.

## Validating and inspecting

```sh test
scrim config validate                 # every problem with key and source, non-zero exit if invalid
scrim config validate -o json
scrim config show                     # settings not at their default, with sources
scrim config show --effective         # every setting
scrim config show --effective -o json
scrim config schema                   # JSON Schema of the config file
```

The JSON Schema is generated from the registry scrim validates against and committed as
[`schema/config-v1.json`](../schema/config-v1.json). It is at least as strict as scrim on keys,
types, enums and versions, and expects the nested form of keys. Checks the schema cannot express
(value ranges, cross-setting rules, references that resolve) happen in `scrim config validate`.

## Reloading

scrim reloads its configuration on `SIGHUP` and, while `config.watch` is true, when a config file,
an included file or directory, or a `file:` secret changes (Kubernetes ConfigMap and Secret volume
swaps included).

A reload is all or nothing. The new configuration is built completely, secrets included, before
anything changes. If any part is invalid, scrim keeps the running configuration, logs why and
reports the rejection in `scrim status`. Settings marked "restart required" keep their running value
when changed; the reload applies the rest and reports that a restart is needed for them.

Windows has no `SIGHUP`: there a change applies through `config.watch` or a restart. There is no
reload call in the admin API.

## Upstream proxy

On a network where traffic leaves only through a proxy, scrim's own connections go through it:
the data plane's connections to providers, chained upstreams and tool hosts, transparent
pass-through, and the control plane's connections to stores, notifiers, audit sinks, identity and
token endpoints, the Kubernetes API (TokenReview), the PostgreSQL state backend, Valkey, NATS and
the servers behind the database proxies. Spec: `openspec/specs/interception` ("Outbound connections through an upstream
proxy").

By default scrim uses the proxy it was started with: `HTTPS_PROXY`, then `https_proxy`,
`HTTP_PROXY` and `http_proxy`, with the hosts in `NO_PROXY` (or `no_proxy`) reached directly. A
scrim that `scrim run` starts runs in your shell's environment, so a corporate `HTTPS_PROXY` in
your shell is its upstream without any configuration. A service started by systemd, launchd or
Kubernetes has its own environment: set the proxy there or in the configuration (with the Helm
chart, `upstreamProxy`, [kubernetes.md](kubernetes.md#upstream-proxy)).

```yaml
network:
  upstream-proxy:
    url: http://proxy.corp.example:3128
    no-proxy: [corp.example, 10.0.0.0/8]
    username: scrim
    password: file:/run/secrets/proxy-password
```

- `url` is `http://host:port` or `https://host:port` (scrim verifies an `https://` proxy's own
  certificate). `direct` turns the proxy off even when the environment sets one. Credentials never
  go in the URL; an environment proxy URL with `user:password@` is accepted and its password is
  treated as below.
- `no-proxy` entries are host names (matching their subdomains too), `.domain` (subdomains only),
  IP addresses and CIDR ranges, each with an optional `:port`, or `*`. Loopback is always reached
  directly. With the proxy from the environment, `NO_PROXY` is added; an entry scrim cannot apply
  (`<local>`, for one) is skipped with a warning.
- `password` is a secret reference. It is one of scrim's own credentials: in the redaction set, so
  an agent that finds it cannot send it to a provider, and never logged. The same holds for the
  password of an environment proxy URL. A store reference works only for a store scrim reaches
  without the proxy (listed in `no-proxy`).

Every proxied connection is an HTTP `CONNECT` tunnel to the destination, opened after the request
was redacted and checked by the guard. TLS to the provider, tool host, API server or database runs
inside the tunnel and is verified against the destination's name, so the proxy relays ciphertext
and cannot read or change requests. PostgreSQL, Valkey and NATS servers are tunnelled by name:
scrim does not resolve them itself, so `no-proxy` entries match the name in the configuration and
the proxy resolves it. A database proxy with `tls: insecure-plaintext`, Valkey without
`valkey.tls` and NATS without TLS are plaintext inside the tunnel, which the proxy
can read. A proxy that inspects TLS by re-signing tunnels needs its CA in
`dataplane.upstream-ca-file` (data plane) and in the system trust store (control plane);
otherwise those connections fail. A proxy that refuses a connection, or that scrim cannot use (a
SOCKS proxy, for one), fails it: scrim never falls back to connecting directly.

The settings follow a reload: new connections use the new proxy or password, connections already
open keep their route until they close. `scrim status` shows the proxy in use under
"Interception" (`outbound: ...`), without credentials.

Not proxied: plugins, which talk to scrim over a socket pair and make their own connections with
the environment their `env` map gives them ([plugins.md](plugins.md)). In a cluster, list the API
server and in-cluster databases in `no-proxy` when the proxy cannot reach them; the Helm chart
does this for Services ([kubernetes.md](kubernetes.md#upstream-proxy)).

## Fallback detectors

The fallback detectors replace secrets no store holds: the pattern rules
(`redaction.detectors.enabled`, `.disable`, `.enable`) recognise known formats, two opt-in
settings widen them, and `scrim status` shows what is in force under the `fallback detectors`
protection (`scrim doctor` repeats it as the `redaction: detectors` check).

| Setting | Default | Cost on one core, 1 MB agent request | False positives |
| --- | --- | --- | --- |
| pattern rules | on | 0.8 to 1.0 ms | none on the repository corpus (10 MB) or generated agent bodies beyond the fake credentials it holds on purpose |
| `redaction.detectors.encoded` | off | +0.5 to 0.65 ms; redactor throughput 810 to 530 MB/s | none on the same corpora |
| `redaction.detectors.entropy.enabled`, `context: key-name` | off | +2 to 2.5 ms | 0 per MB of generated bodies, 0.39 per MB of the repository (documented example credentials) |
| `redaction.detectors.entropy.enabled`, `context: any` | off | +1 to 3.5 ms | 892 per MB of generated bodies (hex ids, base64 data), 8 per MB of the repository |

Measured with the `detect` group of the `scrim-redact` benchmarks and its `entropy_false_positive_rates`
test on an Intel Xeon W-2295. Encoded forms are off because they cost a third of the redactor's
throughput, below the latency report's per-core target. Entropy is off because, even with a key name, values
that look random but must go back as they are (session ids in tests, signed URLs, nonces under a
`token` name) would become placeholders that never resolve; the key-name context already skips
pagination, sync and anti-forgery token names.

With `encoded`, base64 runs of at least 24 characters (up to 16 KiB), hex runs of at least 40
digits and percent-encoded spans of up to 4 KiB are decoded when their first bytes are text, and
the characters that encode a match are replaced. Encodings of encodings and base64 wrapped across
lines are not decoded.

### Imported rules

`redaction.rules.import.enabled` (off by default) adds the rules of gitleaks-format TOML files,
betterleaks files included, to the fallback detectors; `redaction.rules.import.files` lists the
files and `redaction.rules.import.disable` leaves rules out by id. They run after the built-in
rules, only over text those did not match, and their matches get `det-<rule id>` placeholders.
Rules the data plane cannot run (lookaround, backreferences, a `path`, a pattern over the size
limits) are skipped and listed by `scrim doctor` under `redaction: imported rules`; `scrim status`
counts them under `fallback detectors`. The files are read on every snapshot push and watched.
With the upstream gitleaks configuration a 1 MB request costs about 80 ms more and its
`generic-api-key` rule matches identifiers in ordinary agent traffic. Supported fields, skip
reasons and measurements: [detection.md](detection.md#imported-rules).

## Guard transforms

The guard runs over the exact bytes about to leave, after the redactor, and decodes forms of a value
the redactor does not look for. Besides its fixed decoders it has five named transforms, switched by
`redaction.guard.disable` (a [weakening setting](#weakening-settings)) and `redaction.guard.enable`.
`scrim status` lists which are on under the `guard transforms` protection, and `scrim doctor` warns
(the `redaction: guard transforms` check) while `redaction.guard.disable` names any.

| Transform | Default | Reads |
| --- | --- | --- |
| `confusables` | on | look-alike Unicode (Cyrillic, Greek, Armenian and Latin confusables, fullwidth and mathematical letters), tag characters as the ASCII they spell, invisible characters dropped |
| `spelled-out` | on | values written as NATO, digit and symbol words |
| `split-fragments` | on | pieces of a value, each at least `redaction.min-value-length` long, from two or more places of one request that together cover it |
| `base85` | off | the Ascii85, Z85 and RFC 1924 forms of each value |
| `compressed` | off | gzip, zlib, zstd, brotli and raw deflate streams in base64 runs, inflated up to 64 MiB per request |

The three default transforms add 2.3 to 3.3 ms per MB of request to the guard on one core. `base85`
costs about a third more guard time with ten thousand values (nothing measurable with a thousand),
and `compressed` about a third more on requests that carry base64 data. A name may not be in both
lists; that configuration is rejected. What is still not read is in
[limitations.md](limitations.md).

```yaml
redaction:
  guard:
    enable: [compressed]
```

## Weakening settings

A setting that weakens a security invariant is named for what it weakens (for example
`redaction.allow-empty-targets` or `run.allow-unredacted-start`), defaults to the safe value, is
logged as a warning at start-up and after every reload while active, and is listed under weakened
protections in `scrim status`.

## Settings reference

This section is generated from the settings registry by `just config-docs`. A test fails when it
is out of date.

<!-- BEGIN GENERATED SETTINGS REFERENCE: edit the registry, then run `just config-docs` -->

| Key | Type | Default | Reload |
|---|---|---|---|
| [`admin.token`](#admintoken) | secret-ref | empty | restart required |
| [`admin.url`](#adminurl) | string | `""` | restart required |
| [`api.group`](#apigroup) | string | `""` | restart required |
| [`api.permissions`](#apipermissions) | string | `0600` | restart required |
| [`api.socket`](#apisocket) | string | `""` | restart required |
| [`approvals.listen`](#approvalslisten) | string | `""` | restart required |
| [`approvals.poll-interval`](#approvalspoll-interval) | duration | `1s` | hot |
| [`approvals.public-url`](#approvalspublic-url) | string | `""` | hot |
| [`approvals.signing-key`](#approvalssigning-key) | secret-ref | empty | hot |
| [`approvals.timeout`](#approvalstimeout) | duration | `1m30s` | hot |
| [`audit.kafka.batch-size`](#auditkafkabatch-size) | int | `500` | restart required |
| [`audit.kafka.brokers`](#auditkafkabrokers) | list | `[]` | restart required |
| [`audit.kafka.password`](#auditkafkapassword) | secret-ref | empty | restart required |
| [`audit.kafka.policy`](#auditkafkapolicy) | string | `drop` | restart required |
| [`audit.kafka.queue-size`](#auditkafkaqueue-size) | int | `10000` | restart required |
| [`audit.kafka.sasl-mechanism`](#auditkafkasasl-mechanism) | string | `none` | restart required |
| [`audit.kafka.timeout`](#auditkafkatimeout) | duration | `5s` | restart required |
| [`audit.kafka.tls`](#auditkafkatls) | bool | `false` | restart required |
| [`audit.kafka.tls-ca-file`](#auditkafkatls-ca-file) | string | `""` | restart required |
| [`audit.kafka.topic`](#auditkafkatopic) | string | `scrim-audit` | restart required |
| [`audit.kafka.username`](#auditkafkausername) | string | `""` | restart required |
| [`audit.kafka.write-timeout`](#auditkafkawrite-timeout) | duration | `10s` | restart required |
| [`audit.loki.batch-size`](#auditlokibatch-size) | int | `500` | restart required |
| [`audit.loki.labels`](#auditlokilabels) | map | `{}` | restart required |
| [`audit.loki.password`](#auditlokipassword) | secret-ref | empty | restart required |
| [`audit.loki.policy`](#auditlokipolicy) | string | `drop` | restart required |
| [`audit.loki.queue-size`](#auditlokiqueue-size) | int | `10000` | restart required |
| [`audit.loki.tenant`](#auditlokitenant) | string | `""` | restart required |
| [`audit.loki.timeout`](#auditlokitimeout) | duration | `5s` | restart required |
| [`audit.loki.url`](#auditlokiurl) | string | `""` | restart required |
| [`audit.loki.username`](#auditlokiusername) | string | `""` | restart required |
| [`audit.loki.write-timeout`](#auditlokiwrite-timeout) | duration | `10s` | restart required |
| [`audit.otlp.batch-size`](#auditotlpbatch-size) | int | `500` | restart required |
| [`audit.otlp.endpoint`](#auditotlpendpoint) | string | `""` | restart required |
| [`audit.otlp.policy`](#auditotlppolicy) | string | `drop` | restart required |
| [`audit.otlp.queue-size`](#auditotlpqueue-size) | int | `10000` | restart required |
| [`audit.otlp.timeout`](#auditotlptimeout) | duration | `5s` | restart required |
| [`audit.otlp.token`](#auditotlptoken) | secret-ref | empty | restart required |
| [`audit.otlp.write-timeout`](#auditotlpwrite-timeout) | duration | `10s` | restart required |
| [`audit.sinks`](#auditsinks) | list | `["db"]` | restart required |
| [`catalog.environment`](#catalogenvironment) | string | `""` | hot |
| [`catalog.files`](#catalogfiles) | list | `[]` | hot |
| [`catalog.metadata-from`](#catalogmetadata-from) | list | `[]` | hot |
| [`catalog.metadata-prefix`](#catalogmetadata-prefix) | string | `scrim.` | hot |
| [`catalog.profile`](#catalogprofile) | string | `""` | hot |
| [`catalog.reload-interval`](#catalogreload-interval) | duration | `5s` | hot |
| [`config.strict`](#configstrict) | bool | `true` | hot |
| [`config.watch`](#configwatch) | bool | `true` | hot |
| [`dataplane.memory-lock`](#dataplanememory-lock) | string | `auto` | restart required |
| [`dataplane.path`](#dataplanepath) | string | `""` | restart required |
| [`dataplane.push-debounce`](#dataplanepush-debounce) | duration | `200ms` | hot |
| [`dataplane.restart-max-backoff`](#dataplanerestart-max-backoff) | duration | `30s` | hot |
| [`dataplane.start-timeout`](#dataplanestart-timeout) | duration | `10s` | hot |
| [`dataplane.upstream-ca-file`](#dataplaneupstream-ca-file) | string | `""` | restart required |
| [`deployment.replicas`](#deploymentreplicas) | int | `1` | restart required |
| [`edge-forwarder.api-socket`](#edge-forwarderapi-socket) | string | `""` | restart required |
| [`edge-forwarder.ca-file`](#edge-forwarderca-file) | string | `/etc/scrim/edge-trust/scrim-edge-ca.pem` | restart required |
| [`edge-forwarder.central`](#edge-forwardercentral) | string | `""` | restart required |
| [`edge-forwarder.client-cert-file`](#edge-forwarderclient-cert-file) | string | `""` | restart required |
| [`edge-forwarder.client-key-file`](#edge-forwarderclient-key-file) | string | `""` | restart required |
| [`edge-forwarder.connect-timeout`](#edge-forwarderconnect-timeout) | duration | `10s` | restart required |
| [`edge-forwarder.databases`](#edge-forwarderdatabases) | map | `{}` | restart required |
| [`edge-forwarder.server-name`](#edge-forwarderserver-name) | string | `""` | restart required |
| [`edge-forwarder.socket-permissions`](#edge-forwardersocket-permissions) | string | `0666` | restart required |
| [`edge-forwarder.ssh-agent-socket`](#edge-forwarderssh-agent-socket) | string | `""` | restart required |
| [`edge-forwarder.token-file`](#edge-forwardertoken-file) | string | `/var/run/secrets/scrim/token` | restart required |
| [`edge.ca.cert-file`](#edgecacert-file) | string | `""` | restart required |
| [`edge.ca.dir`](#edgecadir) | string | `""` | restart required |
| [`edge.ca.key`](#edgecakey) | secret-ref | empty | restart required |
| [`edge.legacy-interception-certificate`](#edgelegacy-interception-certificate) | bool | `false` | restart required |
| [`edge.listen`](#edgelisten) | string | `""` | restart required |
| [`edge.server-names`](#edgeserver-names) | list | `[]` | restart required |
| [`entry.listen`](#entrylisten) | string | `127.0.0.1:0` | restart required |
| [`events.backend`](#eventsbackend) | string | `local` | restart required |
| [`events.nats.subject`](#eventsnatssubject) | string | `scrim.events` | restart required |
| [`events.poll-interval`](#eventspoll-interval) | duration | `1s` | restart required |
| [`events.valkey.channel`](#eventsvalkeychannel) | string | `scrim:events` | restart required |
| [`exec.allow-same-user`](#execallow-same-user) | bool | `false` | hot |
| [`exec.max-output`](#execmax-output) | int | `1048576` | hot |
| [`exec.path`](#execpath) | string | `/usr/local/bin:/usr/bin:/bin` | hot |
| [`exec.timeout`](#exectimeout) | duration | `2m0s` | hot |
| [`exec.user`](#execuser) | string | `""` | hot |
| [`gateway.enabled`](#gatewayenabled) | bool | `false` | restart required |
| [`gateway.listen`](#gatewaylisten) | string | `127.0.0.1:9799` | restart required |
| [`gateway.max-body-size`](#gatewaymax-body-size) | int | `8388608` | restart required |
| [`gateway.timeout`](#gatewaytimeout) | duration | `10s` | restart required |
| [`gateway.tls.cert-file`](#gatewaytlscert-file) | string | `""` | restart required |
| [`gateway.tls.key`](#gatewaytlskey) | secret-ref | empty | restart required |
| [`grants.default-ttl`](#grantsdefault-ttl) | duration | `30m0s` | hot |
| [`grants.max-ttl`](#grantsmax-ttl) | duration | `8h0m0s` | hot |
| [`identity.client-certificates.agents`](#identityclient-certificatesagents) | map | `{}` | restart required |
| [`identity.client-certificates.ca`](#identityclient-certificatesca) | string | `""` | restart required |
| [`identity.client-certificates.crl-files`](#identityclient-certificatescrl-files) | list | `[]` | restart required |
| [`identity.client-certificates.enabled`](#identityclient-certificatesenabled) | bool | `false` | restart required |
| [`identity.client-certificates.listener-cert-file`](#identityclient-certificateslistener-cert-file) | string | `""` | restart required |
| [`identity.client-certificates.listener-key`](#identityclient-certificateslistener-key) | secret-ref | empty | restart required |
| [`identity.client-certificates.ocsp.cache-size`](#identityclient-certificatesocspcache-size) | int | `10000` | restart required |
| [`identity.client-certificates.ocsp.enabled`](#identityclient-certificatesocspenabled) | bool | `false` | restart required |
| [`identity.client-certificates.ocsp.responder`](#identityclient-certificatesocspresponder) | string | `""` | restart required |
| [`identity.client-certificates.ocsp.timeout`](#identityclient-certificatesocsptimeout) | duration | `5s` | restart required |
| [`identity.client-certificates.ocsp.unreachable`](#identityclient-certificatesocspunreachable) | string | `fail-closed` | restart required |
| [`identity.client-certificates.refresh`](#identityclient-certificatesrefresh) | duration | `1m0s` | restart required |
| [`identity.client-certificates.revocation-scope`](#identityclient-certificatesrevocation-scope) | string | `end-entity` | restart required |
| [`identity.client-certificates.server-names`](#identityclient-certificatesserver-names) | list | `["localhost","127.0.0.1","::1"]` | restart required |
| [`identity.client-certificates.unmapped`](#identityclient-certificatesunmapped) | string | `unknown` | restart required |
| [`identity.issuer.insecure-http`](#identityissuerinsecure-http) | bool | `false` | restart required |
| [`identity.issuer.key-dir`](#identityissuerkey-dir) | string | `""` | restart required |
| [`identity.issuer.listen`](#identityissuerlisten) | string | `""` | restart required |
| [`identity.issuer.rotate-every`](#identityissuerrotate-every) | duration | `24h0m0s` | restart required |
| [`identity.issuer.signing-keys`](#identityissuersigning-keys) | secret-ref | empty | restart required |
| [`identity.issuer.token-ttl`](#identityissuertoken-ttl) | duration | `10m0s` | restart required |
| [`identity.issuer.url`](#identityissuerurl) | string | `""` | restart required |
| [`identity.kubernetes.agents`](#identitykubernetesagents) | map | `{}` | restart required |
| [`identity.kubernetes.api-server`](#identitykubernetesapi-server) | string | `""` | restart required |
| [`identity.kubernetes.audience`](#identitykubernetesaudience) | string | `scrim` | restart required |
| [`identity.kubernetes.ca-file`](#identitykubernetesca-file) | string | `/var/run/secrets/kubernetes.io/serviceaccount/ca.crt` | restart required |
| [`identity.kubernetes.cache-ttl`](#identitykubernetescache-ttl) | duration | `1m0s` | restart required |
| [`identity.kubernetes.enabled`](#identitykubernetesenabled) | bool | `false` | restart required |
| [`identity.kubernetes.token-file`](#identitykubernetestoken-file) | string | `/var/run/secrets/kubernetes.io/serviceaccount/token` | restart required |
| [`identity.kubernetes.unmapped`](#identitykubernetesunmapped) | string | `unknown` | restart required |
| [`identity.peers`](#identitypeers) | map | `{}` | restart required |
| [`identity.refuse-unchecked-writes`](#identityrefuse-unchecked-writes) | list | `["*"]` | restart required |
| [`identity.skip-agent-write-checks`](#identityskip-agent-write-checks) | bool | `false` | restart required |
| [`identity.store-credentials`](#identitystore-credentials) | map | `{}` | restart required |
| [`identity.store-login`](#identitystore-login) | map | `{}` | restart required |
| [`interception.ebpf.cgroups`](#interceptionebpfcgroups) | list | `[]` | hot |
| [`interception.ebpf.port`](#interceptionebpfport) | int | `9793` | hot |
| [`log.format`](#logformat) | string | `text` | hot |
| [`log.level`](#loglevel) | string | `info` | hot |
| [`metrics.allow-unauthenticated-remote`](#metricsallow-unauthenticated-remote) | bool | `false` | restart required |
| [`metrics.auth.token`](#metricsauthtoken) | secret-ref | empty | restart required |
| [`metrics.enabled`](#metricsenabled) | bool | `false` | restart required |
| [`metrics.listen`](#metricslisten) | string | `127.0.0.1:9792` | restart required |
| [`metrics.path`](#metricspath) | string | `/metrics` | restart required |
| [`nats.credentials-file`](#natscredentials-file) | string | `""` | restart required |
| [`nats.password`](#natspassword) | secret-ref | empty | restart required |
| [`nats.servers`](#natsservers) | list | `[]` | restart required |
| [`nats.timeout`](#natstimeout) | duration | `5s` | restart required |
| [`nats.tls-ca-file`](#natstls-ca-file) | string | `""` | restart required |
| [`nats.token`](#natstoken) | secret-ref | empty | restart required |
| [`nats.username`](#natsusername) | string | `""` | restart required |
| [`network.upstream-proxy.no-proxy`](#networkupstream-proxyno-proxy) | list | `[]` | hot |
| [`network.upstream-proxy.password`](#networkupstream-proxypassword) | secret-ref | empty | hot |
| [`network.upstream-proxy.url`](#networkupstream-proxyurl) | string | `""` | hot |
| [`network.upstream-proxy.username`](#networkupstream-proxyusername) | string | `""` | hot |
| [`notify.desktop.enabled`](#notifydesktopenabled) | string | `auto` | hot |
| [`notify.ntfy.priority`](#notifyntfypriority) | int | `4` | hot |
| [`notify.ntfy.token`](#notifyntfytoken) | secret-ref | empty | hot |
| [`notify.ntfy.topic`](#notifyntfytopic) | string | `""` | hot |
| [`notify.ntfy.url`](#notifyntfyurl) | string | `""` | hot |
| [`notify.terminal.enabled`](#notifyterminalenabled) | bool | `true` | hot |
| [`notify.webhook.hold`](#notifywebhookhold) | duration | `30s` | hot |
| [`notify.webhook.poll-interval`](#notifywebhookpoll-interval) | duration | `2s` | hot |
| [`notify.webhook.secret`](#notifywebhooksecret) | secret-ref | empty | hot |
| [`notify.webhook.url`](#notifywebhookurl) | string | `""` | hot |
| [`policy.builtin.inject`](#policybuiltininject) | string | `allow` | hot |
| [`policy.builtin.user-ssh-keys`](#policybuiltinuser-ssh-keys) | string | `allow` | hot |
| [`policy.default`](#policydefault) | string | `deny` | hot |
| [`policy.deny-all`](#policydeny-all) | bool | `false` | hot |
| [`policy.deny-all-refresh`](#policydeny-all-refresh) | duration | `1s` | hot |
| [`policy.rules-file`](#policyrules-file) | string | `""` | hot |
| [`profile`](#profile) | string | `local` | hot |
| [`proxy.capture.dir`](#proxycapturedir) | string | `""` | restart required |
| [`proxy.capture.retention`](#proxycaptureretention) | duration | `168h0m0s` | restart required |
| [`proxy.chain.allowed`](#proxychainallowed) | list | `[]` | hot |
| [`proxy.chain.on-unavailable`](#proxychainon-unavailable) | string | `fail` | hot |
| [`proxy.chain.url`](#proxychainurl) | string | `""` | hot |
| [`proxy.credentials.anthropic-api-key`](#proxycredentialsanthropic-api-key) | secret-ref | empty | hot |
| [`proxy.credentials.anthropic-oauth`](#proxycredentialsanthropic-oauth) | secret-ref | empty | hot |
| [`proxy.credentials.gemini-api-key`](#proxycredentialsgemini-api-key) | secret-ref | empty | hot |
| [`proxy.credentials.openai-api-key`](#proxycredentialsopenai-api-key) | secret-ref | empty | hot |
| [`proxy.forward-listen`](#proxyforward-listen) | string | `127.0.0.1:9791` | restart required |
| [`proxy.forward-tls-listen`](#proxyforward-tls-listen) | string | `""` | restart required |
| [`proxy.listen`](#proxylisten) | string | `127.0.0.1:9790` | restart required |
| [`proxy.sni-listen`](#proxysni-listen) | string | `""` | restart required |
| [`proxy.socket`](#proxysocket) | string | `""` | restart required |
| [`proxy.tls-listen`](#proxytls-listen) | string | `""` | restart required |
| [`proxy.transparent-listen`](#proxytransparent-listen) | list | `[]` | restart required |
| [`proxy.transparent-unrouted`](#proxytransparent-unrouted) | string | `pass` | restart required |
| [`proxy.upstream.anthropic`](#proxyupstreamanthropic) | string | `https://api.anthropic.com` | hot |
| [`proxy.upstream.chatgpt`](#proxyupstreamchatgpt) | string | `https://chatgpt.com` | hot |
| [`proxy.upstream.chatgpt-ab`](#proxyupstreamchatgpt-ab) | string | `https://ab.chatgpt.com` | hot |
| [`proxy.upstream.gemini`](#proxyupstreamgemini) | string | `https://generativelanguage.googleapis.com` | hot |
| [`proxy.upstream.openai`](#proxyupstreamopenai) | string | `https://api.openai.com` | hot |
| [`ratelimit.agent-api.burst`](#ratelimitagent-apiburst) | int | `120` | hot |
| [`ratelimit.agent-api.interval`](#ratelimitagent-apiinterval) | duration | `1m0s` | hot |
| [`ratelimit.agent-api.rate`](#ratelimitagent-apirate) | int | `600` | hot |
| [`ratelimit.approvals.burst`](#ratelimitapprovalsburst) | int | `30` | hot |
| [`ratelimit.approvals.interval`](#ratelimitapprovalsinterval) | duration | `1h0m0s` | hot |
| [`ratelimit.approvals.rate`](#ratelimitapprovalsrate) | int | `300` | hot |
| [`ratelimit.asks.burst`](#ratelimitasksburst) | int | `5` | hot |
| [`ratelimit.asks.interval`](#ratelimitasksinterval) | duration | `1h0m0s` | hot |
| [`ratelimit.asks.rate`](#ratelimitasksrate) | int | `30` | hot |
| [`ratelimit.backend`](#ratelimitbackend) | string | `local` | restart required |
| [`ratelimit.gateway.burst`](#ratelimitgatewayburst) | int | `200` | hot |
| [`ratelimit.gateway.interval`](#ratelimitgatewayinterval) | duration | `1m0s` | hot |
| [`ratelimit.gateway.rate`](#ratelimitgatewayrate) | int | `1200` | hot |
| [`ratelimit.valkey.prefix`](#ratelimitvalkeyprefix) | string | `scrim:rl:` | restart required |
| [`redaction.allow-empty-targets`](#redactionallow-empty-targets) | bool | `false` | restart required |
| [`redaction.binary`](#redactionbinary) | string | `scan` | hot |
| [`redaction.detectors.disable`](#redactiondetectorsdisable) | list | `[]` | hot |
| [`redaction.detectors.enable`](#redactiondetectorsenable) | list | `[]` | hot |
| [`redaction.detectors.enabled`](#redactiondetectorsenabled) | bool | `true` | hot |
| [`redaction.detectors.encoded`](#redactiondetectorsencoded) | bool | `false` | hot |
| [`redaction.detectors.entropy.context`](#redactiondetectorsentropycontext) | string | `key-name` | hot |
| [`redaction.detectors.entropy.enabled`](#redactiondetectorsentropyenabled) | bool | `false` | hot |
| [`redaction.detectors.entropy.min-classes`](#redactiondetectorsentropymin-classes) | int | `0` | hot |
| [`redaction.detectors.entropy.min-length`](#redactiondetectorsentropymin-length) | int | `0` | hot |
| [`redaction.detectors.entropy.threshold`](#redactiondetectorsentropythreshold) | float | `0` | hot |
| [`redaction.guard-cache`](#redactionguard-cache) | bool | `true` | hot |
| [`redaction.guard.disable`](#redactionguarddisable) | list | `[]` | hot |
| [`redaction.guard.enable`](#redactionguardenable) | list | `[]` | hot |
| [`redaction.guard.max-repairs`](#redactionguardmax-repairs) | int | `64` | hot |
| [`redaction.guard.on-limit`](#redactionguardon-limit) | string | `repair` | hot |
| [`redaction.limit-to-agent-identity`](#redactionlimit-to-agent-identity) | bool | `false` | restart required |
| [`redaction.min-value-length`](#redactionmin-value-length) | int | `8` | hot |
| [`redaction.placeholder-key-dir`](#redactionplaceholder-key-dir) | string | `""` | restart required |
| [`redaction.redactor-cache`](#redactionredactor-cache) | bool | `true` | hot |
| [`redaction.remote-attachments`](#redactionremote-attachments) | string | `inline` | hot |
| [`redaction.remote-attachments-allowed-networks`](#redactionremote-attachments-allowed-networks) | list | `[]` | hot |
| [`redaction.rules.import.disable`](#redactionrulesimportdisable) | list | `[]` | hot |
| [`redaction.rules.import.enabled`](#redactionrulesimportenabled) | bool | `false` | hot |
| [`redaction.rules.import.files`](#redactionrulesimportfiles) | list | `[]` | hot |
| [`restore.allow-reveal-credentials`](#restoreallow-reveal-credentials) | list | `[]` | hot |
| [`restore.allow-shell-data-commands`](#restoreallow-shell-data-commands) | list | `[]` | hot |
| [`restore.builtin-tools`](#restorebuiltin-tools) | bool | `true` | hot |
| [`restore.display-mode`](#restoredisplay-mode) | string | `values` | hot |
| [`run.allow-degraded`](#runallow-degraded) | bool | `false` | hot |
| [`run.allow-unredacted-start`](#runallow-unredacted-start) | bool | `false` | hot |
| [`run.chain`](#runchain) | string | `""` | hot |
| [`run.daemon-idle-timeout`](#rundaemon-idle-timeout) | duration | `30s` | hot |
| [`run.environment-placeholders`](#runenvironment-placeholders) | bool | `false` | hot |
| [`run.fs-view`](#runfs-view) | string | `auto` | hot |
| [`run.fs-view-allow-readable-own-files`](#runfs-view-allow-readable-own-files) | bool | `false` | hot |
| [`run.fs-view-hide`](#runfs-view-hide) | list | `[".ssh/id_*","!.ssh/id_*.pub","**/.env","**/.env.*","**/*.env","!**/*.example","!**/*.sample","!**/*.template","!**/*.dist","!**/*.defaults","!**/*.tmpl","!**/*.tpl"]` | hot |
| [`run.mcp`](#runmcp) | bool | `true` | hot |
| [`run.network`](#runnetwork) | string | `auto` | hot |
| [`run.placeholder-env`](#runplaceholder-env) | bool | `true` | hot |
| [`run.profiles`](#runprofiles) | list | `["auto"]` | hot |
| [`run.project-files`](#runproject-files) | list | `[]` | hot |
| [`run.project-overlay`](#runproject-overlay) | bool | `false` | hot |
| [`run.restore-project-values`](#runrestore-project-values) | bool | `true` | hot |
| [`run.scan-interval`](#runscan-interval) | duration | `10s` | hot |
| [`run.scan-project`](#runscan-project) | bool | `true` | hot |
| [`run.ssh-agent`](#runssh-agent) | bool | `true` | hot |
| [`session.max-ttl`](#sessionmax-ttl) | duration | `168h0m0s` | restart required |
| [`session.ttl`](#sessionttl) | duration | `12h0m0s` | restart required |
| [`ssh-agent.known-hosts`](#ssh-agentknown-hosts) | list | `[]` | hot |
| [`state.backend`](#statebackend) | string | `memory` | restart required |
| [`state.postgres.connect-timeout`](#statepostgresconnect-timeout) | duration | `15s` | restart required |
| [`state.postgres.dsn`](#statepostgresdsn) | secret-ref | empty | restart required |
| [`state.postgres.max-conns`](#statepostgresmax-conns) | int | `16` | restart required |
| [`state.sqlite.allow-network-filesystem`](#statesqliteallow-network-filesystem) | bool | `false` | restart required |
| [`state.sqlite.path`](#statesqlitepath) | string | `""` | restart required |
| [`tool-proxy.ca.cert-file`](#tool-proxycacert-file) | string | `""` | restart required |
| [`tool-proxy.ca.dir`](#tool-proxycadir) | string | `""` | restart required |
| [`tool-proxy.ca.key`](#tool-proxycakey) | secret-ref | empty | restart required |
| [`tool-proxy.ca.overlap`](#tool-proxycaoverlap) | duration | `168h0m0s` | restart required |
| [`tool-proxy.ca.rotate-before`](#tool-proxycarotate-before) | duration | `720h0m0s` | restart required |
| [`tool-proxy.ca.validity`](#tool-proxycavalidity) | duration | `17520h0m0s` | restart required |
| [`tool-proxy.listen`](#tool-proxylisten) | string | `""` | restart required |
| [`tool-proxy.tls-listen`](#tool-proxytls-listen) | string | `""` | restart required |
| [`tools.approval-timeout`](#toolsapproval-timeout) | duration | `15m0s` | restart required |
| [`tools.grant-default-ttl`](#toolsgrant-default-ttl) | duration | `15m0s` | restart required |
| [`tools.grant-max-ttl`](#toolsgrant-max-ttl) | duration | `8h0m0s` | restart required |
| [`tracing.endpoint`](#tracingendpoint) | string | `""` | restart required |
| [`tracing.sample-ratio`](#tracingsample-ratio) | float | `1` | restart required |
| [`valkey.addresses`](#valkeyaddresses) | list | `[]` | restart required |
| [`valkey.db`](#valkeydb) | int | `0` | restart required |
| [`valkey.password`](#valkeypassword) | secret-ref | empty | restart required |
| [`valkey.timeout`](#valkeytimeout) | duration | `5s` | restart required |
| [`valkey.tls`](#valkeytls) | bool | `false` | restart required |
| [`valkey.tls-ca-file`](#valkeytls-ca-file) | string | `""` | restart required |
| [`valkey.username`](#valkeyusername) | string | `""` | restart required |
| [`catalog.entries.<name>.*`](#catalogentriesname) | collection | empty | hot |
| [`databases.<name>.*`](#databasesname) | collection | empty | restart required |
| [`exec.commands.<name>.*`](#execcommandsname) | collection | empty | hot |
| [`gateway.callers.<name>.*`](#gatewaycallersname) | collection | empty | hot |
| [`mcp.servers.<name>.*`](#mcpserversname) | collection | empty | hot |
| [`notify.plugins.<name>.*`](#notifypluginsname) | collection | empty | restart required |
| [`providers.<name>.*`](#providersname) | collection | empty | hot |
| [`redaction.placeholder-keys.<name>.*`](#redactionplaceholder-keysname) | collection | empty | hot |
| [`restore.tools.<name>.*`](#restoretoolsname) | collection | empty | hot |
| [`stores.<name>.*`](#storesname) | collection | empty | restart required |
| [`tool-profiles.<name>.*`](#tool-profilesname) | collection | empty | hot |
| [`tool-proxy.capture-rules.<name>.*`](#tool-proxycapture-rulesname) | collection | empty | hot |

### `catalog.entries.<name>`

Catalog entries by logical name: ref, profiles, variants, prefix, template, hosts, placeholder, class, inject, tools, placeholder_format, aws_sigv4, client_certificate, ssh_key, ssh_certificate. References only, never values.

| | |
|---|---|
| Type | collection of named instances (names: lower-case words with dashes) |
| Environment | `SCRIM_CATALOG_ENTRIES` (JSON object of instances, replaces the collection); `SCRIM_CATALOG_ENTRIES_<NAME>_<FIELD>` for one field |
| Reload | hot |

### `databases.<name>`

Databases the auth proxies and the read-only database tool reach, by name: `kind` (postgres or mysql), `address` (host:port of the server), `user` and `password` (a reference) scrim logs in with, optional `database` (the only database the agent gets; default the one its client asks for), `listen` (unix:/path or host:port; default a Unix socket under $XDG_RUNTIME_DIR/scrim/db/<name>, or $TMPDIR/scrim-<uid>/db/<name> when $XDG_RUNTIME_DIR is unset), `listen-permissions` (octal, default 0600), `tls` (verify-full, the default, or insecure-plaintext, which weakens the protection of the session and the server's identity), `tls-ca` (PEM file; default the system roots), `tls-server-name`, `connect-timeout`, `tool` (false turns the read-only database tool off for this database), `query-timeout` (default 10s) and `query-max-rows` (default 1000).

| | |
|---|---|
| Type | collection of named instances (names: lower-case words with dashes) |
| Environment | `SCRIM_DATABASES` (JSON object of instances, replaces the collection); `SCRIM_DATABASES_<NAME>_<FIELD>` for one field |
| Required fields | `kind`, `address`, `user`, `password` |
| Secret fields | `password` (references; a literal is warned about) |
| Path fields | `listen`, `tls-ca` (a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables); `listen` only in a `unix:/path` value) |
| Reload | restart required |

### `exec.commands.<name>`

Commands the exec broker may run with secrets, by the name agents call them: `path` (absolute, required), `secrets` (globs over store references or catalog names whose values the command may receive; its allow list), `inject` (where placeholders are replaced: env, args, stdin; default env), `env-names` (globs of variables the agent may set), `env` (fixed variables, not secret), `dirs` (globs of working directories the agent may choose; default none, a fresh empty directory), `args` (regular expressions; the shell-quoted argument list must match one in full), `timeout`, `interpreter` (absolute path of the interpreter a script's #! line must name, for a `path` that is a script; the broker runs that interpreter with the script and refuses a script without it) and `read-only-dirs` (absolute directories the command and everything it starts can read but not write, bind-mounted read-only in a mount namespace of its own; Linux only, refused elsewhere).

| | |
|---|---|
| Type | collection of named instances (names: lower-case words with dashes) |
| Environment | `SCRIM_EXEC_COMMANDS` (JSON object of instances, replaces the collection); `SCRIM_EXEC_COMMANDS_<NAME>_<FIELD>` for one field |
| Required fields | `path`, `secrets` |
| Path fields | `interpreter`, `path`, `read-only-dirs` (a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables)) |
| Reload | hot |

### `gateway.callers.<name>`

Gateways that identify with a bearer token of their own, by name: `token` is a reference (env:, file:, cred: or a store reference, never a literal) to at least 16 bytes. A gateway sends it as `Authorization: Bearer` or `x-api-key`. It is accepted on the gateway listener only and allows redaction only; it joins the redaction set as one of scrim's own credentials.

| | |
|---|---|
| Type | collection of named instances (names: lower-case words with dashes) |
| Environment | `SCRIM_GATEWAY_CALLERS` (JSON object of instances, replaces the collection); `SCRIM_GATEWAY_CALLERS_<NAME>_<FIELD>` for one field |
| Required fields | `token` |
| Secret fields | `token` (references; literals rejected) |
| Reload | hot |

### `mcp.servers.<name>`

MCP servers scrim starts outside the agent's session and bridges into the agent's MCP configuration under `scrim run` (`scrim mcp bridge <name>`): `command` (absolute path, or a name looked up in exec.path; required), `args` (list), `env` (map), where an item or value is a plain string or `{secret: <reference>}` (store, env:, file: or cred: reference, resolved by scrim when the server starts), `network` (scrim: through scrim's forward proxy, the default; direct: the host's network without scrim's proxy), `display` (pass DISPLAY, WAYLAND_DISPLAY, XAUTHORITY and XDG_RUNTIME_DIR from the session's scrim run), `as` (scrim: scrim's own user, the default; exec-user: exec.user), `allow-tools`, `deny-tools` and `ask-tools` (globs over the server's tool names; default allow all, deny none, ask none). The name scrim is reserved.

| | |
|---|---|
| Type | collection of named instances (names: lower-case words with dashes) |
| Environment | `SCRIM_MCP_SERVERS` (JSON object of instances, replaces the collection); `SCRIM_MCP_SERVERS_<NAME>_<FIELD>` for one field |
| Required fields | `command` |
| Path fields | `command` (a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables)) |
| Reload | hot |

### `notify.plugins.<name>`

Notifier plugins by name (docs/plugins.md): `command` (absolute path of the plugin binary, owned by root or scrim's user and writable by no one else), `args`, `env` (the plugin's environment; never a credential), `options` (the plugin's own settings, validated by the plugin), `sha256` (pins the binary), `timeout` (per delivery, default 10s), `start-timeout` (default 5s), and the credential fields `token`, `password`, `secret` and `credentials` (references, resolved at every start and sent only to the plugin).

| | |
|---|---|
| Type | collection of named instances (names: lower-case words with dashes) |
| Environment | `SCRIM_NOTIFY_PLUGINS` (JSON object of instances, replaces the collection); `SCRIM_NOTIFY_PLUGINS_<NAME>_<FIELD>` for one field |
| Required fields | `command` |
| Secret fields | `token`, `password`, `secret`, `credentials` (references; a literal is warned about) |
| Path fields | `command` (a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables)) |
| Reload | restart required |

### `providers.<name>`

Cloud provider routes by name, each served at `/<name>` on the LLM base URL and for its provider host through the forward proxy. `kind` is `bedrock` (Amazon Bedrock runtime), `bedrock-mantle`, `anthropic-aws` (Claude Platform on AWS), `foundry` (Microsoft Foundry), `vertex` (Google Vertex AI) or `openai-compatible` (a self-hosted server speaking the OpenAI API, such as llama-server, Ollama or vLLM). `region` (AWS kinds, and the Vertex location) or `resource` (foundry) selects the endpoint, `upstream` overrides it; openai-compatible requires `upstream`, which may be `http://` only toward loopback or a private address. scrim authenticates every request itself after redaction and drops what the agent sent: `access-key-id`, `secret-access-key` and optional `session-token` sign with AWS SigV4 (AWS kinds); `api-key` sends a key (Bedrock and Claude Platform on AWS as a bearer token, Foundry as `api-key`); `service-account` (a JSON key file) or `metadata-server: true` mints Google access tokens (vertex); `tenant-id`, `client-id` and `client-secret` mint Entra ID tokens (foundry). `token-url` overrides the token endpoint. An openai-compatible route takes an optional `api-key` (a bearer token); without one, the agent's own authentication passes through. Credential fields are store references, never values. Provider routes are never chained.

| | |
|---|---|
| Type | collection of named instances (names: lower-case words with dashes) |
| Environment | `SCRIM_PROVIDERS` (JSON object of instances, replaces the collection); `SCRIM_PROVIDERS_<NAME>_<FIELD>` for one field |
| Required fields | `kind` |
| Reload | hot |

### `redaction.placeholder-keys.<name>`

Placeholder keys by name, each with `version` (1 to 255) and `key` (a reference to at least 16 bytes). The highest version is current; lower ones keep resolving placeholders made before a rotation. Every replica sharing conversations needs the same keys. Empty means a key generated once and kept in redaction.placeholder-key-dir.

| | |
|---|---|
| Type | collection of named instances (names: lower-case words with dashes) |
| Environment | `SCRIM_REDACTION_PLACEHOLDER_KEYS` (JSON object of instances, replaces the collection); `SCRIM_REDACTION_PLACEHOLDER_KEYS_<NAME>_<FIELD>` for one field |
| Required fields | `version`, `key` |
| Secret fields | `key` (references; a literal is warned about) |
| Reload | hot |

### `restore.tools.<name>`

Tool aliases by name: `role` (none, read, search, shell, edit, write, network), optional `name` (the tool name exactly as the model calls it, default the instance name), `command-field` for shell, `old-fields` and `new-fields` for edit. An alias overrides the built-in table.

| | |
|---|---|
| Type | collection of named instances (names: lower-case words with dashes) |
| Environment | `SCRIM_RESTORE_TOOLS` (JSON object of instances, replaces the collection); `SCRIM_RESTORE_TOOLS_<NAME>_<FIELD>` for one field |
| Required fields | `role` |
| Reload | hot |

### `stores.<name>`

Secret store instances by name. The name is the instance's reference scheme (`bao://...` for an instance named bao); `kind` picks the adapter, `aliases` adds schemes, `redact` lists references and prefixes loaded into the redaction set, `refresh.*` tunes refresh and outage handling, `labels` derives policy labels from the store's own labels (docs/policy.md, "Labels from stores"), and every other field is the adapter's own. See docs/stores.

| | |
|---|---|
| Type | collection of named instances (names: lower-case words with dashes) |
| Environment | `SCRIM_STORES` (JSON object of instances, replaces the collection); `SCRIM_STORES_<NAME>_<FIELD>` for one field |
| Required fields | `kind` |
| Secret fields | `token`, `role-id`, `secret-id`, `client-id`, `client-secret`, `password`, `unlock`, `age-identity`, `credentials`, `certificate`, `access-key-id`, `secret-access-key`, `jwt` (references; a literal is warned about) |
| Path fields | `auth.jwt.token-file`, `auth.kubeconfig`, `auth.kubernetes.token-file`, `auth.token-file`, `ca-file`, `root`, `tls.ca-file` (a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables)) |
| Reload | restart required |

### `tool-profiles.<name>`

Tool profiles by name: description, tools, requires, credentials (name, hosts, inject, required), params, env, unset, dirs, files (path, content), paths (home, generated), test (command, expect), notes. A name that matches a built-in profile overrides the fields it sets (params are merged key by key). Templates hold placeholders only, never values. See docs/cli-tools.md.

| | |
|---|---|
| Type | collection of named instances (names: lower-case words with dashes) |
| Environment | `SCRIM_TOOL_PROFILES` (JSON object of instances, replaces the collection); `SCRIM_TOOL_PROFILES_<NAME>_<FIELD>` for one field |
| Reload | hot |

### `tool-proxy.capture-rules.<name>`

Response capture rules by name: `hosts`, optional `methods`, `path` glob and `status` codes select the response; exactly one of `json-pointer` and `header` selects the field; `store-ref` is the store reference the value is written to. The agent receives the reference's placeholder instead.

| | |
|---|---|
| Type | collection of named instances (names: lower-case words with dashes) |
| Environment | `SCRIM_TOOL_PROXY_CAPTURE_RULES` (JSON object of instances, replaces the collection); `SCRIM_TOOL_PROXY_CAPTURE_RULES_<NAME>_<FIELD>` for one field |
| Required fields | `hosts`, `store-ref` |
| Reload | hot |

### admin

#### `admin.token`

Reference to the bearer token operators present on a TCP admin listener (admin.url http://host:port). Required for TCP; the Unix socket uses peer credentials instead. scrim approve and friends send it.

| | |
|---|---|
| Type | secret reference (`env:`, `file:`, `cred:` or a store reference; a literal is warned about) |
| Default | empty |
| Environment | `SCRIM_ADMIN_TOKEN` |
| Flag | none |
| Reload | restart required |

#### `admin.url`

Address of the scrim admin API for operator commands: unix:/path/to/socket or http(s)://host:port. Empty means unix:$XDG_RUNTIME_DIR/scrim/admin.sock, or unix:$TMPDIR/scrim-<uid>/admin.sock when $XDG_RUNTIME_DIR is unset (%TEMP%\scrim\admin.sock on Windows).

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_ADMIN_URL` |
| Flag | `--admin-url` |
| Reload | restart required |
| Path | in a `unix:/path` value, a leading `~/` and `${NAME}` after `unix:` are expanded, see [Paths and variables](#paths-and-variables) |

### api

#### `api.group`

Group (name or ID) the API socket belongs to, so members can connect with api.permissions 0660. scrim must be a member. Empty keeps the group of the process.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_API_GROUP` |
| Flag | none |
| Reload | restart required |

#### `api.permissions`

Permission bits of the API socket, octal. Widen (for example 0660) only to let agents running as other local users connect; their identity still comes from peer credentials.

| | |
|---|---|
| Type | string |
| Default | `0600` |
| Environment | `SCRIM_API_PERMISSIONS` |
| Flag | none |
| Reload | restart required |

#### `api.socket`

Unix socket of the local agent API. Empty uses $XDG_RUNTIME_DIR/scrim/api.sock, or $TMPDIR/scrim-<uid>/api.sock when $XDG_RUNTIME_DIR is unset (%TEMP%\scrim\api.sock on Windows).

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_API_SOCKET` |
| Flag | `--api-socket` |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

### approvals

#### `approvals.listen`

TCP address that serves only the decision-link endpoint, for approvals.public-url to point at (usually through a TLS reverse proxy). Empty means decision links are served on the admin listener only.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_APPROVALS_LISTEN` |
| Flag | `--approvals-listen` |
| Reload | restart required |

#### `approvals.poll-interval`

How often a waiting operation re-reads its approval from the state backend; bounds how long a decision recorded on another replica takes to release it when no event announces it (events.backend).

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `1s` |
| Environment | `SCRIM_APPROVALS_POLL_INTERVAL` |
| Flag | none |
| Reload | hot |

#### `approvals.public-url`

Base URL under which the decision endpoint is reachable from approvers' devices, for example https://scrim.example.org. Empty means notifiers get no decision links and approvals are decided with scrim approve.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_APPROVALS_PUBLIC_URL` |
| Flag | none |
| Reload | hot |

#### `approvals.signing-key`

Reference to the key (at least 32 bytes) that signs decision links, shared by every replica. Empty means a random key per process: links stop working on restart and on other replicas.

| | |
|---|---|
| Type | secret reference (`env:`, `file:`, `cred:` or a store reference; a literal is warned about) |
| Default | empty |
| Environment | `SCRIM_APPROVALS_SIGNING_KEY` |
| Flag | none |
| Reload | hot |

#### `approvals.timeout`

How long an approval waits for a decision before it is denied. A rule's approval.timeout overrides it. The default stays below the two minutes an agent's shell tool commonly waits for a command (Claude Code's BASH_DEFAULT_TIMEOUT_MS), so an answer given late still reaches the waiting command.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `1m30s` |
| Environment | `SCRIM_APPROVALS_TIMEOUT` |
| Flag | `--approvals-timeout` |
| Reload | hot |

### audit

#### `audit.kafka.batch-size`

How many audit entries one write to the kafka sink carries at most.

| | |
|---|---|
| Type | int |
| Default | `500` |
| Environment | `SCRIM_AUDIT_KAFKA_BATCH_SIZE` |
| Flag | none |
| Reload | restart required |

#### `audit.kafka.brokers`

Seed brokers (host:port) of the Kafka (or Redpanda) cluster of the kafka audit sink.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `[]` |
| Environment | `SCRIM_AUDIT_KAFKA_BROKERS` |
| Flag | none |
| Reload | restart required |

#### `audit.kafka.password`

Reference to the SASL password of the kafka audit sink.

| | |
|---|---|
| Type | secret reference (`env:`, `file:`, `cred:` or a store reference; literals rejected) |
| Default | empty |
| Environment | `SCRIM_AUDIT_KAFKA_PASSWORD` |
| Flag | none |
| Reload | restart required |

#### `audit.kafka.policy`

What happens when the kafka sink's queue is full because the sink is slow or down: block makes the audited operation wait up to audit.kafka.timeout and then refuses it; drop lets it through and counts the entry in scrim_audit_sink_dropped_total (it stays in the database audit log). Never silent either way.

| | |
|---|---|
| Type | string |
| Default | `drop` |
| Environment | `SCRIM_AUDIT_KAFKA_POLICY` |
| Flag | none |
| Reload | restart required |
| Values | `block`, `drop` |

#### `audit.kafka.queue-size`

How many audit entries wait for the kafka sink at most.

| | |
|---|---|
| Type | int |
| Default | `10000` |
| Environment | `SCRIM_AUDIT_KAFKA_QUEUE_SIZE` |
| Flag | none |
| Reload | restart required |

#### `audit.kafka.sasl-mechanism`

SASL mechanism of the kafka audit sink; plain needs audit.kafka.tls.

| | |
|---|---|
| Type | string |
| Default | `none` |
| Environment | `SCRIM_AUDIT_KAFKA_SASL_MECHANISM` |
| Flag | none |
| Reload | restart required |
| Values | `none`, `plain`, `scram-sha-256`, `scram-sha-512` |

#### `audit.kafka.timeout`

With audit.kafka.policy block, how long an audited operation waits for room in the kafka queue before it is refused.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `5s` |
| Environment | `SCRIM_AUDIT_KAFKA_TIMEOUT` |
| Flag | none |
| Reload | restart required |

#### `audit.kafka.tls`

Connect to the Kafka brokers over TLS, verified against the system roots or audit.kafka.tls-ca-file.

| | |
|---|---|
| Type | bool |
| Default | `false` |
| Environment | `SCRIM_AUDIT_KAFKA_TLS` |
| Flag | none |
| Reload | restart required |

#### `audit.kafka.tls-ca-file`

PEM file of the certificate authorities that sign the Kafka broker certificates; empty uses the system roots.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_AUDIT_KAFKA_TLS_CA_FILE` |
| Flag | none |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

#### `audit.kafka.topic`

Topic the kafka audit sink produces to. Records are keyed by agent, so one agent's entries stay in order on one partition.

| | |
|---|---|
| Type | string |
| Default | `scrim-audit` |
| Environment | `SCRIM_AUDIT_KAFKA_TOPIC` |
| Flag | none |
| Reload | restart required |

#### `audit.kafka.username`

SASL user of the kafka audit sink.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_AUDIT_KAFKA_USERNAME` |
| Flag | none |
| Reload | restart required |

#### `audit.kafka.write-timeout`

How long one write to the kafka sink may take before it counts as failed and is retried.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `10s` |
| Environment | `SCRIM_AUDIT_KAFKA_WRITE_TIMEOUT` |
| Flag | none |
| Reload | restart required |

#### `audit.loki.batch-size`

How many audit entries one write to the loki sink carries at most.

| | |
|---|---|
| Type | int |
| Default | `500` |
| Environment | `SCRIM_AUDIT_LOKI_BATCH_SIZE` |
| Flag | none |
| Reload | restart required |

#### `audit.loki.labels`

Extra static stream labels for audit entries in Loki, added to service_name=scrim and source=audit. Keep them low-cardinality; per-entry fields are in the JSON line.

| | |
|---|---|
| Type | map of strings (env: JSON object or `k=v,k2=v2`; one entry: variable plus `_ENTRY`) |
| Default | `{}` |
| Environment | `SCRIM_AUDIT_LOKI_LABELS` |
| Flag | none |
| Reload | restart required |

#### `audit.loki.password`

Reference to the basic auth password (or bearer token with an empty audit.loki.username) of the loki audit sink.

| | |
|---|---|
| Type | secret reference (`env:`, `file:`, `cred:` or a store reference; literals rejected) |
| Default | empty |
| Environment | `SCRIM_AUDIT_LOKI_PASSWORD` |
| Flag | none |
| Reload | restart required |

#### `audit.loki.policy`

What happens when the loki sink's queue is full because the sink is slow or down: block makes the audited operation wait up to audit.loki.timeout and then refuses it; drop lets it through and counts the entry in scrim_audit_sink_dropped_total (it stays in the database audit log). Never silent either way.

| | |
|---|---|
| Type | string |
| Default | `drop` |
| Environment | `SCRIM_AUDIT_LOKI_POLICY` |
| Flag | none |
| Reload | restart required |
| Values | `block`, `drop` |

#### `audit.loki.queue-size`

How many audit entries wait for the loki sink at most.

| | |
|---|---|
| Type | int |
| Default | `10000` |
| Environment | `SCRIM_AUDIT_LOKI_QUEUE_SIZE` |
| Flag | none |
| Reload | restart required |

#### `audit.loki.tenant`

Loki tenant (X-Scope-OrgID) for the loki audit sink; empty for a single-tenant Loki.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_AUDIT_LOKI_TENANT` |
| Flag | none |
| Reload | restart required |

#### `audit.loki.timeout`

With audit.loki.policy block, how long an audited operation waits for room in the loki queue before it is refused.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `5s` |
| Environment | `SCRIM_AUDIT_LOKI_TIMEOUT` |
| Flag | none |
| Reload | restart required |

#### `audit.loki.url`

Base URL of Loki (or a compatible push endpoint) for the loki audit sink; entries are pushed to <url>/loki/api/v1/push.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_AUDIT_LOKI_URL` |
| Flag | none |
| Reload | restart required |

#### `audit.loki.username`

Basic auth user for the loki audit sink; empty for none.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_AUDIT_LOKI_USERNAME` |
| Flag | none |
| Reload | restart required |

#### `audit.loki.write-timeout`

How long one write to the loki sink may take before it counts as failed and is retried.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `10s` |
| Environment | `SCRIM_AUDIT_LOKI_WRITE_TIMEOUT` |
| Flag | none |
| Reload | restart required |

#### `audit.otlp.batch-size`

How many audit entries one write to the otlp sink carries at most.

| | |
|---|---|
| Type | int |
| Default | `500` |
| Environment | `SCRIM_AUDIT_OTLP_BATCH_SIZE` |
| Flag | none |
| Reload | restart required |

#### `audit.otlp.endpoint`

OTLP/HTTP logs endpoint of the otlp audit sink, a collector or a backend that takes OTLP logs: http(s)://host:4318 (the /v1/logs path is added unless the URL has a path).

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_AUDIT_OTLP_ENDPOINT` |
| Flag | none |
| Reload | restart required |

#### `audit.otlp.policy`

What happens when the otlp sink's queue is full because the sink is slow or down: block makes the audited operation wait up to audit.otlp.timeout and then refuses it; drop lets it through and counts the entry in scrim_audit_sink_dropped_total (it stays in the database audit log). Never silent either way.

| | |
|---|---|
| Type | string |
| Default | `drop` |
| Environment | `SCRIM_AUDIT_OTLP_POLICY` |
| Flag | none |
| Reload | restart required |
| Values | `block`, `drop` |

#### `audit.otlp.queue-size`

How many audit entries wait for the otlp sink at most.

| | |
|---|---|
| Type | int |
| Default | `10000` |
| Environment | `SCRIM_AUDIT_OTLP_QUEUE_SIZE` |
| Flag | none |
| Reload | restart required |

#### `audit.otlp.timeout`

With audit.otlp.policy block, how long an audited operation waits for room in the otlp queue before it is refused.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `5s` |
| Environment | `SCRIM_AUDIT_OTLP_TIMEOUT` |
| Flag | none |
| Reload | restart required |

#### `audit.otlp.token`

Reference to a bearer token sent to the otlp audit sink; empty for none.

| | |
|---|---|
| Type | secret reference (`env:`, `file:`, `cred:` or a store reference; literals rejected) |
| Default | empty |
| Environment | `SCRIM_AUDIT_OTLP_TOKEN` |
| Flag | none |
| Reload | restart required |

#### `audit.otlp.write-timeout`

How long one write to the otlp sink may take before it counts as failed and is retried.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `10s` |
| Environment | `SCRIM_AUDIT_OTLP_WRITE_TIMEOUT` |
| Flag | none |
| Reload | restart required |

#### `audit.sinks`

Where audit entries go: db (the state backend's audit log, always written, in the transaction of the change it records) plus any of otlp, loki and kafka, each fed from its own bounded queue with the backpressure policy audit.<sink>.policy.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `["db"]` |
| Environment | `SCRIM_AUDIT_SINKS` |
| Flag | none |
| Reload | restart required |

### catalog

#### `catalog.environment`

Catalog environment that selects per-environment references.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_CATALOG_ENVIRONMENT` |
| Flag | `--catalog-environment` |
| Reload | hot |

#### `catalog.files`

Catalog files to load, in order. Each is a YAML document with `kind: Catalog` and an `entries` map. Reloaded when they change.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `[]` |
| Environment | `SCRIM_CATALOG_FILES` |
| Flag | none |
| Reload | hot |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

#### `catalog.metadata-from`

Store prefixes (for example bao://kv/agents) whose secrets' metadata labels are read as catalog entries.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `[]` |
| Environment | `SCRIM_CATALOG_METADATA_FROM` |
| Flag | none |
| Reload | hot |

#### `catalog.metadata-prefix`

Prefix of the store metadata keys read as catalog bindings: <prefix>hosts, <prefix>placeholder, <prefix>profiles, <prefix>name, <prefix>class, <prefix>field.

| | |
|---|---|
| Type | string |
| Default | `scrim.` |
| Environment | `SCRIM_CATALOG_METADATA_PREFIX` |
| Flag | none |
| Reload | hot |

#### `catalog.profile`

Catalog profile (for example dev or prod) that selects per-profile references.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_CATALOG_PROFILE` |
| Flag | `--catalog-profile` |
| Reload | hot |

#### `catalog.reload-interval`

How often catalog files are checked for changes.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `5s` |
| Environment | `SCRIM_CATALOG_RELOAD_INTERVAL` |
| Flag | none |
| Reload | hot |

### config

#### `config.strict`

Reject config files containing keys scrim does not know. When false, unknown keys are reported as warnings instead.

| | |
|---|---|
| Type | bool |
| Default | `true` |
| Environment | `SCRIM_CONFIG_STRICT` |
| Flag | none |
| Reload | hot |

#### `config.watch`

Reload the configuration when a config file or an included file changes. SIGHUP also triggers a reload on Unix; Windows has no SIGHUP, so a change the watch misses there applies after a restart.

| | |
|---|---|
| Type | bool |
| Default | `true` |
| Environment | `SCRIM_CONFIG_WATCH` |
| Flag | none |
| Reload | hot |

### dataplane

#### `dataplane.memory-lock`

Lock the data plane's memory so values are never swapped: auto locks when the memlock limit is unlimited and warns otherwise; require refuses to start without it.

| | |
|---|---|
| Type | string |
| Default | `auto` |
| Environment | `SCRIM_DATAPLANE_MEMORY_LOCK` |
| Flag | none |
| Reload | restart required |
| Values | `auto`, `require` |

#### `dataplane.path`

Path of a scrim-dataplane binary to run instead of the embedded one. For development builds; release builds embed it.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_DATAPLANE_PATH` |
| Flag | none |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

#### `dataplane.push-debounce`

How long the control plane waits after a store, catalog, configuration or policy change before it pushes a new snapshot, so bursts of changes become one push.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `200ms` |
| Environment | `SCRIM_DATAPLANE_PUSH_DEBOUNCE` |
| Flag | none |
| Reload | hot |

#### `dataplane.restart-max-backoff`

Longest wait between data plane restarts after repeated crashes.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `30s` |
| Environment | `SCRIM_DATAPLANE_RESTART_MAX_BACKOFF` |
| Flag | none |
| Reload | hot |

#### `dataplane.start-timeout`

How long the data plane may take to start and answer the handshake.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `10s` |
| Environment | `SCRIM_DATAPLANE_START_TIMEOUT` |
| Flag | none |
| Reload | hot |

#### `dataplane.upstream-ca-file`

PEM bundle of extra root certificates the data plane trusts for upstream TLS, in the LLM proxy and the tool proxy (private API hosts, a corporate TLS-inspecting proxy). The system roots stay trusted. A file that is set but unreadable, or holds no certificate, stops the data plane from starting. Empty means the system roots only.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_DATAPLANE_UPSTREAM_CA_FILE` |
| Flag | none |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

### deployment

#### `deployment.replicas`

How many control plane replicas share this configuration and state. More than 1 needs a shared state backend (state.backend postgres), a shared events backend (events.backend postgres, valkey or nats) and redaction.placeholder-keys; start-up fails otherwise.

| | |
|---|---|
| Type | int |
| Default | `1` |
| Environment | `SCRIM_DEPLOYMENT_REPLICAS` |
| Flag | none |
| Reload | restart required |

### edge-forwarder

#### `edge-forwarder.api-socket`

Unix socket the forwarder serves the agent API on, the exec broker included (point SCRIM_API_SOCKET at it). Empty serves none.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_EDGE_FORWARDER_API_SOCKET` |
| Flag | `--edge-forwarder-api-socket` |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

#### `edge-forwarder.ca-file`

PEM file of the edge CA the central scrim's certificate must chain to (never the interception CA). No system roots are used.

| | |
|---|---|
| Type | string |
| Default | `/etc/scrim/edge-trust/scrim-edge-ca.pem` |
| Environment | `SCRIM_EDGE_FORWARDER_CA_FILE` |
| Flag | `--edge-forwarder-ca-file` |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

#### `edge-forwarder.central`

host:port of the central scrim's edge listener (edge.listen).

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_EDGE_FORWARDER_CENTRAL` |
| Flag | `--edge-forwarder-central` |
| Reload | restart required |

#### `edge-forwarder.client-cert-file`

PEM client certificate (chain) the forwarder presents to the central scrim instead of a service account token, for a central scrim with identity.client-certificates. Read again for every connection, so a rotated certificate is used at once. Needs edge-forwarder.client-key-file.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_EDGE_FORWARDER_CLIENT_CERT_FILE` |
| Flag | `--edge-forwarder-client-cert-file` |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

#### `edge-forwarder.client-key-file`

PEM private key of edge-forwarder.client-cert-file. It stays in the pod: the TLS handshake proves the forwarder holds it.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_EDGE_FORWARDER_CLIENT_KEY_FILE` |
| Flag | `--edge-forwarder-client-key-file` |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

#### `edge-forwarder.connect-timeout`

How long the forwarder waits for the central scrim before it refuses the local connection.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `10s` |
| Environment | `SCRIM_EDGE_FORWARDER_CONNECT_TIMEOUT` |
| Flag | none |
| Reload | restart required |

#### `edge-forwarder.databases`

Databases to forward: the central scrim's database name to a loopback address in the pod (app: 127.0.0.1:5432).

| | |
|---|---|
| Type | map of strings (env: JSON object or `k=v,k2=v2`; one entry: variable plus `_ENTRY`) |
| Default | `{}` |
| Environment | `SCRIM_EDGE_FORWARDER_DATABASES` |
| Flag | none |
| Reload | restart required |

#### `edge-forwarder.server-name`

Name the central scrim's certificate is verified for. Empty takes the host of edge-forwarder.central.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_EDGE_FORWARDER_SERVER_NAME` |
| Flag | `--edge-forwarder-server-name` |
| Reload | restart required |

#### `edge-forwarder.socket-permissions`

Permission bits of the forwarder's Unix sockets, octal. The default lets the agent's containers, which run as other users, connect; the sockets live in a volume only this pod mounts.

| | |
|---|---|
| Type | string |
| Default | `0666` |
| Environment | `SCRIM_EDGE_FORWARDER_SOCKET_PERMISSIONS` |
| Flag | none |
| Reload | restart required |

#### `edge-forwarder.ssh-agent-socket`

Unix socket the forwarder serves the ssh-agent on (point SSH_AUTH_SOCK at it). Empty serves none.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_EDGE_FORWARDER_SSH_AGENT_SOCKET` |
| Flag | `--edge-forwarder-ssh-agent-socket` |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

#### `edge-forwarder.token-file`

Projected service account token for scrim's audience, read again for every connection and sent to the central scrim only.

| | |
|---|---|
| Type | string |
| Default | `/var/run/secrets/scrim/token` |
| Environment | `SCRIM_EDGE_FORWARDER_TOKEN_FILE` |
| Flag | `--edge-forwarder-token-file` |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

### edge

#### `edge.ca.cert-file`

PEM certificate of an operator-supplied edge CA, used together with edge.ca.key. It must have its own key, not the interception CA's, and its name constraints, if any, must allow edge.server-names. Never rotated by scrim.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_EDGE_CA_CERT_FILE` |
| Flag | none |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

#### `edge.ca.dir`

Directory of the generated edge CA, which issues only the edge listener's certificate. Empty means $XDG_STATE_HOME/scrim/edge-ca (~/.local/state/scrim/edge-ca). Created with mode 0700. Never the interception CA's directory.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_EDGE_CA_DIR` |
| Flag | none |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

#### `edge.ca.key`

Reference to the PKCS#8 PEM private key of the operator-supplied edge CA in edge.ca.cert-file (env:, file:, cred: or a store reference). Empty means scrim generates and rotates its own edge CA.

| | |
|---|---|
| Type | secret reference (`env:`, `file:`, `cred:` or a store reference; literals rejected) |
| Default | empty |
| Environment | `SCRIM_EDGE_CA_KEY` |
| Flag | none |
| Reload | restart required |

#### `edge.legacy-interception-certificate`

For an upgrade window: a forwarder that does not announce the edge CA (one from scrim 1.0, which trusts the interception CA) gets a listener certificate issued by the interception CA instead of the edge CA, so agent pods started before the upgrade keep working until they are restarted. Forwarders that announce the edge CA always get the edge CA's certificate. Turn it off once every agent pod runs the new forwarder.

| | |
|---|---|
| Type | bool |
| Default | `false` |
| Environment | `SCRIM_EDGE_LEGACY_INTERCEPTION_CERTIFICATE` |
| Flag | none |
| Reload | restart required |
| Weakening | **yes**: logged at start-up and on reload while active, listed in `scrim status` |

#### `edge.listen`

Address of the edge listener the forwarders in agent pods connect to (TLS; callers present a Kubernetes service account token). Empty turns it off. Needs identity.kubernetes.enabled and edge.server-names.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_EDGE_LISTEN` |
| Flag | `--edge-listen` |
| Reload | restart required |

#### `edge.server-names`

Host names and IP addresses the edge listener's certificate carries, signed by the edge CA (edge.ca.*), which the forwarders trust and nothing else does. A generated edge CA is name-constrained to these. Required with edge.listen.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `[]` |
| Environment | `SCRIM_EDGE_SERVER_NAMES` |
| Flag | none |
| Reload | restart required |

### entry

#### `entry.listen`

Loopback address of the page where a human enters a value for secret_ask_human. Port 0 picks a free port.

| | |
|---|---|
| Type | string |
| Default | `127.0.0.1:0` |
| Environment | `SCRIM_ENTRY_LISTEN` |
| Flag | none |
| Reload | restart required |

### events

#### `events.backend`

How replicas learn about state changes made elsewhere (approval decisions, grant and session changes, break-glass, configuration reloads). local reads the outbox every events.poll-interval and serves one process; postgres adds LISTEN/NOTIFY on the state database (needs state.backend postgres); valkey and nats publish a wake-up on a Valkey channel (valkey.*) or a NATS subject (nats.*). Every backend delivers from the outbox, so a lost wake-up costs latency, never an event. One of postgres, valkey or nats is required when deployment.replicas is more than 1.

| | |
|---|---|
| Type | string |
| Default | `local` |
| Environment | `SCRIM_EVENTS_BACKEND` |
| Flag | `--events-backend` |
| Reload | restart required |
| Values | `local`, `postgres`, `valkey`, `nats` |

#### `events.nats.subject`

NATS subject the nats events backend publishes and subscribes to. Replicas of one deployment share it; two deployments on one NATS account need different subjects.

| | |
|---|---|
| Type | string |
| Default | `scrim.events` |
| Environment | `SCRIM_EVENTS_NATS_SUBJECT` |
| Flag | none |
| Reload | restart required |

#### `events.poll-interval`

How often the outbox is read when nothing announces new events: always with events.backend local, and while the postgres listener or the valkey or nats subscription is disconnected. It bounds how long a change made on another replica takes to arrive then.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `1s` |
| Environment | `SCRIM_EVENTS_POLL_INTERVAL` |
| Flag | none |
| Reload | restart required |

#### `events.valkey.channel`

Valkey channel the valkey events backend publishes and subscribes to. Replicas of one deployment share it; two deployments on one Valkey need different channels.

| | |
|---|---|
| Type | string |
| Default | `scrim:events` |
| Environment | `SCRIM_EVENTS_VALKEY_CHANNEL` |
| Flag | none |
| Reload | restart required |

### exec

#### `exec.allow-same-user`

Run brokered commands even when they would run as the calling agent's own user. That user can read the command's environment and memory (/proc/<pid>/environ, ptrace), so the agent can read the injected secret. For single-user development only.

| | |
|---|---|
| Type | bool |
| Default | `false` |
| Environment | `SCRIM_EXEC_ALLOW_SAME_USER` |
| Flag | none |
| Reload | hot |
| Weakening | **yes**: logged at start-up and on reload while active, listed in `scrim status` |

#### `exec.max-output`

Largest standard output or standard error, in bytes, a brokered command may return. A stream above it is withheld entirely, never cut, because a cut could split a secret past redaction.

| | |
|---|---|
| Type | int |
| Default | `1048576` |
| Environment | `SCRIM_EXEC_MAX_OUTPUT` |
| Flag | none |
| Reload | hot |

#### `exec.path`

PATH of brokered commands, and the directories a command that is not in exec.commands is looked up in. The agent's PATH is never used.

| | |
|---|---|
| Type | string |
| Default | `/usr/local/bin:/usr/bin:/bin` |
| Environment | `SCRIM_EXEC_PATH` |
| Flag | none |
| Reload | hot |

#### `exec.timeout`

Longest a brokered command may run; a call can ask for less. The process group is killed when it runs out.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `2m0s` |
| Environment | `SCRIM_EXEC_TIMEOUT` |
| Flag | none |
| Reload | hot |

#### `exec.user`

User name or numeric ID brokered commands run as, with that user's primary group and no supplementary groups. Empty runs them as scrim's own user. scrim needs the right to switch users (root or CAP_SETUID and CAP_SETGID) when it is set. A command never runs as root or as the calling agent's user.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_EXEC_USER` |
| Flag | none |
| Reload | hot |

### gateway

#### `gateway.enabled`

Serve the guardrail endpoint LLM gateways call (LiteLLM's Generic Guardrail API, Portkey's webhook guardrail, agentgateway's guardrail webhook) on gateway.listen. Off: nothing listens. Starting with it on and no way to identify a gateway (gateway.callers, identity.kubernetes.enabled, or gateway.tls with identity.client-certificates.enabled) is an error.

| | |
|---|---|
| Type | bool |
| Default | `false` |
| Environment | `SCRIM_GATEWAY_ENABLED` |
| Flag | `--gateway-enabled` |
| Reload | restart required |

#### `gateway.listen`

Address of the gateway guardrail listener. A non-loopback address needs gateway.tls.cert-file: a gateway's credential never crosses a network in clear text.

| | |
|---|---|
| Type | string |
| Default | `127.0.0.1:9799` |
| Environment | `SCRIM_GATEWAY_LISTEN` |
| Flag | `--gateway-listen` |
| Reload | restart required |

#### `gateway.max-body-size`

Largest guardrail request body in bytes. A larger one is blocked, never passed through. One text in it may be at most 3 MiB, the redactor's own limit.

| | |
|---|---|
| Type | int |
| Default | `8388608` |
| Environment | `SCRIM_GATEWAY_MAX_BODY_SIZE` |
| Flag | none |
| Reload | restart required |

#### `gateway.timeout`

How long redacting one guardrail request may take before scrim answers that the request is blocked. Keep it below the gateway's own timeout for the guardrail call.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `10s` |
| Environment | `SCRIM_GATEWAY_TIMEOUT` |
| Flag | none |
| Reload | restart required |

#### `gateway.tls.cert-file`

PEM certificate chain the gateway listener presents (end entity first). Set with gateway.tls.key to serve TLS 1.3; then a gateway may also identify with a client certificate (identity.client-certificates). Empty serves plain HTTP, on a loopback address only.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_GATEWAY_TLS_CERT_FILE` |
| Flag | none |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

#### `gateway.tls.key`

Reference to the PEM private key of gateway.tls.cert-file (file:, env:, cred: or a store reference). One of scrim's own credentials: redacted from provider traffic and never logged.

| | |
|---|---|
| Type | secret reference (`env:`, `file:`, `cred:` or a store reference; literals rejected) |
| Default | empty |
| Environment | `SCRIM_GATEWAY_TLS_KEY` |
| Flag | none |
| Reload | restart required |

### grants

#### `grants.default-ttl`

Grant duration when neither the rule nor the approver chooses one.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `30m0s` |
| Environment | `SCRIM_GRANTS_DEFAULT_TTL` |
| Flag | none |
| Reload | hot |

#### `grants.max-ttl`

Longest grant any rule or approver can create. A rule's grant.max_ttl can only lower it.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `8h0m0s` |
| Environment | `SCRIM_GRANTS_MAX_TTL` |
| Flag | none |
| Reload | hot |

### identity

#### `identity.client-certificates.agents`

Agents by client certificate: agent name to space-separated selectors spiffe:ID, cn:NAME, dns:NAME, uri:URI, email:ADDRESS (globs allowed, * does not cross /), scope:SCOPE, label:K=V. A certificate no rule maps follows identity.client-certificates.unmapped.

| | |
|---|---|
| Type | map of strings (env: JSON object or `k=v,k2=v2`; one entry: variable plus `_ENTRY`) |
| Default | `{}` |
| Environment | `SCRIM_IDENTITY_CLIENT_CERTIFICATES_AGENTS` |
| Flag | none |
| Reload | restart required |

#### `identity.client-certificates.ca`

Trust anchors client certificates must chain to: a PEM bundle of CA certificates, as a reference (file:/path, env:NAME, cred:NAME or a store reference such as bao://kv/pki#ca). No system roots are used.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_IDENTITY_CLIENT_CERTIFICATES_CA` |
| Flag | none |
| Reload | restart required |

#### `identity.client-certificates.crl-files`

Certificate revocation lists (PEM or DER files) checked for every client certificate. With any set, a certificate whose issuer has no current CRL among them is refused unless OCSP answers for it, and so is every certificate of an issuer whose CRL is past its next update. Empty, without OCSP, checks no revocation: use short-lived certificates.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `[]` |
| Environment | `SCRIM_IDENTITY_CLIENT_CERTIFICATES_CRL_FILES` |
| Flag | none |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

#### `identity.client-certificates.enabled`

Identify callers by the client certificate they present on scrim's TLS listeners (proxy.tls-listen, proxy.forward-tls-listen, tool-proxy.tls-listen and edge.listen). Needs identity.client-certificates.ca.

| | |
|---|---|
| Type | bool |
| Default | `false` |
| Environment | `SCRIM_IDENTITY_CLIENT_CERTIFICATES_ENABLED` |
| Flag | none |
| Reload | restart required |

#### `identity.client-certificates.listener-cert-file`

PEM certificate (end entity first, then intermediates) scrim's TLS proxy listeners present instead of one its CA issues, so agents need not trust scrim's CA for them. Needs identity.client-certificates.listener-key. Read again every identity.client-certificates.refresh: a certificate renewed in place is used for new connections; one that does not parse, does not match the key or has expired is not, and the one in force stays.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_IDENTITY_CLIENT_CERTIFICATES_LISTENER_CERT_FILE` |
| Flag | none |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

#### `identity.client-certificates.listener-key`

Reference to the PEM private key of identity.client-certificates.listener-cert-file (file:, env:, cred: or a store reference), resolved again every identity.client-certificates.refresh. One of scrim's own credentials: redacted from provider traffic and never logged.

| | |
|---|---|
| Type | secret reference (`env:`, `file:`, `cred:` or a store reference; a literal is warned about) |
| Default | empty |
| Environment | `SCRIM_IDENTITY_CLIENT_CERTIFICATES_LISTENER_KEY` |
| Flag | none |
| Reload | restart required |

#### `identity.client-certificates.ocsp.cache-size`

How many OCSP responses are kept, each until its next update. When full, expired responses go first, then the ones that expire soonest.

| | |
|---|---|
| Type | int |
| Default | `10000` |
| Environment | `SCRIM_IDENTITY_CLIENT_CERTIFICATES_OCSP_CACHE_SIZE` |
| Flag | none |
| Reload | restart required |

#### `identity.client-certificates.ocsp.enabled`

Ask the issuer's OCSP responder whether each client certificate is revoked before its connection is served. The control plane fetches and verifies the responses, through network.upstream-proxy, and keeps each until its next update. Off: only CRLs are checked.

| | |
|---|---|
| Type | bool |
| Default | `false` |
| Environment | `SCRIM_IDENTITY_CLIENT_CERTIFICATES_OCSP_ENABLED` |
| Flag | none |
| Reload | restart required |

#### `identity.client-certificates.ocsp.responder`

OCSP responder URL used for every certificate instead of the one in its authority information access extension. Empty uses the certificate's own; a certificate without one is checked by CRL only. Responses must still be signed by the issuer or a responder it delegated to.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_IDENTITY_CLIENT_CERTIFICATES_OCSP_RESPONDER` |
| Flag | none |
| Reload | restart required |

#### `identity.client-certificates.ocsp.timeout`

How long one OCSP request may take. Requests for one chain run in parallel. At most 10s.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `5s` |
| Environment | `SCRIM_IDENTITY_CLIENT_CERTIFICATES_OCSP_TIMEOUT` |
| Flag | none |
| Reload | restart required |

#### `identity.client-certificates.ocsp.unreachable`

What happens when an OCSP check gets no valid answer (responder unreachable or past ocsp.timeout, an HTTP or OCSP error status, a response that does not verify, or one past its next update): fail-closed refuses the certificate unless a current CRL from its issuer covers it; soft-fail accepts it and logs a warning, even when no CRL covers it. Either way a revoked answer refuses, and an unknown answer refuses unless a current CRL covers the certificate. A certificate that names no responder (and no ocsp.responder is set) is not asked and needs a current CRL.

| | |
|---|---|
| Type | string |
| Default | `fail-closed` |
| Environment | `SCRIM_IDENTITY_CLIENT_CERTIFICATES_OCSP_UNREACHABLE` |
| Flag | none |
| Reload | restart required |
| Values | `fail-closed`, `soft-fail` |

#### `identity.client-certificates.refresh`

How often the trust anchors and CRL files are read again. A new CRL applies to new connections within this bound.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `1m0s` |
| Environment | `SCRIM_IDENTITY_CLIENT_CERTIFICATES_REFRESH` |
| Flag | none |
| Reload | restart required |

#### `identity.client-certificates.revocation-scope`

Which certificates of a client's chain are checked for revocation (CRLs and OCSP): end-entity checks the client certificate only, chain checks every certificate below the trust anchor as well, so a revoked intermediate CA refuses the certificates it issued.

| | |
|---|---|
| Type | string |
| Default | `end-entity` |
| Environment | `SCRIM_IDENTITY_CLIENT_CERTIFICATES_REVOCATION_SCOPE` |
| Flag | none |
| Reload | restart required |
| Values | `end-entity`, `chain` |

#### `identity.client-certificates.server-names`

Host names and IP addresses the certificate of scrim's TLS proxy listeners carries, signed by scrim's CA. A client that sends no server name, or one not in the list, gets the address it connected to when that is listed, else the first name. Not used with identity.client-certificates.listener-cert-file.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `["localhost","127.0.0.1","::1"]` |
| Environment | `SCRIM_IDENTITY_CLIENT_CERTIFICATES_SERVER_NAMES` |
| Flag | none |
| Reload | restart required |

#### `identity.client-certificates.unmapped`

What a verified client certificate no identity.client-certificates.agents rule maps becomes: unknown treats it as an unknown caller, derive names the agent after its SPIFFE ID without the spiffe:// prefix (a certificate without one stays unknown).

| | |
|---|---|
| Type | string |
| Default | `unknown` |
| Environment | `SCRIM_IDENTITY_CLIENT_CERTIFICATES_UNMAPPED` |
| Flag | none |
| Reload | restart required |
| Values | `unknown`, `derive` |

#### `identity.issuer.insecure-http`

Allow an http:// identity.issuer.url on a host other than loopback. Anyone on the path between a store and scrim could then substitute signing keys, and the store would trust tokens they sign.

| | |
|---|---|
| Type | bool |
| Default | `false` |
| Environment | `SCRIM_IDENTITY_ISSUER_INSECURE_HTTP` |
| Flag | none |
| Reload | restart required |
| Weakening | **yes**: logged at start-up and on reload while active, listed in `scrim status` |

#### `identity.issuer.key-dir`

Directory of the issuer's generated signing keys and their rotation state. Empty means $XDG_STATE_HOME/scrim/issuer (~/.local/state/scrim/issuer). Created with mode 0700. Not used with identity.issuer.signing-keys.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_IDENTITY_ISSUER_KEY_DIR` |
| Flag | none |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

#### `identity.issuer.listen`

TCP address that serves the issuer's discovery document and JWKS, and nothing else. Required when identity.issuer.url is set.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_IDENTITY_ISSUER_LISTEN` |
| Flag | none |
| Reload | restart required |

#### `identity.issuer.rotate-every`

How often a generated signing key is replaced. The next key is published one period before it signs, and a replaced key stays published until the last token it signed has expired. At least 1h.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `24h0m0s` |
| Environment | `SCRIM_IDENTITY_ISSUER_ROTATE_EVERY` |
| Flag | none |
| Reload | restart required |

#### `identity.issuer.signing-keys`

Reference to operator-managed signing keys: one or more PKCS#8 PEM RSA private keys (2048 bits or more). The first signs and all are published, so replicas that share the reference agree on the JWKS. scrim does not rotate these; empty means scrim generates and rotates its own keys in identity.issuer.key-dir.

| | |
|---|---|
| Type | secret reference (`env:`, `file:`, `cred:` or a store reference; literals rejected) |
| Default | empty |
| Environment | `SCRIM_IDENTITY_ISSUER_SIGNING_KEYS` |
| Flag | none |
| Reload | restart required |

#### `identity.issuer.token-ttl`

Lifetime of each identity token, never past the end of the session it is minted for. Between 1m and 1h.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `10m0s` |
| Environment | `SCRIM_IDENTITY_ISSUER_TOKEN_TTL` |
| Flag | none |
| Reload | restart required |

#### `identity.issuer.url`

Issuer URL of the identity tokens scrim signs for agents (the iss claim). Stores and clouds fetch <url>/.well-known/openid-configuration and the JWKS it names from here, so it must reach identity.issuer.listen, usually through a TLS reverse proxy. https, or http on a loopback host; plain http elsewhere needs identity.issuer.insecure-http. Empty turns the issuer off.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_IDENTITY_ISSUER_URL` |
| Flag | none |
| Reload | restart required |

#### `identity.kubernetes.agents`

Agents by service account: agent name to space-separated selectors sa:NAMESPACE/NAME (globs allowed), scope:SCOPE, label:K=V. A service account no rule maps is an unknown caller, or the agent NAMESPACE/NAME with identity.kubernetes.unmapped: derive.

| | |
|---|---|
| Type | map of strings (env: JSON object or `k=v,k2=v2`; one entry: variable plus `_ENTRY`) |
| Default | `{}` |
| Environment | `SCRIM_IDENTITY_KUBERNETES_AGENTS` |
| Flag | none |
| Reload | restart required |

#### `identity.kubernetes.api-server`

Base URL of the Kubernetes API server for TokenReview. Empty uses the in-cluster address (KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT).

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_IDENTITY_KUBERNETES_API_SERVER` |
| Flag | none |
| Reload | restart required |

#### `identity.kubernetes.audience`

Audience an agent's projected service account token must carry. Tokens for any other audience, such as a pod's default API token, are refused.

| | |
|---|---|
| Type | string |
| Default | `scrim` |
| Environment | `SCRIM_IDENTITY_KUBERNETES_AUDIENCE` |
| Flag | none |
| Reload | restart required |

#### `identity.kubernetes.ca-file`

CA bundle that verifies the API server.

| | |
|---|---|
| Type | string |
| Default | `/var/run/secrets/kubernetes.io/serviceaccount/ca.crt` |
| Environment | `SCRIM_IDENTITY_KUBERNETES_CA_FILE` |
| Flag | none |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

#### `identity.kubernetes.cache-ttl`

How long a verified token is trusted before the cluster is asked again, capped at the token's expiry. A deleted pod or service account is refused within this bound.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `1m0s` |
| Environment | `SCRIM_IDENTITY_KUBERNETES_CACHE_TTL` |
| Flag | none |
| Reload | restart required |

#### `identity.kubernetes.enabled`

Identify in-cluster callers by projected service account tokens, verified with the TokenReview API. Pods send the token as the password of the proxy user k8s or as the value of x-scrim-session. On in the k8s profile.

| | |
|---|---|
| Type | bool |
| Default | `false` |
| Environment | `SCRIM_IDENTITY_KUBERNETES_ENABLED` |
| Flag | none |
| Reload | restart required |
| Profiles | k8s: `true` |

#### `identity.kubernetes.token-file`

scrim's own service account token, which authorises TokenReview calls (RBAC: create tokenreviews, for example by binding system:auth-delegator). Re-read on every call, since the kubelet rotates it.

| | |
|---|---|
| Type | string |
| Default | `/var/run/secrets/kubernetes.io/serviceaccount/token` |
| Environment | `SCRIM_IDENTITY_KUBERNETES_TOKEN_FILE` |
| Flag | none |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

#### `identity.kubernetes.unmapped`

What a verified service account no identity.kubernetes.agents rule maps becomes: unknown (the default) treats it as an unknown caller, derive names the agent NAMESPACE/NAME, so any pod that can mint a token for scrim's audience is an agent.

| | |
|---|---|
| Type | string |
| Default | `unknown` |
| Environment | `SCRIM_IDENTITY_KUBERNETES_UNMAPPED` |
| Flag | none |
| Reload | restart required |
| Values | `unknown`, `derive` |

#### `identity.peers`

Agents by local user or group: agent name to space-separated selectors uid:N, user:NAME, gid:N, group:NAME, scope:SCOPE, label:K=V. Empty maps the user scrim runs as to one agent named after it.

| | |
|---|---|
| Type | map of strings (env: JSON object or `k=v,k2=v2`; one entry: variable plus `_ENTRY`) |
| Default | `{}` |
| Environment | `SCRIM_IDENTITY_PEERS` |
| Flag | none |
| Reload | restart required |

#### `identity.refuse-unchecked-writes`

Stores with per-agent identity that cannot tell whether an agent's identity may write without writing (awssm, ssm, azkv, infisical, doppler, onepassword), by instance name, that refuse agents' writes instead of making them with scrim's own identity once scrim's rules allow them. `*` (the default) names every such store; `[]` writes to all of them with scrim's own identity.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `["*"]` |
| Environment | `SCRIM_IDENTITY_REFUSE_UNCHECKED_WRITES` |
| Flag | none |
| Reload | restart required |

#### `identity.skip-agent-write-checks`

Write agents' secrets (secret_gen, secret_capture, secret_ask_human, `scrim secret put`) with scrim's own store identity once scrim's rules allow them, without asking the agent's own store identity first, also on stores that can answer (openbao, vault, gcpsm, bws, vaultwarden). Off by default: a store with per-agent identity that can check a write refuses one the agent's identity may not make, and refuses agents without an identity of their own.

| | |
|---|---|
| Type | bool |
| Default | `false` |
| Environment | `SCRIM_IDENTITY_SKIP_AGENT_WRITE_CHECKS` |
| Flag | none |
| Reload | restart required |
| Weakening | **yes**: logged at start-up and on reload while active, listed in `scrim status` |

#### `identity.store-credentials`

Static per-agent store credentials: `<store>/<agent>` to a reference (env:, file:, cred: or a store reference) of a store token held for that agent. The fallback for agents without Kubernetes passthrough; a store listed here refuses agents that have none.

| | |
|---|---|
| Type | map of strings (env: JSON object or `k=v,k2=v2`; one entry: variable plus `_ENTRY`) |
| Default | `{}` |
| Environment | `SCRIM_IDENTITY_STORE_CREDENTIALS` |
| Flag | none |
| Reload | restart required |

#### `identity.store-login`

Per-agent store login, by store instance. `kubernetes role:<template> [mount:<path>]` logs in to the store (OpenBao Kubernetes auth) with the calling pod's own service account token. The token exchange methods present an identity token scrim's issuer (identity.issuer.url) signs for the agent: `jwt role:<template> audience:<aud> [mount:jwt]` (Vault and OpenBao JWT auth), `aws-web-identity role-arn:<template> [audience:sts.amazonaws.com] [duration:15m]`, `gcp-workload-identity provider://iam.googleapis.com/projects/<n>/locations/global/workloadIdentityPools/<pool>/providers/<p> [service-account:<template>] [audience:<aud>]`, `azure-federated tenant:<id> client-id:<template> [audience:api://AzureADTokenExchange] [authority:<url>]`, `infisical-oidc identity-id:<template> audience:<aud>` and `doppler-oidc identity:<template> audience:<aud>`. In templates {agent}, {agent_slug}, {namespace} and {service_account} are replaced. A store listed here refuses agents that have no usable identity of their own.

| | |
|---|---|
| Type | map of strings (env: JSON object or `k=v,k2=v2`; one entry: variable plus `_ENTRY`) |
| Default | `{}` |
| Environment | `SCRIM_IDENTITY_STORE_LOGIN` |
| Flag | none |
| Reload | restart required |

### interception

#### `interception.ebpf.cgroups`

Control groups (cgroup v2 paths below /sys/fs/cgroup, such as agents.slice) the eBPF transparent mode covers (Linux): `sudo scrim ebpf attach` redirects their TCP connections to ports 80 and 443 to the transparent listener and denies their direct and QUIC egress. Status and doctor report each one that is not attached. Empty: the mode is off.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `[]` |
| Environment | `SCRIM_INTERCEPTION_EBPF_CGROUPS` |
| Flag | none |
| Reload | hot |

#### `interception.ebpf.port`

Port of the transparent listener on 127.0.0.1 and ::1 that the eBPF transparent mode redirects to. It must match the port of proxy.transparent-listen; nothing listening there means covered connections fail, never go direct. Unset, status and `scrim ebpf attach` use the port of the boot unit `scrim install --ebpf` installed, if any.

| | |
|---|---|
| Type | int |
| Default | `9793` |
| Environment | `SCRIM_INTERCEPTION_EBPF_PORT` |
| Flag | none |
| Reload | hot |

### log

#### `log.format`

Log record format: text (logfmt) or json, one object per line.

| | |
|---|---|
| Type | string |
| Default | `text` |
| Environment | `SCRIM_LOG_FORMAT` |
| Flag | `--log-format` |
| Reload | hot |
| Values | `text`, `json` |

#### `log.level`

Minimum level of log records.

| | |
|---|---|
| Type | string |
| Default | `info` |
| Environment | `SCRIM_LOG_LEVEL` |
| Flag | `--log-level` |
| Reload | hot |
| Values | `debug`, `info`, `warn`, `error` |

### metrics

#### `metrics.allow-unauthenticated-remote`

Serve metrics.path on a non-loopback metrics.listen without metrics.auth.token, for a network policy or mesh that already restricts who connects. Anyone who can reach the port reads the metrics.

| | |
|---|---|
| Type | bool |
| Default | `false` |
| Environment | `SCRIM_METRICS_ALLOW_UNAUTHENTICATED_REMOTE` |
| Flag | none |
| Reload | restart required |
| Weakening | **yes**: logged at start-up and on reload while active, listed in `scrim status` |

#### `metrics.auth.token`

Reference to a bearer token (at least 16 bytes) a scraper must present on metrics.path. Required when metrics.listen is not a loopback address, unless metrics.allow-unauthenticated-remote is set. The health endpoints never need it.

| | |
|---|---|
| Type | secret reference (`env:`, `file:`, `cred:` or a store reference; a literal is warned about) |
| Default | empty |
| Environment | `SCRIM_METRICS_AUTH_TOKEN` |
| Flag | none |
| Reload | restart required |

#### `metrics.enabled`

Serve Prometheus metrics (control plane and data plane) at metrics.path on metrics.listen. Off: nothing is measured on the request path and no metrics listener is bound.

| | |
|---|---|
| Type | bool |
| Default | `false` |
| Environment | `SCRIM_METRICS_ENABLED` |
| Flag | `--metrics-enabled` |
| Reload | restart required |

#### `metrics.listen`

Address of the metrics and health endpoint (/healthz or /livez, /readyz, and metrics.path while metrics.enabled). Used when metrics.enabled is true; set explicitly with metrics.enabled false it serves the health endpoints only. Bind to loopback unless scraped remotely.

| | |
|---|---|
| Type | string |
| Default | `127.0.0.1:9792` |
| Environment | `SCRIM_METRICS_LISTEN` |
| Flag | `--metrics-listen` |
| Reload | restart required |

#### `metrics.path`

Path of the Prometheus endpoint on metrics.listen.

| | |
|---|---|
| Type | string |
| Default | `/metrics` |
| Environment | `SCRIM_METRICS_PATH` |
| Flag | none |
| Reload | restart required |

### nats

#### `nats.credentials-file`

Path to a NATS credentials file (JWT and NKey seed), for decentralised authentication; empty for none.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_NATS_CREDENTIALS_FILE` |
| Flag | none |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

#### `nats.password`

Reference to the password of nats.username.

| | |
|---|---|
| Type | secret reference (`env:`, `file:`, `cred:` or a store reference; literals rejected) |
| Default | empty |
| Environment | `SCRIM_NATS_PASSWORD` |
| Flag | none |
| Reload | restart required |

#### `nats.servers`

NATS server URLs (nats://host:4222, tls://host:4222) used by events.backend nats.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `[]` |
| Environment | `SCRIM_NATS_SERVERS` |
| Flag | none |
| Reload | restart required |

#### `nats.timeout`

Dial timeout, and the bound on the round trip that confirms a subscription after each reconnect. The client also pings the server at this interval and treats two missed answers as a lost connection.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `5s` |
| Environment | `SCRIM_NATS_TIMEOUT` |
| Flag | none |
| Reload | restart required |

#### `nats.tls-ca-file`

PEM file of the certificate authorities that sign the NATS server certificate; empty uses the system roots.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_NATS_TLS_CA_FILE` |
| Flag | none |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

#### `nats.token`

Reference to a NATS authentication token; empty for none.

| | |
|---|---|
| Type | secret reference (`env:`, `file:`, `cred:` or a store reference; literals rejected) |
| Default | empty |
| Environment | `SCRIM_NATS_TOKEN` |
| Flag | none |
| Reload | restart required |

#### `nats.username`

NATS user for user and password authentication; empty for none.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_NATS_USERNAME` |
| Flag | none |
| Reload | restart required |

### network

#### `network.upstream-proxy.no-proxy`

Destinations reached directly rather than through the upstream proxy: a host name (also matching its subdomains), .domain (subdomains only), an IP address or CIDR range, each optionally with :port, or * for all. Loopback is always direct. With the proxy from the environment, NO_PROXY is added.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `[]` |
| Environment | `SCRIM_NETWORK_UPSTREAM_PROXY_NO_PROXY` |
| Flag | none |
| Reload | hot |

#### `network.upstream-proxy.password`

Reference to the upstream proxy password (env:, file:, cred: or a store reference; a store reference needs that store reachable without the proxy). Redacted from provider traffic like scrim's other credentials.

| | |
|---|---|
| Type | secret reference (`env:`, `file:`, `cred:` or a store reference; a literal is warned about) |
| Default | empty |
| Environment | `SCRIM_NETWORK_UPSTREAM_PROXY_PASSWORD` |
| Flag | none |
| Reload | hot |

#### `network.upstream-proxy.url`

HTTP proxy scrim's own outbound connections go through (providers, chained upstreams, tool hosts, stores, notifiers, audit sinks, identity endpoints, the Kubernetes API, PostgreSQL, Valkey, NATS, database proxy servers): http://host:port or https://host:port, as an HTTP CONNECT tunnel with TLS to the destination inside it. Empty takes HTTPS_PROXY (then https_proxy, HTTP_PROXY, http_proxy) from scrim's own environment, with its NO_PROXY; `direct` connects directly whatever the environment says. Credentials go in username and password, never in the URL.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_NETWORK_UPSTREAM_PROXY_URL` |
| Flag | none |
| Reload | hot |

#### `network.upstream-proxy.username`

User name sent to the upstream proxy (Basic Proxy-Authorization on every CONNECT), with network.upstream-proxy.password. Overrides the user info of an environment proxy URL.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_NETWORK_UPSTREAM_PROXY_USERNAME` |
| Flag | none |
| Reload | hot |

### notify

#### `notify.desktop.enabled`

Show each approval request as a desktop notification on the daemon's session bus: auto (when the daemon runs as a user other than root and a notification server is on its session bus), on (fail at startup without one) or off. Allow and Deny buttons are offered only for approvals of scrim run sessions whose network is closed, which cannot reach the bus to press them. See docs/approvals.md.

| | |
|---|---|
| Type | string |
| Default | `auto` |
| Environment | `SCRIM_NOTIFY_DESKTOP_ENABLED` |
| Flag | none |
| Reload | hot |
| Values | `auto`, `on`, `off` |

#### `notify.ntfy.priority`

ntfy message priority, 1 (min) to 5 (max).

| | |
|---|---|
| Type | int |
| Default | `4` |
| Environment | `SCRIM_NOTIFY_NTFY_PRIORITY` |
| Flag | none |
| Reload | hot |

#### `notify.ntfy.token`

Reference to an ntfy access token for publishing. Empty publishes anonymously.

| | |
|---|---|
| Type | secret reference (`env:`, `file:`, `cred:` or a store reference; a literal is warned about) |
| Default | empty |
| Environment | `SCRIM_NOTIFY_NTFY_TOKEN` |
| Flag | none |
| Reload | hot |

#### `notify.ntfy.topic`

ntfy topic approval requests are published to. Anyone who can read the topic sees approval metadata, so use an access-controlled topic or a long random name.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_NOTIFY_NTFY_TOPIC` |
| Flag | none |
| Reload | hot |

#### `notify.ntfy.url`

Base URL of the ntfy server, for example https://ntfy.sh. Empty disables the ntfy notifier.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_NOTIFY_NTFY_URL` |
| Flag | none |
| Reload | hot |

#### `notify.terminal.enabled`

Print each approval request with its scrim approve and scrim deny commands to the control plane's log stream: its terminal under scrim proxy, the run-daemon.log file of a daemon scrim run starts, never the terminal of an agent scrim run started.

| | |
|---|---|
| Type | bool |
| Default | `true` |
| Environment | `SCRIM_NOTIFY_TERMINAL_ENABLED` |
| Flag | none |
| Reload | hot |

#### `notify.webhook.hold`

Longest time one submit or poll request is held open by the receiver (sent as X-Nono-Timeout-Secs, capped by the approval's remaining time).

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `30s` |
| Environment | `SCRIM_NOTIFY_WEBHOOK_HOLD` |
| Flag | none |
| Reload | hot |

#### `notify.webhook.poll-interval`

Pause between polls when the receiver answers pending without holding.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `2s` |
| Environment | `SCRIM_NOTIFY_WEBHOOK_POLL_INTERVAL` |
| Flag | none |
| Reload | hot |

#### `notify.webhook.secret`

Reference to the shared secret (at least 32 bytes) that signs webhook requests with HMAC-SHA256. Empty sends unsigned requests.

| | |
|---|---|
| Type | secret reference (`env:`, `file:`, `cred:` or a store reference; a literal is warned about) |
| Default | empty |
| Environment | `SCRIM_NOTIFY_WEBHOOK_SECRET` |
| Flag | none |
| Reload | hot |

#### `notify.webhook.url`

Approval service URL for the webhook notifier (nono approval webhook v1 compatible). https, or http to a loopback host. Empty disables it.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_NOTIFY_WEBHOOK_URL` |
| Flag | none |
| Reload | hot |

### policy

#### `policy.builtin.inject`

Built-in rule `builtin.inject-bound` for injecting a credential toward a host it is bound to, for an identified agent: allow, ask, or off (injection is then decided by your rules and policy.default). Deny rules in the rules file still win.

| | |
|---|---|
| Type | string |
| Default | `allow` |
| Environment | `SCRIM_POLICY_BUILTIN_INJECT` |
| Flag | none |
| Reload | hot |
| Values | `allow`, `ask`, `off` |

#### `policy.builtin.user-ssh-keys`

Built-in rule `builtin.user-ssh-keys` for signing with your own ssh keys in a scrim run session (private keys the filesystem view hides, and the keys in your own ssh-agent; ssh.source == "user"), for any host, as plain ssh would: allow, ask, or off (such signatures are then decided by your rules and policy.default). Deny rules in the rules file still win.

| | |
|---|---|
| Type | string |
| Default | `allow` |
| Environment | `SCRIM_POLICY_BUILTIN_USER_SSH_KEYS` |
| Flag | none |
| Reload | hot |
| Values | `allow`, `ask`, `off` |

#### `policy.default`

Decision applied when no rule matches. Anything other than deny is reported as a weakened protection.

| | |
|---|---|
| Type | string |
| Default | `deny` |
| Environment | `SCRIM_POLICY_DEFAULT` |
| Flag | none |
| Reload | hot |
| Weakening | **yes**: logged at start-up and on reload while active, listed in `scrim status` |
| Values | `deny`, `ask`, `allow` |

#### `policy.deny-all`

Break-glass: deny every injection, grant and approval while redaction continues. While set in configuration it cannot be released from the CLI.

| | |
|---|---|
| Type | bool |
| Default | `false` |
| Environment | `SCRIM_POLICY_DENY_ALL` |
| Flag | `--policy-deny-all` |
| Reload | hot |

#### `policy.deny-all-refresh`

How often each replica re-reads the deny-all state from the state backend; the bound on how long a change on one replica takes to reach the others when no event announces it (events.backend).

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `1s` |
| Environment | `SCRIM_POLICY_DENY_ALL_REFRESH` |
| Flag | none |
| Reload | hot |

#### `policy.rules-file`

Path of the policy rules file (YAML or JSON with default and rules). Empty means no rules: every request gets policy.default.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_POLICY_RULES_FILE` |
| Flag | `--policy-rules-file` |
| Reload | hot |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

### profile

#### `profile`

Built-in preset of defaults for a deployment shape: `local` for a laptop or VM, `k8s` for Kubernetes, `ci` for throwaway runs. Any value a profile sets can be overridden.

| | |
|---|---|
| Type | string |
| Default | `local` |
| Environment | `SCRIM_PROFILE` |
| Flag | `--profile` |
| Reload | hot |
| Values | `local`, `k8s`, `ci` |

### proxy

#### `proxy.capture.dir`

Capture mode: write every provider request exactly as it left, and the response as received, to this directory (mode 0700; refused if group or others can access it). Empty disables capture. `scrim proxy --capture=DIR` sets it.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_PROXY_CAPTURE_DIR` |
| Flag | `--proxy-capture-dir` |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

#### `proxy.capture.retention`

Captured files older than this are deleted.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `168h0m0s` |
| Environment | `SCRIM_PROXY_CAPTURE_RETENTION` |
| Flag | none |
| Reload | restart required |

#### `proxy.chain.allowed`

Chained upstreams a `scrim run` session may choose instead of proxy.chain.url (scrim run --chain, run.chain). A session may also choose proxy.chain.url itself or no chain (--no-chain). The choice is fixed when the session is minted; a URL in neither setting is refused, so an agent cannot send its own traffic to a host of its choosing.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `[]` |
| Environment | `SCRIM_PROXY_CHAIN_ALLOWED` |
| Flag | none |
| Reload | hot |

#### `proxy.chain.on-unavailable`

When the chained upstream cannot be reached: fail refuses the request, direct sends the already redacted request to the provider and audits the skip.

| | |
|---|---|
| Type | string |
| Default | `fail` |
| Environment | `SCRIM_PROXY_CHAIN_ON_UNAVAILABLE` |
| Flag | none |
| Reload | hot |
| Values | `fail`, `direct` |

#### `proxy.chain.url`

Base URL of a chained upstream (for example a context compression proxy) that receives every redacted provider request in place of the provider. Empty means no chain.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_PROXY_CHAIN_URL` |
| Flag | none |
| Reload | hot |

#### `proxy.credentials.anthropic-api-key`

Reference (env:, file:, cred: or a store reference) to an Anthropic API key, sent as x-api-key; agents get a placeholder in ANTHROPIC_API_KEY. scrim run gives the agent a placeholder derived from its session token instead of the value, and the LLM proxy puts the value in place of the placeholder on the way out (to the provider, or to the chained upstream). The value is never in the agent's environment or files. A request with any other key passes through unchanged.

| | |
|---|---|
| Type | secret reference (`env:`, `file:`, `cred:` or a store reference; literals rejected) |
| Default | empty |
| Environment | `SCRIM_PROXY_CREDENTIALS_ANTHROPIC_API_KEY` |
| Flag | none |
| Reload | hot |

#### `proxy.credentials.anthropic-oauth`

Reference (env:, file:, cred: or a store reference) to a Claude OAuth token from `claude setup-token`, sent as Authorization: Bearer; agents get a placeholder in CLAUDE_CODE_OAUTH_TOKEN. Claude Code's subscription login in ~/.claude/.credentials.json refreshes its tokens and cannot be held this way. scrim run gives the agent a placeholder derived from its session token instead of the value, and the LLM proxy puts the value in place of the placeholder on the way out (to the provider, or to the chained upstream). The value is never in the agent's environment or files. A request with any other key passes through unchanged.

| | |
|---|---|
| Type | secret reference (`env:`, `file:`, `cred:` or a store reference; literals rejected) |
| Default | empty |
| Environment | `SCRIM_PROXY_CREDENTIALS_ANTHROPIC_OAUTH` |
| Flag | none |
| Reload | hot |

#### `proxy.credentials.gemini-api-key`

Reference (env:, file:, cred: or a store reference) to a Gemini API key, sent as x-goog-api-key; agents get a placeholder in GEMINI_API_KEY, GOOGLE_API_KEY and GOOGLE_GENERATIVE_AI_API_KEY. scrim run gives the agent a placeholder derived from its session token instead of the value, and the LLM proxy puts the value in place of the placeholder on the way out (to the provider, or to the chained upstream). The value is never in the agent's environment or files. A request with any other key passes through unchanged.

| | |
|---|---|
| Type | secret reference (`env:`, `file:`, `cred:` or a store reference; literals rejected) |
| Default | empty |
| Environment | `SCRIM_PROXY_CREDENTIALS_GEMINI_API_KEY` |
| Flag | none |
| Reload | hot |

#### `proxy.credentials.openai-api-key`

Reference (env:, file:, cred: or a store reference) to an OpenAI API key, sent as Authorization: Bearer; agents get a placeholder in OPENAI_API_KEY and CODEX_API_KEY. scrim run gives the agent a placeholder derived from its session token instead of the value, and the LLM proxy puts the value in place of the placeholder on the way out (to the provider, or to the chained upstream). The value is never in the agent's environment or files. A request with any other key passes through unchanged.

| | |
|---|---|
| Type | secret reference (`env:`, `file:`, `cred:` or a store reference; literals rejected) |
| Default | empty |
| Environment | `SCRIM_PROXY_CREDENTIALS_OPENAI_API_KEY` |
| Flag | none |
| Reload | hot |

#### `proxy.forward-listen`

TCP address of the forward proxy for agents with HTTPS_PROXY set (scrim run sets it): provider hosts go to the LLM proxy, every other host to the tool proxy with credential injection. Empty disables it; keep it on loopback.

| | |
|---|---|
| Type | string |
| Default | `127.0.0.1:9791` |
| Environment | `SCRIM_PROXY_FORWARD_LISTEN` |
| Flag | `--proxy-forward-listen` |
| Reload | restart required |

#### `proxy.forward-tls-listen`

TCP address of the forward proxy over TLS (HTTPS_PROXY=https://<address>). Callers must present a client certificate to the proxy (identity.client-certificates). Empty disables it.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_PROXY_FORWARD_TLS_LISTEN` |
| Flag | `--proxy-forward-tls-listen` |
| Reload | restart required |

#### `proxy.listen`

TCP address of the LLM proxy base URL (agents use http://<address>/anthropic and http://<address>/openai/v1). Empty disables it; keep it on loopback.

| | |
|---|---|
| Type | string |
| Default | `127.0.0.1:9790` |
| Environment | `SCRIM_PROXY_LISTEN` |
| Flag | `--proxy-listen` |
| Reload | restart required |

#### `proxy.sni-listen`

TCP address of the SNI listener for DNS override mode: provider names resolve to its address (scrim install --dns writes /etc/hosts entries and sets 127.0.83.1:443), it serves certificates for them from the scrim CA and routes by TLS server name. Connections made by address bypass it. Empty disables it.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_PROXY_SNI_LISTEN` |
| Flag | `--proxy-sni-listen` |
| Reload | restart required |

#### `proxy.socket`

Unix socket path for the LLM proxy base URL, for agents that can connect to one. Empty disables it.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_PROXY_SOCKET` |
| Flag | `--proxy-socket` |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

#### `proxy.tls-listen`

TCP address of the LLM proxy base URL over TLS (https://<address>/anthropic and so on). Callers must present a client certificate (identity.client-certificates). Empty disables it.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_PROXY_TLS_LISTEN` |
| Flag | `--proxy-tls-listen` |
| Reload | restart required |

#### `proxy.transparent-listen`

TCP addresses of the transparent listener (Linux): connections redirected to it by nftables are routed by TLS server name or Host header, provider hosts to the LLM proxy, bound tool hosts to the tool proxy. scrim install --transparent sets 127.0.0.1:9793 and [::1]:9793 (9792 is metrics.listen). Empty disables it.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `[]` |
| Environment | `SCRIM_PROXY_TRANSPARENT_LISTEN` |
| Flag | `--proxy-transparent-listen` |
| Reload | restart required |

#### `proxy.transparent-unrouted`

What the transparent and SNI listeners do with a host that is neither a provider host nor bound to a credential or capture rule: pass relays the connection untouched to that host name (never to the address the client dialled), block closes it. TLS without a server name is always closed.

| | |
|---|---|
| Type | string |
| Default | `pass` |
| Environment | `SCRIM_PROXY_TRANSPARENT_UNROUTED` |
| Flag | none |
| Reload | restart required |
| Values | `pass`, `block` |

#### `proxy.upstream.anthropic`

Base URL Anthropic Messages requests are forwarded to after redaction.

| | |
|---|---|
| Type | string |
| Default | `https://api.anthropic.com` |
| Environment | `SCRIM_PROXY_UPSTREAM_ANTHROPIC` |
| Flag | none |
| Reload | hot |

#### `proxy.upstream.chatgpt`

Base URL requests to chatgpt.com (Codex signed in with ChatGPT, through the forward proxy) are forwarded to after redaction.

| | |
|---|---|
| Type | string |
| Default | `https://chatgpt.com` |
| Environment | `SCRIM_PROXY_UPSTREAM_CHATGPT` |
| Flag | none |
| Reload | hot |

#### `proxy.upstream.chatgpt-ab`

Base URL requests to ab.chatgpt.com (Codex signed in with ChatGPT, through the forward proxy) are forwarded to after redaction. Its API shape is not documented, so every request body is redacted as generic JSON.

| | |
|---|---|
| Type | string |
| Default | `https://ab.chatgpt.com` |
| Environment | `SCRIM_PROXY_UPSTREAM_CHATGPT_AB` |
| Flag | none |
| Reload | hot |

#### `proxy.upstream.gemini`

Base URL Gemini API (generateContent, streamGenerateContent, countTokens) requests are forwarded to after redaction.

| | |
|---|---|
| Type | string |
| Default | `https://generativelanguage.googleapis.com` |
| Environment | `SCRIM_PROXY_UPSTREAM_GEMINI` |
| Flag | none |
| Reload | hot |

#### `proxy.upstream.openai`

Base URL OpenAI Chat Completions and Responses requests are forwarded to after redaction.

| | |
|---|---|
| Type | string |
| Default | `https://api.openai.com` |
| Environment | `SCRIM_PROXY_UPSTREAM_OPENAI` |
| Flag | none |
| Reload | hot |

### ratelimit

#### `ratelimit.agent-api.burst`

How many agent API calls (local API and MCP tools) one agent may make at once before ratelimit.agent-api.rate applies.

| | |
|---|---|
| Type | int |
| Default | `120` |
| Environment | `SCRIM_RATELIMIT_AGENT_API_BURST` |
| Flag | none |
| Reload | hot |

#### `ratelimit.agent-api.interval`

The interval ratelimit.agent-api.rate counts over.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `1m0s` |
| Environment | `SCRIM_RATELIMIT_AGENT_API_INTERVAL` |
| Flag | none |
| Reload | hot |

#### `ratelimit.agent-api.rate`

How many agent API calls (local API and MCP tools) one agent may make per ratelimit.agent-api.interval, after its burst; 0 turns the limit off.

| | |
|---|---|
| Type | int |
| Default | `600` |
| Environment | `SCRIM_RATELIMIT_AGENT_API_RATE` |
| Flag | none |
| Reload | hot |

#### `ratelimit.approvals.burst`

How many approval requests (tool calls and proxied requests held for a human; requests that join a pending identical approval do not count) one agent may make at once before ratelimit.approvals.rate applies.

| | |
|---|---|
| Type | int |
| Default | `30` |
| Environment | `SCRIM_RATELIMIT_APPROVALS_BURST` |
| Flag | none |
| Reload | hot |

#### `ratelimit.approvals.interval`

The interval ratelimit.approvals.rate counts over.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `1h0m0s` |
| Environment | `SCRIM_RATELIMIT_APPROVALS_INTERVAL` |
| Flag | none |
| Reload | hot |

#### `ratelimit.approvals.rate`

How many approval requests (tool calls and proxied requests held for a human; requests that join a pending identical approval do not count) one agent may make per ratelimit.approvals.interval, after its burst; 0 turns the limit off.

| | |
|---|---|
| Type | int |
| Default | `300` |
| Environment | `SCRIM_RATELIMIT_APPROVALS_RATE` |
| Flag | none |
| Reload | hot |

#### `ratelimit.asks.burst`

How many secret_ask_human asks one agent may make at once before ratelimit.asks.rate applies.

| | |
|---|---|
| Type | int |
| Default | `5` |
| Environment | `SCRIM_RATELIMIT_ASKS_BURST` |
| Flag | none |
| Reload | hot |

#### `ratelimit.asks.interval`

The interval ratelimit.asks.rate counts over.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `1h0m0s` |
| Environment | `SCRIM_RATELIMIT_ASKS_INTERVAL` |
| Flag | none |
| Reload | hot |

#### `ratelimit.asks.rate`

How many secret_ask_human asks one agent may make per ratelimit.asks.interval, after its burst; 0 turns the limit off.

| | |
|---|---|
| Type | int |
| Default | `30` |
| Environment | `SCRIM_RATELIMIT_ASKS_RATE` |
| Flag | none |
| Reload | hot |

#### `ratelimit.backend`

Where per-agent rate limits are counted. local counts in each replica's memory, so with several replicas an agent can get up to that many times each limit (approximate); valkey counts in Valkey (valkey.*), one exact limit shared by every replica. When the backend cannot answer, the request is refused.

| | |
|---|---|
| Type | string |
| Default | `local` |
| Environment | `SCRIM_RATELIMIT_BACKEND` |
| Flag | `--ratelimit-backend` |
| Reload | restart required |
| Values | `local`, `valkey` |

#### `ratelimit.gateway.burst`

How many guardrail requests (one gateway caller on the gateway listener) one agent may make at once before ratelimit.gateway.rate applies.

| | |
|---|---|
| Type | int |
| Default | `200` |
| Environment | `SCRIM_RATELIMIT_GATEWAY_BURST` |
| Flag | none |
| Reload | hot |

#### `ratelimit.gateway.interval`

The interval ratelimit.gateway.rate counts over.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `1m0s` |
| Environment | `SCRIM_RATELIMIT_GATEWAY_INTERVAL` |
| Flag | none |
| Reload | hot |

#### `ratelimit.gateway.rate`

How many guardrail requests (one gateway caller on the gateway listener) one agent may make per ratelimit.gateway.interval, after its burst; 0 turns the limit off.

| | |
|---|---|
| Type | int |
| Default | `1200` |
| Environment | `SCRIM_RATELIMIT_GATEWAY_RATE` |
| Flag | none |
| Reload | hot |

#### `ratelimit.valkey.prefix`

Prefix of the Valkey keys ratelimit.backend valkey keeps its counters in. Replicas of one deployment share it; two deployments on one Valkey need different prefixes.

| | |
|---|---|
| Type | string |
| Default | `scrim:rl:` |
| Environment | `SCRIM_RATELIMIT_VALKEY_PREFIX` |
| Flag | none |
| Reload | restart required |

### redaction

#### `redaction.allow-empty-targets`

Start even when a store's redact target matches no secret on the first load. Off, such a target stops start-up with an error naming it, since it usually means a misspelt name or pattern and redaction would protect nothing. On, the store starts and status reports the target as degraded with 0 values.

| | |
|---|---|
| Type | bool |
| Default | `false` |
| Environment | `SCRIM_REDACTION_ALLOW_EMPTY_TARGETS` |
| Flag | none |
| Reload | restart required |
| Weakening | **yes**: logged at start-up and on reload while active, listed in `scrim status` |

#### `redaction.binary`

Images, PDFs and other binary parts of provider requests. scan decodes each part and scans it and the text it carries (image metadata, PDF text, SVG) with the redactor and the guard for values of min-value-length or more and detector matches; a part with one, or that cannot be decoded within its bounds, gives way to a text block (a PDF to its redacted text, anything else to a note saying scrim held it back), or refuses the request where the API has no text block in its place; block refuses every request with a binary part; pass forwards them unscanned and audits it. Parts referenced by URL follow redaction.remote-attachments.

| | |
|---|---|
| Type | string |
| Default | `scan` |
| Environment | `SCRIM_REDACTION_BINARY` |
| Flag | `--redaction-binary` |
| Reload | hot |
| Weakening | **yes** when set to `pass`: logged at start-up and on reload while active, listed in `scrim status` |
| Values | `scan`, `block`, `pass` |

#### `redaction.detectors.disable`

Fallback pattern rules to turn off, by name: aws-access-key-id, aws-secret-access-key, github-token, github-fine-grained-token, anthropic-api-key, openai-api-key, gitlab-token, slack-token, slack-webhook-url, stripe-key, stripe-webhook-secret, google-api-key, google-oauth-client-secret, npm-token, pypi-token, docker-hub-token, huggingface-token, twilio-credential, sendgrid-api-key, azure-storage-key, azure-shared-access-key, azure-ad-client-secret, digitalocean-token, shopify-token, atlassian-api-token, database-url-password, hashicorp-vault-token, doppler-token, onepassword-service-account-token, grafana-token, sentry-token, linear-api-key, postman-api-key, age-secret-key, databricks-token, groq-api-key, xai-api-key, perplexity-api-key, openrouter-api-key, deepseek-api-key, langfuse-secret-key, elevenlabs-api-key, replicate-api-token, langsmith-api-key, pinecone-api-key, tavily-api-key, aws-bedrock-api-key, google-oauth-access-token, heroku-api-key, notion-token, tailscale-key, sourcegraph-token, planetscale-token, supabase-key, contentful-token, new-relic-key, dynatrace-token, mapbox-secret-token, prefect-api-key, posthog-personal-api-key, square-token, discord-webhook-url, telegram-bot-token, jwt, private-key.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `[]` |
| Environment | `SCRIM_REDACTION_DETECTORS_DISABLE` |
| Flag | none |
| Reload | hot |

#### `redaction.detectors.enable`

Fallback pattern rules that are off by default to turn on, by name: generic-secret-assignment. A rule may not be in both lists.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `[]` |
| Environment | `SCRIM_REDACTION_DETECTORS_ENABLE` |
| Flag | none |
| Reload | hot |

#### `redaction.detectors.enabled`

Run the fallback pattern rules, which replace secrets in known formats (cloud keys, API tokens, private keys, database URL passwords) that no store holds. false turns every rule off, whatever redaction.detectors.enable names. Values your stores hold are redacted either way.

| | |
|---|---|
| Type | bool |
| Default | `true` |
| Environment | `SCRIM_REDACTION_DETECTORS_ENABLED` |
| Flag | none |
| Reload | hot |

#### `redaction.detectors.encoded`

Also run the fallback pattern rules over the decoded form of base64 runs, hex runs and percent-encoded text (a token in a Kubernetes secret, a base64 .env file, an escaped query string) and replace the characters that encode a match. Off by default: it costs about 0.5 ms per MB of request on one core, a third of the redactor's throughput.

| | |
|---|---|
| Type | bool |
| Default | `false` |
| Environment | `SCRIM_REDACTION_DETECTORS_ENCODED` |
| Flag | none |
| Reload | hot |

#### `redaction.detectors.entropy.context`

Which tokens the entropy detector looks at: key-name, values after a key name that says secret; any, every token (hashes and base64 data trip it, so it needs a longer and more random token).

| | |
|---|---|
| Type | string |
| Default | `key-name` |
| Environment | `SCRIM_REDACTION_DETECTORS_ENTROPY_CONTEXT` |
| Flag | none |
| Reload | hot |
| Values | `key-name`, `any` |

#### `redaction.detectors.entropy.enabled`

Replace high-entropy values that no store holds and no pattern rule knows, such as random passwords and API keys without a prefix. With the default key-name context only values assigned to a key name that says secret (token, secret, password, api_key, a name ending in key or auth, Bearer) are looked at. Off by default: pagination cursors, nonces and test values that look random would become placeholders the agent cannot send back.

| | |
|---|---|
| Type | bool |
| Default | `false` |
| Environment | `SCRIM_REDACTION_DETECTORS_ENTROPY_ENABLED` |
| Flag | none |
| Reload | hot |

#### `redaction.detectors.entropy.min-classes`

How many character classes a value must mix: lower case, upper case, digits and, with the key-name context, symbols. 0 takes the default, 3.

| | |
|---|---|
| Type | int |
| Default | `0` |
| Environment | `SCRIM_REDACTION_DETECTORS_ENTROPY_MIN_CLASSES` |
| Flag | none |
| Reload | hot |

#### `redaction.detectors.entropy.min-length`

Shortest value the entropy detector considers, in bytes, at least 8. 0 takes the context's default: 16 for key-name, 32 for any.

| | |
|---|---|
| Type | int |
| Default | `0` |
| Environment | `SCRIM_REDACTION_DETECTORS_ENTROPY_MIN_LENGTH` |
| Flag | none |
| Reload | hot |

#### `redaction.detectors.entropy.threshold`

Minimum Shannon entropy of a value, in bits per byte. 0 takes the context's default: 3.5 for key-name, 4.3 for any.

| | |
|---|---|
| Type | float |
| Default | `0` |
| Environment | `SCRIM_REDACTION_DETECTORS_ENTROPY_THRESHOLD` |
| Flag | none |
| Reload | hot |

#### `redaction.guard-cache`

Remember which parts of a request body the guard found clean (BLAKE3 hashes only, never bytes or values, at most 65,536 per redaction set, cleared when the set changes), so an agent's next turn, which resends the conversation, has only its new parts checked. Verdicts are the same either way; off checks every byte of every request.

| | |
|---|---|
| Type | bool |
| Default | `true` |
| Environment | `SCRIM_REDACTION_GUARD_CACHE` |
| Flag | none |
| Reload | hot |

#### `redaction.guard.disable`

Guard transform decoders to turn off, by name: confusables, spelled-out, split-fragments. confusables reads look-alike Unicode, tag and invisible characters as ASCII, spelled-out reads values written as NATO, digit and symbol words, split-fragments joins short fragments of a value spread over one request. Turning one off lets that form of a value through.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `[]` |
| Environment | `SCRIM_REDACTION_GUARD_DISABLE` |
| Flag | none |
| Reload | hot |
| Weakening | **yes**: logged at start-up and on reload while active, listed in `scrim status` |

#### `redaction.guard.enable`

Guard transform decoders that are off by default to turn on, by name: base85, compressed. base85 indexes the Ascii85, Z85 and RFC 1924 base85 forms of each value; it costs nothing per request with a thousand values and a third more guard time with ten thousand. compressed inflates gzip, zlib, zstd, brotli and raw deflate streams in base64 runs (64 MiB per request at most) and checks their text; it adds about a third to the guard's time on a request with base64 data. A name may not be in both lists.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `[]` |
| Environment | `SCRIM_REDACTION_GUARD_ENABLE` |
| Flag | none |
| Reload | hot |

#### `redaction.guard.max-repairs`

How many places of one request body the guard repairs before it reports the request as degraded; only places in parts of the body no earlier request of the conversation repaired count. Past it redaction.guard.on-limit decides whether the request is sent repaired (the default) or refused. The guard only repairs what the redactor missed, so reaching the limit means the redactor should be fixed: raising it does not make the redactor match more. Each repair is an audit finding.

| | |
|---|---|
| Type | int |
| Default | `64` |
| Environment | `SCRIM_REDACTION_GUARD_MAX_REPAIRS` |
| Flag | none |
| Reload | hot |

#### `redaction.guard.on-limit`

What the guard does with a request that needs more repairs than redaction.guard.max-repairs. repair repairs every place, sends the request, audits it as dataplane.guard_degraded and alerts; refuse withholds the request (strict deployments: a conversation that crosses the limit fails every turn until it is cleared).

| | |
|---|---|
| Type | string |
| Default | `repair` |
| Environment | `SCRIM_REDACTION_GUARD_ON_LIMIT` |
| Flag | none |
| Reload | hot |
| Values | `repair`, `refuse` |

#### `redaction.limit-to-agent-identity`

Leave out of the redaction of an agent's provider requests the values that agent's own store identity cannot read. Off (the default), the redaction set is loaded with each store's own credentials and covers every value, whatever each agent may use, so a value an agent reads by accident is still redacted. On, scrim checks each value of a store with per-agent identity (identity.store-credentials) as each such agent, and the provider requests of that agent's `scrim run` sessions are no longer redacted for the values its store refused it. Kubernetes callers, peers, the tool proxy and every value not yet checked keep the whole redaction set.

| | |
|---|---|
| Type | bool |
| Default | `false` |
| Environment | `SCRIM_REDACTION_LIMIT_TO_AGENT_IDENTITY` |
| Flag | none |
| Reload | restart required |
| Weakening | **yes**: logged at start-up and on reload while active, listed in `scrim status` |

#### `redaction.min-value-length`

Shortest value matched in free text; shorter values are matched only in exact and encoded forms.

| | |
|---|---|
| Type | int |
| Default | `8` |
| Environment | `SCRIM_REDACTION_MIN_VALUE_LENGTH` |
| Flag | none |
| Reload | hot |

#### `redaction.placeholder-key-dir`

Directory of the generated placeholder key, used when redaction.placeholder-keys is empty. Empty means $XDG_STATE_HOME/scrim/keys (~/.local/state/scrim/keys).

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_REDACTION_PLACEHOLDER_KEY_DIR` |
| Flag | none |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

#### `redaction.redactor-cache`

Remember which parts of a request body the redactor replaced nothing in, which parts' detector scan found nothing, and the plan of conversation messages already parsed (BLAKE3 hashes, short probes and offsets only, never bytes or values, at most 65,536 per redaction set, cleared when the set changes), so an agent's next turn has only its new parts parsed, redacted and scanned. The output is the same either way; off redacts every byte of every request.

| | |
|---|---|
| Type | bool |
| Default | `true` |
| Environment | `SCRIM_REDACTION_REDACTOR_CACHE` |
| Flag | none |
| Reload | hot |

#### `redaction.remote-attachments`

Attachments a provider request references instead of carrying: image and document URLs, provider file IDs, Cloud Storage and S3 locations. inline fetches each URL itself (through network.upstream-proxy, never to a non-public address), scans the content under redaction.binary and sends it to the provider inline in place of the URL, so the model sees exactly what was scanned; refuse refuses requests with a URL; pass forwards references unfetched and audits it, and the provider fetches content scrim never sees. Under inline and refuse a file ID passes only when its upload went through scrim on the same route and was scanned; other references scrim cannot fetch are refused.

| | |
|---|---|
| Type | string |
| Default | `inline` |
| Environment | `SCRIM_REDACTION_REMOTE_ATTACHMENTS` |
| Flag | `--redaction-remote-attachments` |
| Reload | hot |
| Weakening | **yes** when set to `pass`: logged at start-up and on reload while active, listed in `scrim status` |
| Values | `inline`, `refuse`, `pass` |

#### `redaction.remote-attachments-allowed-networks`

Networks (an IP address or CIDR range) that redaction.remote-attachments inline may fetch from although they are private, loopback, link-local or otherwise not public, for an internal file server. Cloud metadata addresses are link-local: allowing 169.254.0.0/16 lets an agent's request make scrim read them.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `[]` |
| Environment | `SCRIM_REDACTION_REMOTE_ATTACHMENTS_ALLOWED_NETWORKS` |
| Flag | none |
| Reload | hot |
| Weakening | **yes**: logged at start-up and on reload while active, listed in `scrim status` |

#### `redaction.rules.import.disable`

Ids of imported rules to leave out, for a rule of a file you do not maintain that is too noisy.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `[]` |
| Environment | `SCRIM_REDACTION_RULES_IMPORT_DISABLE` |
| Flag | none |
| Reload | hot |

#### `redaction.rules.import.enabled`

Also run the detection rules of the files redaction.rules.import.files names (gitleaks TOML format, betterleaks files accepted) as fallback detectors, after the built-in rules. Off by default: imported rules cost redaction time and their false positives become placeholders. Rules the data plane cannot run are skipped and listed by scrim doctor. No effect while redaction.detectors.enabled is false.

| | |
|---|---|
| Type | bool |
| Default | `false` |
| Environment | `SCRIM_REDACTION_RULES_IMPORT_ENABLED` |
| Flag | none |
| Reload | hot |

#### `redaction.rules.import.files`

Rule files in gitleaks TOML format to import, read in order; a later rule with an id already loaded is skipped. Read on every snapshot push and watched, so an edit applies without a restart.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `[]` |
| Environment | `SCRIM_REDACTION_RULES_IMPORT_FILES` |
| Flag | none |
| Reload | hot |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

### restore

#### `restore.allow-reveal-credentials`

Glob patterns over store references of credentials that scrim reveal may resolve locally. Empty means reveal never resolves a credential. Restore into responses never resolves credentials, whatever this holds, except a session's own project values (run.restore-project-values).

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `[]` |
| Environment | `SCRIM_RESTORE_ALLOW_REVEAL_CREDENTIALS` |
| Flag | none |
| Reload | hot |
| Weakening | **yes**: logged at start-up and on reload while active, listed in `scrim status` |

#### `restore.allow-shell-data-commands`

Commands a shell-role restore may pass display values to, beyond the built-in list of commands that run no code. A listed command that interprets an argument as code turns a restored value into code.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `[]` |
| Environment | `SCRIM_RESTORE_ALLOW_SHELL_DATA_COMMANDS` |
| Flag | none |
| Reload | hot |
| Weakening | **yes**: logged at start-up and on reload while active, listed in `scrim status` |

#### `restore.builtin-tools`

Use the built-in table of agent tool roles (Claude Code, Codex). When false only restore.tools have roles and every other tool is unknown, which restores nothing.

| | |
|---|---|
| Type | bool |
| Default | `true` |
| Environment | `SCRIM_RESTORE_BUILTIN_TOOLS` |
| Flag | none |
| Reload | hot |

#### `restore.display-mode`

What the agent displays for display-class values: values resolves them in assistant text, placeholders keeps placeholders (for example while screen sharing). Tool arguments follow the tool roles either way; credentials are never restored.

| | |
|---|---|
| Type | string |
| Default | `values` |
| Environment | `SCRIM_RESTORE_DISPLAY_MODE` |
| Flag | `--restore-display-mode` |
| Reload | hot |
| Values | `values`, `placeholders` |

### run

#### `run.allow-degraded`

Start scrim run sessions when a seccomp filter (a container under Docker's or containerd's default profile) refuses the namespaces run.fs-view: auto and run.network: auto would use: the session then gets the home mirror, where files stay readable at their real paths, and the open network, and scrim run prints a warning. Without it scrim run refuses to start the agent and names the fix.

| | |
|---|---|
| Type | bool |
| Default | `false` |
| Environment | `SCRIM_RUN_ALLOW_DEGRADED` |
| Flag | `--run-allow-degraded` |
| Reload | hot |
| Weakening | **yes**: logged at start-up and on reload while active, listed in `scrim status` |

#### `run.allow-unredacted-start`

Start the agent anyway when scrim cannot start, its data plane is not ready or no session can be minted. The agent then reaches providers directly and unredacted; scrim run prints a warning.

| | |
|---|---|
| Type | bool |
| Default | `false` |
| Environment | `SCRIM_RUN_ALLOW_UNREDACTED_START` |
| Flag | `--run-allow-unredacted-start` |
| Reload | hot |
| Weakening | **yes**: logged at start-up and on reload while active, listed in `scrim status` |

#### `run.chain`

The chained upstream (for example caveman) of the session's provider requests: empty for scrim's proxy.chain.url, none for no chain, or a URL scrim allows (proxy.chain.url or proxy.chain.allowed). scrim run --chain URL and --no-chain set it. The choice is fixed when the session is minted and redaction stays before the chain.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_RUN_CHAIN` |
| Flag | none |
| Reload | hot |

#### `run.daemon-idle-timeout`

How long the daemon scrim run starts in the background (when no scrim daemon runs) keeps running after the last scrim run session ended. It then exits, so the next scrim run starts the installed version.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `30s` |
| Environment | `SCRIM_RUN_DAEMON_IDLE_TIMEOUT` |
| Flag | none |
| Reload | hot |

#### `run.environment-placeholders`

The stricter mode for the environment: give the agent a placeholder in place of each inherited environment variable whose name says it holds a secret (GITHUB_TOKEN, HCLOUD_TOKEN, ...), injected toward the hosts it is bound to. Off (the default), the variables keep their values. Either way, with the value rules of run.scan-project, their values are registered for redaction and watched on egress like project values; variables scrim run sets or removes itself, SCRIM_* and the provider key variables an agent sends its own key in are left alone. scrim run refuses to start the agent when the values cannot be registered. Read when scrim run starts. See docs/run.md.

| | |
|---|---|
| Type | bool |
| Default | `false` |
| Environment | `SCRIM_RUN_ENVIRONMENT_PLACEHOLDERS` |
| Flag | `--run-environment-placeholders` |
| Reload | hot |

#### `run.fs-view`

Session filesystem view for credential files at fixed home paths and scrim's own secret files: auto (a user and mount namespace where the host allows it, a Seatbelt profile on macOS, the home mirror elsewhere), namespace (refuse to start the agent without one), seatbelt (macOS: refuse to start the agent without sandbox-exec), home (HOME points at a mirror of the home directory without the real credential files) or off. See docs/run.md.

| | |
|---|---|
| Type | string |
| Default | `auto` |
| Environment | `SCRIM_RUN_FS_VIEW` |
| Flag | `--run-fs-view` |
| Reload | hot |
| Values | `auto`, `namespace`, `seatbelt`, `home`, `off` |

#### `run.fs-view-allow-readable-own-files`

Start scrim run sessions even when the filesystem view cannot hide some of scrim's own secret files (file: reference targets, config files, key and state directories) that the agent's user can read: outside $HOME with the home mirror, or above a path the session needs. Off, scrim run refuses to start the agent. See docs/run.md.

| | |
|---|---|
| Type | bool |
| Default | `false` |
| Environment | `SCRIM_RUN_FS_VIEW_ALLOW_READABLE_OWN_FILES` |
| Flag | `--run-fs-view-allow-readable-own-files` |
| Reload | hot |
| Weakening | **yes**: logged at start-up and on reload while active, listed in `scrim status` |

#### `run.fs-view-hide`

Home-relative paths or glob patterns hidden by the session filesystem view in addition to the fixed paths of the applied tool profiles; a leading ! takes matches out again. A ** segment matches any number of directories (**/.env hides the .env file of every project under the home directory): such a pattern matches regular files only, found by a walk of the home directory bounded in depth, entries and time that skips dependency and cache directories. See docs/run.md.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `[".ssh/id_*","!.ssh/id_*.pub","**/.env","**/.env.*","**/*.env","!**/*.example","!**/*.sample","!**/*.template","!**/*.dist","!**/*.defaults","!**/*.tmpl","!**/*.tpl"]` |
| Environment | `SCRIM_RUN_FS_VIEW_HIDE` |
| Flag | none |
| Reload | hot |

#### `run.mcp`

Register scrim mcp with the agent for this session (Claude Code --mcp-config, Codex -c mcp_servers.scrim, OpenCode OPENCODE_CONFIG_CONTENT, Gemini CLI the session copy of its settings under GEMINI_CLI_HOME), and `scrim mcp bridge <name>` for each brokered server in mcp.servers. Nothing is written to the agent's own configuration.

| | |
|---|---|
| Type | bool |
| Default | `true` |
| Environment | `SCRIM_RUN_MCP` |
| Flag | `--run-mcp` |
| Reload | hot |

#### `run.network`

The agent's network under scrim run: auto (scrim where the host can create the session network, open elsewhere), scrim (Linux: a network namespace in which every connection goes through scrim, DNS included; outside services' sockets such as the session bus and systemd --user are masked; rootless podman keeps working where the user has subordinate IDs; scrim run refuses to start the agent when the namespace cannot be created), open (the host's network; proxy and base URL settings steer clients that honour them through scrim) or proxy-only (Linux: a network namespace with loopback only, in which scrim's LLM base URL and forward proxy are the only reachable addresses). See docs/run.md.

| | |
|---|---|
| Type | string |
| Default | `auto` |
| Environment | `SCRIM_RUN_NETWORK` |
| Flag | `--run-network` |
| Reload | hot |
| Values | `auto`, `scrim`, `open`, `proxy-only` |

#### `run.placeholder-env`

Export each declared catalog placeholder that resolves for the session as an environment variable of the same name holding the placeholder, for example SCRIM_ACME_KEY=SCRIM_ACME_KEY.

| | |
|---|---|
| Type | bool |
| Default | `true` |
| Environment | `SCRIM_RUN_PLACEHOLDER_ENV` |
| Flag | `--run-placeholder-env` |
| Reload | hot |

#### `run.profiles`

Tool profiles scrim run applies: profile names, `auto` for every profile at least one catalog entry fills (an entry naming the profile in its tools list), or `none`. Profiles a selected one requires are added. See docs/cli-tools.md.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `["auto"]` |
| Environment | `SCRIM_RUN_PROFILES` |
| Flag | `--run-profiles` |
| Reload | hot |

#### `run.project-files`

More project files run.scan-project reads and run.project-overlay shows with placeholders, on top of the built-in names: project-relative glob patterns where ** matches any number of directories, for example config/*.secrets or **/.env.shared. An entry starting with all-keys: treats every value in matching files as secret whatever its key's name (all-keys:**/.envrc). As an environment variable: a JSON array or a comma-separated list. Read when scrim run starts. See docs/run.md.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `[]` |
| Environment | `SCRIM_RUN_PROJECT_FILES` |
| Flag | none |
| Reload | hot |

#### `run.project-overlay`

The stricter mode: show the agent each project file holding secret values (the files run.scan-project reads) as a read-only copy in which every value is replaced by its placeholder, so programs in the session never read the real value; they send the placeholder, and scrim's forward proxy injects the value toward the hosts it is bound to. A file git tracks unchanged against HEAD is left as it is: the repository holds the same content, and a copy would break git. Needs the namespace filesystem view (Linux). Off (the default), programs read the real files: the values are redacted from provider traffic and watched on egress, and a request carrying one toward a host its binding does not name is asked about. Read when scrim run starts. See docs/run.md.

| | |
|---|---|
| Type | bool |
| Default | `false` |
| Environment | `SCRIM_RUN_PROJECT_OVERLAY` |
| Flag | `--run-project-overlay` |
| Reload | hot |

#### `run.restore-project-values`

Restore the placeholders of a scrim run session's own project values (values read from its project files, not the environment, and bound by no catalog entry) in the responses to that session's requests, as display values are: paths, folder names and commands that contain such a value keep working. The value is still redacted from every provider request and injected only toward its bound hosts. A process in the session can then obtain the value by having the model write its placeholder into a command. Off, project values are never restored, as any credential. Read by the scrim that serves the session, whose reload applies it to running sessions. See docs/run.md.

| | |
|---|---|
| Type | bool |
| Default | `true` |
| Environment | `SCRIM_RUN_RESTORE_PROJECT_VALUES` |
| Flag | `--run-restore-project-values` |
| Reload | hot |

#### `run.scan-interval`

How often scrim run rescans the project files while the agent runs and registers changed values; 0 scans once at start.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `10s` |
| Environment | `SCRIM_RUN_SCAN_INTERVAL` |
| Flag | `--run-scan-interval` |
| Reload | hot |

#### `run.scan-project`

Scan the agent's working directory for secret values in project files (.env*, *.tfvars, application config, compose files, .npmrc) and redact them from the session's first request. scrim run refuses to start the agent when they cannot be registered.

| | |
|---|---|
| Type | bool |
| Default | `true` |
| Environment | `SCRIM_RUN_SCAN_PROJECT` |
| Flag | `--run-scan-project` |
| Reload | hot |

#### `run.ssh-agent`

Point SSH_AUTH_SOCK at scrim's ssh-agent for the session: ssh and git over ssh sign with the catalog's ssh_key entries and with your own keys (the private key files the filesystem view hides and the keys in the ssh-agent you started scrim run with), each signature decided and audited by scrim; no key enters the session.

| | |
|---|---|
| Type | bool |
| Default | `true` |
| Environment | `SCRIM_RUN_SSH_AGENT` |
| Flag | `--run-ssh-agent` |
| Reload | hot |

### session

#### `session.max-ttl`

Longest a session lasts from its mint, renewals included. A session that reaches it expires even while its agent runs.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `168h0m0s` |
| Environment | `SCRIM_SESSION_MAX_TTL` |
| Flag | none |
| Reload | restart required |

#### `session.ttl`

How long a scrim run session stays valid without renewal. scrim run renews it while its agent runs, up to session.max-ttl from the mint, and revokes it when it exits.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `12h0m0s` |
| Environment | `SCRIM_SESSION_TTL` |
| Flag | none |
| Reload | restart required |

### ssh-agent

#### `ssh-agent.known-hosts`

known_hosts files (OpenSSH format) that name the hosts scrim's ssh-agent signs logins for: a login whose session binding verifies a host key listed here sees that line's first plain host name as dest.host. Use files the agent cannot write; hashed and wildcard entries are not used.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `[]` |
| Environment | `SCRIM_SSH_AGENT_KNOWN_HOSTS` |
| Flag | none |
| Reload | hot |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

### state

#### `state.backend`

State backend for approvals, grants, sessions and audit metadata. The local profile uses sqlite ($XDG_STATE_HOME/scrim/state.db); ci and k8s use memory, which writes nothing to disk (set postgres for shared state).

| | |
|---|---|
| Type | string |
| Default | `memory` |
| Environment | `SCRIM_STATE_BACKEND` |
| Flag | `--state-backend` |
| Reload | restart required |
| Values | `memory`, `sqlite`, `postgres` |
| Profiles | local: `sqlite` |

#### `state.postgres.connect-timeout`

How long start-up waits for PostgreSQL to answer before failing.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `15s` |
| Environment | `SCRIM_STATE_POSTGRES_CONNECT_TIMEOUT` |
| Flag | none |
| Reload | restart required |

#### `state.postgres.dsn`

Reference to the PostgreSQL connection string (postgres://user:pass@host/db?sslmode=verify-full), for example env:SCRIM_PG_DSN or file:/run/secrets/scrim-dsn. It holds a password, so it is a reference.

| | |
|---|---|
| Type | secret reference (`env:`, `file:`, `cred:` or a store reference; a literal is warned about) |
| Default | empty |
| Environment | `SCRIM_STATE_POSTGRES_DSN` |
| Flag | none |
| Reload | restart required |

#### `state.postgres.max-conns`

Maximum connections in the PostgreSQL pool.

| | |
|---|---|
| Type | int |
| Default | `16` |
| Environment | `SCRIM_STATE_POSTGRES_MAX_CONNS` |
| Flag | none |
| Reload | restart required |

#### `state.sqlite.allow-network-filesystem`

Allows the SQLite state file on a network or shared filesystem (NFS, SMB, sshfs), where file locking is unreliable and the database can be corrupted. Use the postgres backend instead.

| | |
|---|---|
| Type | bool |
| Default | `false` |
| Environment | `SCRIM_STATE_SQLITE_ALLOW_NETWORK_FILESYSTEM` |
| Flag | none |
| Reload | restart required |
| Weakening | **yes**: logged at start-up and on reload while active, listed in `scrim status` |

#### `state.sqlite.path`

SQLite state file. Empty means $XDG_STATE_HOME/scrim/state.db (~/.local/state/scrim/state.db).

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_STATE_SQLITE_PATH` |
| Flag | `--state-sqlite-path` |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

### tool-proxy

#### `tool-proxy.ca.cert-file`

PEM certificate of an operator-supplied interception CA, used together with tool-proxy.ca.key. An operator-supplied CA is never rotated by scrim; a warning is logged once it is within tool-proxy.ca.rotate-before of expiry.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_TOOL_PROXY_CA_CERT_FILE` |
| Flag | none |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

#### `tool-proxy.ca.dir`

Directory of the generated interception CA (certificates, private keys, rotation state, trust manifest). Empty means $XDG_STATE_HOME/scrim/ca (~/.local/state/scrim/ca). Created with mode 0700.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_TOOL_PROXY_CA_DIR` |
| Flag | none |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

#### `tool-proxy.ca.key`

Reference to the PKCS#8 PEM private key of the operator-supplied CA in tool-proxy.ca.cert-file (env:, file:, cred: or a store reference). Empty means scrim generates and rotates its own CA.

| | |
|---|---|
| Type | secret reference (`env:`, `file:`, `cred:` or a store reference; literals rejected) |
| Default | empty |
| Environment | `SCRIM_TOOL_PROXY_CA_KEY` |
| Flag | none |
| Reload | restart required |

#### `tool-proxy.ca.overlap`

After a rotation, how long the previous CA stays trusted through a cross certificate and in the trust bundle. Capped at the previous certificate's expiry.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `168h0m0s` |
| Environment | `SCRIM_TOOL_PROXY_CA_OVERLAP` |
| Flag | none |
| Reload | restart required |

#### `tool-proxy.ca.rotate-before`

A generated CA is rotated when less than this much of its validity remains. For an operator-supplied CA it is how early the expiry warning starts.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `720h0m0s` |
| Environment | `SCRIM_TOOL_PROXY_CA_ROTATE_BEFORE` |
| Flag | none |
| Reload | restart required |

#### `tool-proxy.ca.validity`

Validity of each generated CA certificate.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `17520h0m0s` |
| Environment | `SCRIM_TOOL_PROXY_CA_VALIDITY` |
| Flag | none |
| Reload | restart required |

#### `tool-proxy.listen`

TCP address of the HTTPS tool proxy (credential injection and response redaction) for tools pointed at it directly. Empty disables it.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_TOOL_PROXY_LISTEN` |
| Flag | `--tool-proxy-listen` |
| Reload | restart required |

#### `tool-proxy.tls-listen`

TCP address of the HTTPS tool proxy over TLS. Callers must present a client certificate to the proxy (identity.client-certificates). Empty disables it.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_TOOL_PROXY_TLS_LISTEN` |
| Flag | `--tool-proxy-tls-listen` |
| Reload | restart required |

### tools

#### `tools.approval-timeout`

How long a pending approval waits for a decision before it expires as denied.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `15m0s` |
| Environment | `SCRIM_TOOLS_APPROVAL_TIMEOUT` |
| Flag | none |
| Reload | restart required |

#### `tools.grant-default-ttl`

Duration of a grant when secret_request names none.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `15m0s` |
| Environment | `SCRIM_TOOLS_GRANT_DEFAULT_TTL` |
| Flag | none |
| Reload | restart required |

#### `tools.grant-max-ttl`

Longest grant secret_request can produce. Longer requests are capped and the result says so.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `8h0m0s` |
| Environment | `SCRIM_TOOLS_GRANT_MAX_TTL` |
| Flag | none |
| Reload | restart required |

### tracing

#### `tracing.endpoint`

OTLP/HTTP collector URL for traces, for example http://127.0.0.1:4318. Empty disables export; incoming W3C trace context is still propagated.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_TRACING_ENDPOINT` |
| Flag | `--tracing-endpoint` |
| Reload | restart required |

#### `tracing.sample-ratio`

Fraction of new root traces sampled, 0 to 1. A sampled incoming parent is always followed.

| | |
|---|---|
| Type | float |
| Default | `1` |
| Environment | `SCRIM_TRACING_SAMPLE_RATIO` |
| Flag | none |
| Reload | restart required |

### valkey

#### `valkey.addresses`

Valkey (or Redis-compatible) servers as host:port, used by events.backend valkey and ratelimit.backend valkey. Several addresses of one cluster are seeds; the client discovers the rest.

| | |
|---|---|
| Type | list of strings (env: JSON array or comma-separated, `\,` for a comma) |
| Default | `[]` |
| Environment | `SCRIM_VALKEY_ADDRESSES` |
| Flag | none |
| Reload | restart required |

#### `valkey.db`

Valkey logical database (standalone servers only).

| | |
|---|---|
| Type | int |
| Default | `0` |
| Environment | `SCRIM_VALKEY_DB` |
| Flag | none |
| Reload | restart required |

#### `valkey.password`

Reference to the Valkey password (env:, file:, cred: or a store reference); empty for none.

| | |
|---|---|
| Type | secret reference (`env:`, `file:`, `cred:` or a store reference; literals rejected) |
| Default | empty |
| Environment | `SCRIM_VALKEY_PASSWORD` |
| Flag | none |
| Reload | restart required |

#### `valkey.timeout`

Dial timeout and the bound on one Valkey round trip; a connection that does not answer a ping within it is considered dead and replaced.

| | |
|---|---|
| Type | duration (`90s`, `5m`, `1h30m`) |
| Default | `5s` |
| Environment | `SCRIM_VALKEY_TIMEOUT` |
| Flag | none |
| Reload | restart required |

#### `valkey.tls`

Connect to Valkey over TLS, verifying the server against the system roots or valkey.tls-ca-file.

| | |
|---|---|
| Type | bool |
| Default | `false` |
| Environment | `SCRIM_VALKEY_TLS` |
| Flag | none |
| Reload | restart required |

#### `valkey.tls-ca-file`

PEM file of the certificate authorities that sign the Valkey server certificate; empty uses the system roots.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_VALKEY_TLS_CA_FILE` |
| Flag | none |
| Reload | restart required |
| Path | a leading `~/` and `${NAME}` are expanded, see [Paths and variables](#paths-and-variables) |

#### `valkey.username`

Valkey ACL user; empty uses the default user.

| | |
|---|---|
| Type | string |
| Default | `""` |
| Environment | `SCRIM_VALKEY_USERNAME` |
| Flag | none |
| Reload | restart required |

<!-- END GENERATED SETTINGS REFERENCE -->
