# SOPS-encrypted files

A store adapter for secrets kept in [SOPS](https://getsops.io) files, the encrypted YAML, JSON,
dotenv and INI files many teams commit next to their code. scrim decrypts them with an age key you
give it, loads the values into the redaction set and can inject them toward bound hosts like any
other store's. The store is either every file under one directory (`root`) or a list of files
(`files`). With `writable: true`, captured and generated secrets and `scrim project move` write
into these files, encrypted the way sops encrypts them, so you can keep your secrets in sops and age
without running Vault or OpenBao.

## Capabilities

<!-- BEGIN GENERATED STORE CAPABILITIES kinds=sops -->

| Kind | read | list | watch | write | glob | dynamic | per-agent check | `identity.store-login` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `sops` | yes | yes | yes | with `writable: true` | yes | no | no | none |

The columns are explained under [Capabilities](README.md#capabilities).

<!-- END GENERATED STORE CAPABILITIES -->

Without `writable: true`, a write or generate targeting the store is refused before anything is
touched, with an error such as `store team: write team://app/new.yaml: operation not supported by
this store: store team is read-only`.

## Configuration

A store over a directory:

```yaml
stores:
  team:
    kind: sops
    root: /srv/app/secrets
    age-identity: file:/run/credentials/scrim/age-key.txt
    writable: true
    recipients:
      - age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq
    format: auto
    max-size: 1MiB
    watch:
      interval: 10s
    redact:
      - team://prod/*
```

A store over a list of files, wherever they are:

```yaml
stores:
  mine:
    kind: sops
    files:
      - ~/secrets/app.enc.env
      - path: /srv/x/creds.yaml
        name: x-creds
    age-identity: file:/home/me/.config/sops/age/keys.txt
    writable: true
    recipients: [age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq]
    redact:
      - mine://*
```

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `stores.<name>.kind` | string | | `sops` |
| `stores.<name>.root` | path | | Absolute directory every reference resolves under (`~/` and `${NAME}` are expanded, see [Paths and variables](../configuration.md#paths-and-variables)). Opened at start-up; a missing root stops start-up. Set `root` or `files`, not both. Hidden from `scrim run` sessions, see [Inside scrim run sessions](#inside-scrim-run-sessions). |
| `stores.<name>.files` | list | | The files of the store, each an absolute path or one starting with `~/` (the home directory of the user scrim runs as), or a map with `path` and `name`. A file is referenced by its base name (`mine://app.enc.env`) or by its `name` (`mine://x-creds`); two files with the same base name need a `name`. A listed file's directory must exist at start-up; the file itself may not exist until it is first written. From the environment, a comma-separated list of paths. |
| `stores.<name>.writable` | bool | `false` | Declare write: captures, generated secrets and `scrim project move` write into the files ([Writing](#writing)). |
| `stores.<name>.recipients` | list | required with `writable` | The age recipients (`age1...`) scrim encrypts the files to, scrim's own among them. A new file is encrypted to exactly these, and scrim does not write into a file encrypted to any other key ([Who can read what scrim writes](#who-can-read-what-scrim-writes)). From the environment, a comma-separated list. |
| `stores.<name>.age-identity` | reference | required | The age identities that decrypt the files, in age's identity file format (one `AGE-SECRET-KEY-1...` per line, `#` comments allowed): `file:/path`, `env:NAME`, `cred:NAME` or a reference into another store. The path of `file:` may use `~/` and `${NAME}` (`file:${XDG_CONFIG_HOME}/sops/age/keys.txt`). |
| `stores.<name>.format` | string | `auto` | `auto`, `yaml`, `json`, `dotenv` or `ini`. |
| `stores.<name>.max-size` | size | `1MiB` | Larger files are refused. Accepts bytes or `KiB`, `MiB`, `GiB`, `KB`, `MB`, `GB`. |
| `stores.<name>.watch.interval` | duration | `10s` | How often watched files are checked. Each poll is offset by up to 10% of random jitter. |
| `stores.<name>.session-files` | `encrypted` or `hidden` | `encrypted` | What `scrim run` sessions see of the store's files. `encrypted` shows the files sops encrypted, and `.sops.yaml`, and hides every other file under `root` and every listed file that is not encrypted; `hidden` hides the whole `root` or every listed file. The age identity is hidden either way. See [Inside scrim run sessions](#inside-scrim-run-sessions). |

Every key can also be set from the environment, `SCRIM_` followed by the full key upper-cased with
dots and dashes as `_` (`stores.team.age-identity` is `SCRIM_STORES_TEAM_AGE_IDENTITY`). Unknown
keys fail validation and name the closest known key.

## Key handling

- scrim uses only the identity `age-identity` names. It never reads `SOPS_AGE_KEY`,
  `SOPS_AGE_KEY_FILE`, `~/.config/sops/age/keys.txt` or SSH keys on its own. To use one of those,
  point `age-identity` at it explicitly (`file:~/.config/sops/age/keys.txt`,
  `env:SOPS_AGE_KEY`). `~/` is the home of the user scrim runs as, which for the system service is
  `/var/lib/scrim`.
- `age-identity` is a credential field: it is resolved when the configuration loads (an `env:`,
  `file:` or `cred:` reference that does not resolve stops start-up), masked in
  `scrim config show`, and a literal key in the config file is warned about. An identity that
  does not parse reports the store as `locked` (`scrim doctor`, `/readyz`), and nothing is
  decrypted.
- The resolved identity is wiped once parsed. scrim keeps each `AGE-SECRET-KEY-` line in memory,
  wiped when the store closes, and adds it to the redaction set, so an agent that finds the key
  cannot send it to a model provider. The age library keeps its own parsed copy of the key for as
  long as the store is open.
- Give scrim a key of its own: add its recipient (`age-keygen -y key.txt`) to the files' recipients
  in `.sops.yaml` and run `sops updatekeys`, rather than sharing a person's key.

<!-- docs-test: skip: needs the sops and age binaries -->
```sh
age-keygen -o /run/credentials/scrim/age-key.txt
sops updatekeys --yes prod/app.yaml
```

Only age recipients are supported. A file encrypted only to PGP, a cloud KMS or Vault transit keys,
or split into several key groups with Shamir secret sharing, is refused as unsupported; add an age
recipient to it.

## Formats

The format comes from the file's name under `auto` (the file's own name, not its reference name in
a `files` store): `.yaml` and `.yml` are YAML, `.json` is JSON,
names ending in `.env` or starting with `.env` are dotenv, `.ini` is INI, and anything else is read
as JSON, which is how sops stores binary files (`sops encrypt cert.pem` writes a JSON document whose
one key, `data`, holds the file). Set `format` when every file of the store has one format whatever
its name.

The files must be as sops wrote them. scrim implements SOPS decryption itself, compatible with
sops 3: it opens the data key with age, decrypts every value with AES-256-GCM bound to its key path,
and recomputes the file's MAC over every value. A file whose MAC does not match, or whose values were
moved, edited, added or removed by anything but sops, is refused with a permission error, and none
of its values is returned. The encryption rules sops records in the file (`unencrypted_suffix`,
`encrypted_suffix`, `unencrypted_regex`, `encrypted_regex`, `mac_only_encrypted`) are honoured.

Not supported: `encrypted_comment_regex` and `unencrypted_comment_regex`, YAML files with several
documents, and INI values in triple quotes or backquotes. Such files are refused as unsupported.

## References and key paths

References: `team://<path under root>[#key-path]`, for example `team://prod/app.yaml` (every value
in the file) or `team://prod/app.yaml#db/password` (one). Paths are always relative to `root`. A
reference with a `..` segment or an absolute path is rejected as invalid, and a symlink that
resolves outside `root` is refused as a permission error. In a `files` store a reference names one
of the files, `mine://app.enc.env#API_TOKEN`; any other name is not found. Version selectors are
refused.

A field is the key path of an encrypted value in the decrypted document:

- Map keys and list positions joined by `/`: `db/password`, `servers/0/token`, `servers/1`.
  List positions count from 0 as the decrypted file shows them (sops keeps comments inside lists
  as hidden items; they are not counted).
- A key that contains `/` or `~` is escaped as in JSON Pointer (RFC 6901): `~` as `~0`, `/` as `~1`.
  The key `api.example.com/v1` is the field `api.example.com~1v1`; dots need no escaping.
- dotenv files have one level: `team://prod/.env#DATABASE_PASSWORD`.
- INI fields are `section/key`: `team://prod/app.ini#database/password`. Keys before the first
  section are in the `DEFAULT` section (`DEFAULT/key`).
- Numbers and booleans sops encrypted are returned as the decrypted document shows them (`5432`,
  `1.5`, `true`).
- Values sops left unencrypted (keys ending in `_unencrypted` by default, or outside an
  `encrypted_regex`) are covered by the MAC but are not fields: they are not secrets, and reading
  one is not found. Empty strings and `null` are not fields either.

## Writing

With `writable: true` the store takes writes: `secret_capture` and `secret_gen` (from an agent, a
rule or `scrim secret capture` and `scrim secret gen`), `scrim secret put` and `scrim project move`.
They go through scrim's policy, approvals and audit log like a write to any other store: the policy
decides on the `write` action with the reference, the audit log records the reference, never the
value.

A write sets fields in one file and keeps everything else in it: the other values, the comments sops
encrypted, the order of the keys, unencrypted keys and the recipients.
A field that does not exist yet is added, creating the maps on its key path (`db/new/key`), the
INI section (`section/key`) or the dotenv line; scrim does not add list items. Written values are
encrypted as strings. A field the file's encryption rule leaves unencrypted (`password_unencrypted`,
or a key outside an `encrypted_regex`) is refused, so a secret is never written in clear. A
create-only write (one without `--overwrite`, for example) fails when one of its fields already
exists in the file, not when the file exists.

Updating a file needs scrim's age key to be one of its recipients. sops encrypts every value with one
data key per file and protects the file with a MAC over all values, so a value cannot be replaced
without that data key and every other value. scrim opens the data key with its identity and checks
the file's MAC (a file someone tampered with is refused, not signed again). It then encrypts the
whole file again under a new data key: every value and comment with the additional data it had, the
new values with their key paths, a new MAC and `lastmodified`, and the new data key encrypted to the
file's recipients. Everyone who could decrypt the file still can. Like `sops edit`, which encrypts
every value again with new IVs, a write changes every encrypted line of the file.

A new file gets a new data key, encrypted to the store's `recipients`. Its encryption rule
(`unencrypted_suffix`, `encrypted_regex` and the others, `mac_only_encrypted`) comes from the
`.sops.yaml` creation rule sops would use for it: the nearest `.sops.yaml` in the file's directory or
above it, and in it the first creation rule whose `path_regex` matches the file's path relative to
that directory (or that has no `path_regex`). Without a `.sops.yaml` or a matching rule, the file gets
sops' default rule (keys ending in `_unencrypted` stay in clear). Under `root`, a `.sops.yaml` that is
a symlink out of the root, or reached through one, fails the write instead of being read. The rule's
recipients are not used:
scrim refuses to create a file when the rule names

- an `age` recipient (a comma-separated string or a list, or one key group's `age` list) that is not
  in the store's `recipients`,
- keys scrim cannot encrypt to (PGP, a cloud KMS, Vault transit, age plugins or SSH recipients) or
  several key groups.

scrim also refuses when its own age key is not among the store's `recipients`, since it could not
read the file back. The `sops` command looks for `.sops.yaml` from the directory it runs in, so run
it from the files' directory or below the `.sops.yaml` to get the same rule. A new file is created
with mode `0600` (an updated file keeps its mode) and the format of its name; under `format: auto`,
a file without a `.yaml`, `.yml`, `.json`, `.env` or `.ini` name is a binary file to sops and holds
only the field `data`.

### Who can read what scrim writes

Only the store's `recipients`. They come from scrim's configuration, never from a file next to the
store's files, because those may be writable by an agent scrim keeps secrets from: `scrim run` hides
the store's files from the session, but not a `.sops.yaml` beside the listed files of a `files`
store or above `root`, and not a listed file that did not exist when the session started. So:

- A `.sops.yaml` rule that adds a recipient, or a closer `.sops.yaml` in a subdirectory, makes the
  write fail with a permission error naming that recipient; nothing is created.
- A file encrypted to any key outside `recipients` (age, PGP or a KMS) is not written to, so a file
  planted or edited earlier with an extra recipient cannot receive a secret.
- A file encrypted only to `recipients` but made by someone else, who therefore knows its data key,
  gains them nothing: every write moves the file to a data key scrim made.

A session that can write a listed file can still replace or delete it, losing what it held, and
scrim reads whatever SOPS file is there.

How the file is replaced:

- Under `root`, scrim writes the new content to a temporary file next to it, syncs it and renames
  it over the file, so readers see the old file or the new one. A symlink is refused, since the
  rename would replace the link.
- In a `files` store, scrim rewrites an existing file in place, keeping its inode: `scrim run`
  hides each listed file by mounting over it in the session's namespace, and a rename would detach
  that mount and show the new file to running sessions. The new content is synced to a temporary
  file next to it first; if the in-place write fails, that copy is kept and its path is in the
  error. A symlink is written through to its target. A new file is created through a temporary file.

Before replacing the file, scrim decrypts what it is about to write and checks every value reads
back, then reads the file again. If it changed since scrim read it (someone saved it), scrim starts
over on the new content, so their change is kept and the field is set on top of it; a file that
keeps changing fails the write with a conflict. scrim's own writes to a store run one at a time.
`sops edit` gives no such protection: it decrypts to a temporary file and writes the whole file when
the editor closes, so a scrim write made while a `sops edit` of the same file is open is lost when
that edit is saved. The watch then reports the file as changed.

The files a write produces are sops files: `sops decrypt` reads them, and `sops edit` and
`sops set` change them; scrim's tests check both directions against the sops release CI pins. YAML
is written with sops' indentation of 4 and JSON indented by a tab, as sops writes them. A file scrim
creates records the sops version whose format scrim writes (`version: 3.13.3`); a file it updates
keeps its version.

## Worked example: a writable store with age

Make an age key for scrim, readable only by the user scrim runs as:

<!-- docs-test: skip: needs the sops and age binaries -->
```sh
age-keygen -o ~/.config/scrim/age-key.txt
chmod 600 ~/.config/scrim/age-key.txt
age-keygen -y ~/.config/scrim/age-key.txt   # prints scrim's recipient, age1...
```

`~/secrets/.sops.yaml`, so `sops` uses the same two recipients, your own and scrim's:

```yaml
creation_rules:
  - path_regex: \.(yaml|env)$
    age: >-
      age1yourownrecipient...,
      age1scrimsrecipient...
```

Give scrim's recipient to the files that exist already, then configure the store with the same two
recipients:

<!-- docs-test: skip: needs the sops binary -->
```sh
cd ~/secrets && sops updatekeys --yes app.enc.env
```

```yaml
stores:
  mine:
    kind: sops
    files:
      - ~/secrets/app.enc.env
      - ~/secrets/captured.yaml
    age-identity: file:/home/me/.config/scrim/age-key.txt
    writable: true
    recipients:
      - age1yourownrecipient...
      - age1scrimsrecipient...
    redact:
      - mine://*
```

A rule that captures a token into `mine://captured.yaml#github/token` creates `captured.yaml` on
its first capture, encrypted to both recipients; you read it with `sops decrypt captured.yaml` and
scrim reads it with its own key. `~/secrets/.sops.yaml` and any other file in `~/secrets` stay
visible to agents started with `scrim run`; only the listed files that exist are hidden. An agent
that edits `.sops.yaml` to add its own recipient only makes scrim's writes fail.

## Listing and watch

Listing walks the prefix directory recursively and returns every SOPS file, with its field names and
labels read from the file's plaintext metadata: nothing is decrypted to list. Files that parse but
carry no `sops` metadata (`.sops.yaml`, a plain README) are left out; a file that does not parse is
listed, so reading it reports the error. A listed secret's version is its modification time and
size. A `files` store lists the listed files that exist, by name.

A trailing `*` right after part of a name is a glob over paths under `root`, as in the
[file source](local.md#file): `team://prod/app-*` covers `prod/app-db.yaml` and
`prod/app-cache/token.json`.

Watch polls (see `watch.interval`), each file on its own. It reports a file as changed when its
size, modification time or content changes, and as deleted when it disappears. Content is compared
through a keyed digest of the encrypted file held only in memory, with a random key per process; the
digest is never shown or stored. A poll that fails reports nothing and keeps the previous state.

## Labels

Every SOPS secret carries native labels for policy rules (see [labels](README.md#labels)), all taken
from the file's plaintext metadata, never from a value:

| Key | Meaning |
| --- | --- |
| `sops.root` | The configured root (not set in a `files` store). |
| `sops.path` | Absolute path of the file. |
| `sops.format` | `yaml`, `json`, `dotenv` or `ini`. |
| `sops.version` | sops version that last wrote the file. |
| `sops.lastmodified` | When sops last wrote the file (RFC 3339). |
| `sops.key-type` | Kinds of master keys in the file: `age`, `pgp`, `kms`, `gcp-kms`, `azure-kv`, `hc-vault`, `hckms` (multi-valued). |
| `sops.age-recipient` | age recipients (multi-valued: `"sops.age-recipient.age1..." in secret.labels`). |
| `sops.pgp-fingerprint` | PGP fingerprints (multi-valued). |
| `sops.mac-only-encrypted` | `true` when the MAC covers only encrypted values. |
| `sops.unencrypted-suffix`, `sops.encrypted-suffix`, `sops.unencrypted-regex`, `sops.encrypted-regex` | The file's encryption rule. |
| `sops.key-groups`, `sops.shamir-threshold` | Set for files split into several key groups. |

```yaml
rules:
  # Secrets from production SOPS files, or files a given key can open, must be approved.
  - name: prod-sops-asks
    decision: ask
    when: >-
      secret.store == "team" && (
        secret.labels["sops.path"].startsWith("/srv/app/secrets/prod/") ||
        "sops.age-recipient.age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq" in secret.labels)
```

## Inside scrim run sessions

The file behind a `file:` `age-identity` is one of scrim's own files
([run.md](../run.md#scrims-own-files)), and so are the store's files that sops did not encrypt.
When the agent's user can read them, `scrim run` hides them from the whole session, the agent and
every process it starts.

The encrypted files themselves stay visible (`session-files: encrypted`, the default). Without the
key they are ciphertext, the same ciphertext a repository that tracks them holds in its history, and
a repository whose worktree hides tracked files breaks in a session: `git status` reports them
changed, and `git stash` and `git pull --autostash` fail with "Permission denied". A file is shown
when it parses as a sops document with valid sops metadata, up to 1 MiB; a root with more than
10,000 entries is hidden whole. What a visible file allows:

- The session can read the encrypted values, the key names (sops leaves keys in plaintext) and any
  value an `unencrypted_suffix` or `unencrypted_regex` rule leaves in plaintext.
- The session can change or replace the files, as it could through git. A file it encrypts to
  scrim's recipients holds values the agent chose, so scrim learns nothing secret from it; a file it
  deletes loses what it held.

Set `session-files: hidden` to hide the whole `root`, or every listed file, as before 3.0.2.

How a path is hidden:

- With the namespace view (Linux), an empty directory or file with mode 0000 is mounted over each
  hidden path. Reading it, or the age key file, fails with "Permission denied"; `sops -d` and
  `sops edit` fail for want of the key even on a visible file.
- With the home mirror (macOS, hosts without user namespaces), a `root` under `$HOME` is left out of
  the session home. A `root` outside `$HOME` cannot be hidden, and `scrim run` refuses to start the
  agent (exit 125) unless `run.fs-view-allow-readable-own-files` is set.

So any tool the agent runs that decrypts the same files fails inside a session: `sops` itself, a
deploy script that decrypts them, a test that loads `secrets/dev.yaml`. scrim does not tell these
reads apart from an agent reading the secrets, which is what the view is for.

What to do instead:

- Keep the store's `root` separate from the files the project needs. Point it at a directory that
  holds only the SOPS files scrim loads (`secrets/` rather than the checkout), and keep anything a
  build or deploy step reads outside it. Read the values through scrim: tool profiles and the exec
  broker give a command the decrypted value without the agent holding it.
- Run scrim as its own user (`sudo scrim install --system --agent-user $USER`) with the SOPS files
  readable only by that user. Files the agent's user cannot read are not hidden (they need no
  cover), and the agent cannot decrypt them either.
- Set `run.fs-view-allow-readable-own-files: true` to start sessions that leave readable own files
  in place. This is a weakening setting: it only applies to files the view cannot hide (outside
  `$HOME` with the home mirror, or a directory that holds the session directory, the agent API socket
  or the scrim executable). The namespace view still hides every other one. Whatever stays readable,
  the agent can read, including the age key, and from there every value in the files. `scrim run`
  prints each such file, and `scrim status` lists them.
- `scrim run --run-fs-view off` turns the whole view off for one session: nothing is hidden, neither
  scrim's own files nor the credential files of tool profiles. The agent can then read the age key
  and decrypt every file itself, so use it only for a session you would trust with the values.

`scrim run --print-env` shows what the view hides, each own file marked `scrim's own:` with the
setting or store field that points at it.

## Least privilege

- Run scrim as its own user with its own age key, readable only by that user (mode `0600`), for
  example as a systemd credential (`cred:age-key`).
- Point `root` at the directory that holds the SOPS files, not at a whole repository checkout: every
  file under it can be listed by name. A `files` store reaches only the files it lists.
- `scrim run` hides scrim's own files from the agent's session ([run.md](../run.md#scrims-own-files)):
  the whole `root` directory, or exactly the listed files of a `files` store, so other files next to
  them stay usable by the agent's tools.
- A writable store encrypts only to its configured `recipients`, so whoever can write the files or
  the `.sops.yaml` next to them cannot add a reader ([Who can read what scrim
  writes](#who-can-read-what-scrim-writes)). They can still replace or delete a file and what it
  holds: keep the files writable only by you and scrim.
- Agents never read these values back through scrim. They see references, key paths and labels only.

## Limitations

- Read-only unless `writable: true`. Writes encrypt only to age X25519 recipients, add no list
  items and store no labels; written values are strings.
- A write made while a `sops edit` of the same file is open is lost when that edit is saved
  ([Writing](#writing)).
- A session that can write a listed file (one that did not exist when it started) can replace or
  delete it and the secrets in it, though it cannot read what scrim writes there ([Who can read what
  scrim writes](#who-can-read-what-scrim-writes)).
- Files are read whole into memory (up to `max-size`). The file buffer and the decrypted values are
  wiped once the fields are copied out. Encrypted floats and timestamps are re-formatted through a
  short-lived Go string to verify the MAC, and the unencrypted parts of a file pass through the YAML,
  JSON or INI parser as strings.
- The previous value of a rotated secret is kept only through scrim's own retention of old values in
  the redaction set.
