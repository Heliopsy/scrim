## Context

The brief: the agent never sees a project value, programs it starts can still use it over the
network, the zero-config case covers every project's `.env` under the home directory. The owner's
goal: use Claude Code, OpenCode, Codex and the Gemini CLI freely without worrying that they take the
`.env` files. Edge cases are judged against that: where a choice is between leaving part of a value
readable and hiding more than needed, the file is hidden.

## Decisions

### D1. The copy is read-only

A writable copy would let the agent edit a file whose placeholders no longer match the real file. A
rescan would then have to choose between dropping the agent's edit (silent) and writing the edit
back with the placeholders turned into values. The second restores credential values into an
agent's file edit, which AGENTS.md forbids. So the copy is mounted read-only: an edit fails with
`EROFS`, loudly, and the real file is never touched. A file without values is not overlaid, so
moving its secrets into a store (`scrim project move`, optional) also lets the agent edit it.

Only files with at least one value are overlaid. Compose files and `config/*.yaml` match the scan
too, and agents edit those; leaving value-free files alone keeps them writable.

### D2. Copies are rendered from the bytes the scan read

`projectscan.Options.KeepContent` keeps each scanned file's bytes (in `secret.Value`, wiped with the
result), and `Result.Render` replaces the recorded spans in them. Re-reading the file would race an
edit between scan and render and could leave a value the registration never saw. An escaped
double-quoted value gets the placeholder of its decoded twin, the string the application uses.

### D3. Placeholder form

Order: the catalog's declared placeholder, else the format-preserving (shaped) one, else the bracket
form. `projectscan.Fit` keeps a shaped or declared placeholder only when it is made of characters
that mean the same quoted or not in every format the scan reads (`[A-Za-z0-9._~+/=:-]`); otherwise
the bracket form, whose characters are safe everywhere outside URLs. Inside a URL the placeholder
must be URL-unreserved, else the bracket form is percent-encoded with upper-case hex, one of the
forms the tool proxy matches. Project values get `placeholder_format: shape` in the snapshot (unless
a catalog credential with the same value decides) so the shaped placeholder resolves.

### D4. Bindings are resolved in the daemon, hints come from scrim run

The daemon holds the catalog and the store values; `scrim run` holds the file. So `scrim run` infers
hosts (reusing `catalog.InferHost` and `catalog.URLPrefix`, which `scrim catalog suggest` now uses as
well) and sends them as hints; the daemon applies the order: catalog entry for the place, catalog
credential with the same value, hints, none. Hints only bind a value the caller itself supplied, so a
session (or the agent, which shares the session's identity) that registers its own values gains
nothing it did not have. Hosts are checked with the catalog's host validation.

A catalog entry's reference `project://.env#KEY` binds that key only. `Catalog.Ref`'s rule that a
reference to another field of the same secret takes the entry's hosts does not hold for files: the
entry for one key of `.env` says nothing about its other keys. `project://.env` (no field) binds the
whole file.

A value equal to a bound catalog credential gets that credential's slug, so its snapshot entry is
the same as the store's and is deduplicated: the overlay shows the credential's own placeholder.

The brief listed the provider table before a URL in the same file. `scrim catalog suggest` uses the
other order, and a URL setting with the same prefix is the more specific signal
(`OPENAI_BASE_URL` pointing at a proxy or Azure), so the overlay follows `catalog suggest`.

Inferred bindings inject into headers only, as a catalog entry without `inject` does.

The response of `PUT /v1/sessions/self/values` carries placeholders, which are public. The request
framing changed (hints after each value) under a new content type, so a daemon that only knows the
old framing refuses it instead of misreading it. A daemon that answers without placeholders leaves
the files readable, with a warning.

Project values are bound for every session of the daemon, not only the one that registered them: a
placeholder is an HMAC of the value, so another session can only send it if it knows the value's
placeholder, and the value only goes to its bound hosts. This matches catalog credentials.

### D5. The keeper

Testing showed that renaming a file over a covered path outside the session detaches the session's
bind mount there (the kernel removes mounts on a dentry unlinked in another mount namespace), and the
session then reads the new real file. This also affected profile paths and `run.fs-view-hide` before
this change. Editors save that way, so the overlay needs an answer.

Go cannot `setns` into a user namespace (multi-threaded), so `scrim run` cannot mount into the
session itself. The helper therefore starts a keeper before it executes the agent: started twice so
the agent never has it as a child, in its own session, standard streams on `/dev/null`, every other
inherited descriptor closed, not dumpable, `no_new_privs`, holding `CAP_SYS_ADMIN` in the session's
user namespace only, so the agent cannot ptrace it. It reads mount requests from a socket only it and
`scrim run` hold, accepts sources only inside the view's directory, and mounts a cover again when the
target no longer shows its source. `scrim run` checks every covered path twice a second (by
`os.SameFile` against the last check) and asks the keeper. The agent can kill the keeper (same uid);
then the next change stops the agent, which is the fail-closed answer.

The window between a replacement and the next check (up to half a second) and an editor's
temporary file are not covered; the docs say so.

### D6. New files mid-session

A project file created after the start is picked up by the next rescan: at once when a matching
name appears in the project directory or a directory holding a scanned file (checked with the
covered paths), otherwise within `run.scan-interval`. Once it holds values it is overlaid and
`scrim run` prints a line. A file the agent itself wrote is covered the same way; it is not
clobbered (the file on disk is unchanged), it becomes read-only for the agent, and the line says so.
Files matching `run.fs-view-hide` that appear after the start are not hidden (documented).

### D7. Home-wide hide bound

One walk serves every `**` pattern, bounded at 8 levels, 200,000 entries, 2,000 matches and 3
seconds, skipping the project scan's directories plus a few large home-relative ones. Only regular
files match a `**` pattern, so a virtualenv named `.env` is not hidden. Project files the scan read
are exempt: a file with values is overlaid, one without stays readable for the session's programs.

### D8. Network default stays open

A first version made `run.network: auto` the default (`proxy-only` for sessions with the overlay).
The owner decided the default stays `open`, as in 1.x: `proxy-only` changes what works in a
session (no inbound access to dev servers, no local databases, containers, buses or ssh), and that
should be a choice. `auto` is removed rather than kept as an option: with the default `open` it would
only be a second spelling of "proxy-only where possible", and a setting that silently means
different networks on different hosts is harder to reason about than an explicit `proxy-only`,
which refuses when it cannot be had.

What remains is the warning. With the overlay active and the network `open`, `scrim run` prints that
a command in the session can still have a service outside it (a container engine, `systemd --user`,
D-Bus) read the real project files, and that `run.network: proxy-only` closes this.

### D10. Is this breaking?

Yes, and the commit says so. The network no longer changes, but with the defaults an agent session
on Linux now differs from 1.x where users will notice: overlaid project files are read-only for the
agent; programs the agent starts read placeholders instead of values, so a value used in-process (a
signing key, a database password) no longer works inside the session; the default
`run.fs-view-hide` hides every other project's `.env`, and the working directory's parents' `.env`
files, from the session; short values of secret keys are masked. Each has an opt-out
(`run.project-overlay: false`, `run.fs-view-hide`), and the release is 2.0.0.

### D11. run.project-files and all-keys

The registry's list settings hold strings, in the file, in the environment and on the command line
alike. An entry is a pattern, or `all-keys:` followed by a pattern: the same string in every source
(`SCRIM_RUN_PROJECT_FILES='**/.env.shared,all-keys:**/.envrc'` or a JSON array). An object form
(`{path, all-keys}`) would need a new kind of setting for this one key, with its own schema, docs
and environment parsing; a prefix keeps it a plain list, as `!` already does for
`run.fs-view-hide`.

Under `all-keys` every value is secret whatever its key, except what holds no secret: empty values,
references (`${X}`, `$X`, `{{scrim:...}}`, `SCRIM_*`), placeholders, booleans (`true`, `false`,
`yes`, `no`, `on`, `off`, `null`, `none`), punctuation and one repeated character. Numbers are not
skipped: a PIN, an account number or a numeric password is the secret in some files, and the user
said every value is. Comments are never values. A URL is replaced whole, not only its password: a
webhook URL carries its token in the path.

No minimum length. A value under a secret key, or under `all-keys`, is registered and gets a
placeholder whatever its length: a short or default password (`postgres`, `root`, a PIN) is still
the secret the file holds, and the user should not have to move it into a store or change it before
scrim hides it. The cost is that the redaction set replaces those few characters where they occur in
model traffic; the data plane matches short values as whole words to keep that narrow. An older
data plane refuses values under 4 bytes and reports them as unprotected; the daemon passes that on
per value, `scrim run` warns naming file, line and key, and the overlay shows such a value as
asterisks rather than a placeholder that stands for nothing. An earlier revision of this change
left values under 8 bytes unregistered and showed them as asterisks.

### D12. Dotenv readings

There is no dotenv standard, and the parsers in use disagree. The reader takes, wherever they
differ, the reading under which the longest span is a value, so that replacing it leaves nothing of
the value under any reading; where no reading is safe, the file is hidden instead of copied.

| Input | Node dotenv | python-dotenv | godotenv | compose env_file | Chosen |
| --- | --- | --- | --- | --- | --- |
| `KEY=abc#def` | value `abc` | value `abc#def` | value `abc#def` | value `abc#def` | `abc#def`: the longer span covers both |
| `KEY=abc #c` | `abc` | `abc` | `abc` | `abc` | `abc` |
| `"..."` across lines | one value | one value | one value | one value | one value |
| `'a\'b'` | escape (does not end) | escape | ends at `\'` | varies | on one line, the whole rest of the line; spanning lines, hidden |
| `"ab"cd` | one unquoted value `"ab"cd` | `ab`, then an error | error | error | on one line, the whole rest of the line (Node's reading, the longest); spanning lines, hidden |
| `` `...` `` | quoted, may span lines | literal backticks | literal | literal | the span inside the backticks; either way no byte of the value is left |
| `\n` in `"..."` | newline | newline | newline | newline | decoded for the placeholder, raw span replaced |
| `KEY: value` | accepted | invalid line | accepted | invalid | accepted: hiding the value is never wrong |
| `${X}`, `$X` | literal | expanded | expanded | expanded | a reference: left as written |
| repeated key | one wins | last wins | varies | varies | every occurrence replaced |
| unterminated quote | varies | to the end of the file | error | error | hidden |
| other text on a line | ignored | warning, ignored | error | error | hidden |

The cells follow each project's documentation and source where they are explicit; "varies" marks
behaviour that differs across versions. Hidden files are, in practice: a `.env` with a line that is
not `KEY=VALUE` (a bare word, shell code such as direnv's `use nix`), an unclosed quote, or a quoted
value spanning lines with text after its closing quote or `\'` inside single quotes; and in YAML, JSON and other line-read files, a secret
key whose value is a block (`password: |`) or an unclosed quote. A file that becomes unparsable
mid-session is hidden over its earlier copy.

### D13. Ancestors and absolute patterns

The home walk is bounded, and a `.env` above the working directory is read by many tools (Node
dotenv's `path`, direnv, docker compose's project directory). So the working directory and each
directory above it up to `/` are listed directly, before and regardless of the walk: dotenv names
and files matching a hide pattern there are hidden. That costs one directory listing per level.

Absolute patterns are matched once, not per home directory. A `**` one is walked from its literal
prefix, under the same bounds as the home walk, and the prefix must name a directory below `/`
(`/**/.env`, `/*/**/.env` are refused). Absolute targets need the namespace view, which mounts at
any path; the home mirror can only leave out files under `$HOME`, and lists the rest as not
covered.

### D9. Only the launcher registers project values

The session token is in the agent's environment (it is how `scrim mcp` and the tool profiles' helpers
reach the agent API), and `PUT /v1/sessions/self/values` accepted any caller holding it. With D4
that endpoint became a guessing oracle: the agent could register up to 1,000 guesses per request,
and a guess equal to a catalog credential's value took that credential's binding, visible in the
answer and, with the answer scrubbed, still through injection (the guess would now be injected
toward the credential's hosts). Before this change registered values were redact-only and confirmed
nothing. The same token also let the agent replace or empty the session's set, dropping values
from redaction and the overlay mid-session.

Stripping the answer would not close it, so the endpoint is closed to the agent. A session records
its root process (PID and start time) when `scrim run` mints it, and the daemon already walks the
caller's process tree to check a session token. `Verify` now also says whether the caller is the
root itself (same PID, same start time), and the endpoint refuses (`forbidden`, audited) every other
caller of the session: the agent and everything it starts are descendants, never the root, and a
process that reuses the PID has another start time. `scrim run` makes the call from its own
process, so nothing changes for it.

A separate launcher credential was the alternative. It would need a second secret kept out of the
agent's environment, files and memory, while the agent runs as the same user; the peer check needs
no new secret and rests on what already binds the token, the kernel's view of the caller's process.
Both fail the same way against an agent that can ptrace `scrim run` (same user, no namespace view,
`kernel.yama.ptrace_scope=0`): that agent can act as `scrim run` for anything. In the namespace view
the agent runs in a child user namespace and cannot ptrace processes outside it.

## Risks

- With the default `open` network, a command can still have a service outside the session read
  the real files; `scrim run` says so, and `proxy-only` closes it.
- Hiding unparsable files can break a program in the session that reads them; that is the price of
  never showing a partly replaced copy.
- Detection is only as good as the scan; values under keys that do not look secret stay in the copy.
