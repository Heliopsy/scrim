## Why

`scrim run` registers the secret values it finds in project files for redaction, but the agent still
reads the real file: `cat .env` puts the value in the local transcript (docs/limitations.md, "The
agent's own disk"), and a program the agent starts sends it wherever it likes. Hiding a file takes a
`run.fs-view-hide` entry per path, home-relative and one level deep, so the `.env` files of other
projects under the home directory stay readable, and so does a `.env` in a parent directory. The
scan only reads single-line values under keys that look secret, so multi-line keys and secrets under
other names stay readable too.

## What Changes

- **Project file overlay.** In the namespace view, each project file holding values the scan finds
  is replaced, for the agent, by a read-only copy in the session directory: the same bytes with each
  value replaced by its placeholder (declared, format-preserving, or the bracket form; percent-encoded
  inside a URL). Rescans rewrite the copies in place; a file that holds values for the first time
  is overlaid and announced. New setting `run.project-overlay` (default on).
- **Project values are injectable.** A project value is bound to hosts by a catalog entry for its
  place (`project://<file>#<key>` or `project://<file>`), by a catalog credential with the same value,
  or by the host `scrim run` infers from the project (`scrim catalog suggest`'s inference: a URL in
  the same file, a known provider). A value with none is refused everywhere. The local API's
  `PUT /v1/sessions/self/values` takes the inferred hosts (new framing
  `application/vnd.scrim.session-values.v2`) and answers with each value's placeholders and
  binding. `scrim run` prints each overlaid file and key with its hosts or "unbound" before the agent
  starts, and which protections are and are not active.
- **Home-wide hide.** `run.fs-view-hide` accepts `**` segments, matched against one bounded walk of
  the home directory (8 levels, 200,000 entries, 2,000 matches, 3 seconds; dependency and cache
  directories skipped; regular files only). The default adds `**/.env`, `**/.env.*`, `**/*.env` and
  excludes the example suffixes.
- **Covered paths replaced outside the session.** A keeper process stays in the session's namespaces
  and covers a path again when `scrim run` sees it replaced (an editor's save renames a new file
  over it, which detaches the mount). If it cannot, `scrim run` stops the agent.
- **More files, every key.** `run.project-files` adds project-relative patterns (with `**`); an
  `all-keys:` entry treats every value in matching files as secret. Values of any length are
  registered and get placeholders; only an older data plane that refuses values under 4 bytes
  leaves them as asterisks, with a warning.
- **Dotenv reader that fails closed.** `.env`-style files are read with multi-line quoted values,
  `export`, CRLF, a byte order mark, comments and duplicate keys; a file that cannot be read with
  confidence is hidden, never copied.
- **Ancestors and absolute patterns.** The working directory and every directory above it are
  checked directly for dotenv files and hide-pattern matches. `run.fs-view-hide` accepts absolute
  patterns, `**` ones walked from their literal prefix under the same bounds.
- **Secrets in the environment.** Inherited variables whose name looks secret (`GITHUB_TOKEN`,
  `HCLOUD_TOKEN`), with a value the scan would register, are registered with every registration of
  the project values (`project://$env#<NAME>`) and reach the agent as placeholders, injected toward
  their bound hosts. Variables `scrim run` sets or removes, `SCRIM_*` and the provider key variables
  the agent sends its own key in are left alone. New setting `run.environment-placeholders` (default
  on).
- `run.network` keeps its 1.x default (`open`). With the overlay active and the network open,
  `scrim run` warns that services outside the session can read the real files and that
  `run.network: proxy-only` closes this.
- **BREAKING** With the defaults, overlaid project files are read-only for the agent, programs in
  the session read placeholders (values used in-process stop working there), other projects' and
  parent directories' `.env` files are hidden, short secret values are masked, and secret-looking
  environment variables hold placeholders. Opt-outs: `run.project-overlay: false`,
  `run.fs-view-hide`, `run.environment-placeholders: false`.

## Impact

- Affected specs: credential-injection ("Secrets in project files", "Project values in force before
  the first request" modified; overlay, binding, project files, dotenv reading, hide and keeper
  requirements added).
- Affected code: internal/projectscan (kept content, URL hosts, `Render`, `Fit`), internal/catalog
  (`URLPrefix`, `InferHost`, `ValidHost`), internal/localapi (values framing, response),
  internal/daemon (projectbind.go, snapshot), internal/fsview (overlay entries, `**`, keeper),
  internal/run (overlay, watch, protections), internal/cli.
- Docs: run.md, limitations.md, configuration.md (generated).
- Users: overlaid files are read-only for the agent; values used in-process (signing keys, database
  passwords) get a placeholder that does not work inside the session; other projects' `.env` files
  are hidden. The network is unchanged. The release is a major version.
