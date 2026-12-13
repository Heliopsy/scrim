# Design: Seatbelt view on macOS

## Context

The namespace view (Linux) bind-mounts an empty 0000 file or the profile's generated file over each
covered path, in a user and mount namespace the agent cannot leave. macOS has no mount namespaces,
so the only view there was the home mirror, which changes where `HOME` leads and nothing else.

Seatbelt is the kernel sandbox behind `sandbox-exec(1)`, App Sandbox and the sandboxes Claude Code
and Codex build for their own commands. A profile is a list of SBPL rules over operations
(`file-read*`, `file-write*`, `network-outbound`, ...) and filters (`literal`, `subpath`, `regex`,
`vnode-type`, `remote unix-socket`); the last rule that matches an operation decides. `sandbox-exec`
applies a profile to itself and executes the command in place. The profile is inherited across
`fork` and `exec` and cannot be removed by the process. `sandbox-exec` and `sandbox_init` are
marked deprecated but ship with every macOS release, and both agents above depend on them.

## Decisions

### D1. Allow by default, deny the hidden set

The profile is `(allow default)` followed by deny rules, so the agent behaves as before except on
the hidden paths. A deny-by-default profile would need every path and service an agent might touch
(Xcode, Homebrew, keychains, XPC services) and would break agents in ways unrelated to secrets.

The hidden set is the namespace view's: the `run.fs-view-hide` patterns, the tool profiles' fixed
paths, scrim's own files (`GET /v1/own-paths`), and in addition scrim's admin socket and daemon info
file (from `admin.url`, or this user's default and the system service's when it is unset). The
operations denied are `file-read*` and `file-write*`, so contents, metadata, extended attributes and
every change are denied; for a Unix socket among them also `network-outbound` to
`(remote unix-socket (path-literal ...))`, the check `connect(2)` goes through.

### D2. Patterns become anchored regexes, or the start is refused

Each segment of a pattern is a `path.Match` pattern: `*` becomes `[^/]*`, `?` becomes `[^/]`, a
character class is copied with `/` excluded from a negated one, and a `**` segment becomes
`(/.*)?`, which matches any number of directories, none included. Letters become `[aA]`, since APFS
is case-insensitive by default. Literal characters that are regex syntax are put in a bracket
expression (`[.]`), never escaped with a backslash, so the regex dialect's escaping rules do not
matter. A character that cannot be written that way or inside the SBPL `#"..."` string (a double
quote, a backslash, `]`, `^`, a control character), a character class member other than letters,
digits and a few punctuation characters, or a range that is not within letters or digits of one
kind, is an error, and `scrim run` exits 125 naming the pattern. A pattern is never translated into
something looser or stricter by guesswork.

Every regex is anchored at the start and allows the data volume's prefix: `^(/System/Volumes/Data)?`.
Paths in it (the home directory, scrim's files) appear twice when they differ: as given and with
their symbolic links resolved (`/var/folders/...` is `/private/var/folders/...` to the kernel, `/tmp`
is `/private/tmp`). For a path that does not exist yet, the longest existing ancestor is resolved.

### D3. Rule order gives `!` the namespace view's meaning

The namespace view applies the patterns in order: a `!` pattern removes the earlier matches it
matches. With last-match-wins, the profile writes, per pattern in order, a deny rule for an exact
match (`...$`) or an allow rule for a `!` pattern. Then, after all of them, a deny for everything
below an exact match (`.../`), so a `!` pattern never uncovers the contents of a hidden directory
(the namespace view mounts an empty directory over it). Then the plan's entries, the profile paths,
scrim's own files and the admin socket, so no pattern uncovers them.

A pattern with a `**` segment matches regular files only (`(vnode-type REGULAR-FILE)`), as the
namespace view's walk does, so a virtualenv directory named `.env` stays usable. One with a leading
`**` matches anywhere on the machine, not only under the home directory: moving a project to `/tmp`
must not uncover its `.env`.

### D4. A hidden file cannot be moved out from under its rule

Seatbelt matches paths, so renaming `~/.ssh` would move `id_ed25519` to a path no rule names. The
profile denies `file-write-unlink`, the operation a rename or removal of the source is checked as,
on every directory above a hidden path or above a pattern's first wildcard. The hidden file itself
cannot be renamed or linked under `file-write*`. On the macOS runner, a rename of
`~/.ssh`, a hard link, an APFS clone (`cp -c`), a symbolic link and the `/.vol/<device>/<inode>` path
of a hidden file all fail (`TestFSViewSeatbelt`).

### D5. Project files overlaid with placeholders: denied on macOS

The project overlay (pull request #226) shows a project's `.env` with placeholders by mounting a
copy over it. Seatbelt cannot show another file at a path. The options were:

1. Deny the project files outright: the agent cannot read them; programs that need them read them
   outside the session or through `scrim`.
2. Point `HOME` or the working directory at a copy of the project with the overlay applied: the
   agent edits the copy, and the real project does not see its changes.
3. Leave them readable and rely on redaction: the agent reads the real values.

Option 3 shows real values, option 2 breaks the agent's work on the project. The Seatbelt view takes
option 1: a file a hide pattern matches is denied, and an overlay is never applied (#226 already
reports `overlay_skipped` for every view but the namespace view). When #226 lands, its `**/.env`
default patterns are denied by the Seatbelt profile whatever the overlay list says; the profile is
generated from the patterns, not from the list of files the overlay shows.

### D6. Replaced paths are hidden

A tool profile's generated file (aws `credentials`, `.npmrc`, ...) cannot be shown at the real path
either. The real path is denied, and the tool reads the generated file through the variable the
profile sets (`AWS_SHARED_CREDENTIALS_FILE`, `NPM_CONFIG_USERCONFIG`, ...). A tool that reads the
fixed path regardless gets an error instead of the placeholder version. Combining the Seatbelt view
with the home mirror would show the generated file through `HOME`, at the cost of the mirror's own
gaps (new files at the top of the home directory are lost with the session); not done.

### D7. Nesting: an agent's own Seatbelt sandbox

Codex runs its commands under `sandbox-exec` (`--sandbox read-only` and `workspace-write`), Claude
Code does in sandbox mode, and Gemini CLI can (`--sandbox` with `sandbox-exec`). Inside the session
that is a second profile applied by a process that already has one. On the macOS runner this fails:
`sandbox-exec: sandbox_apply: Operation not permitted`, exit 71 (`TestFSViewSeatbelt` checks it, so
a change in macOS shows up as a failing test). Seatbelt does not nest.

So the agent's own sandbox has to be off inside a Seatbelt session: Codex with `--sandbox
danger-full-access`, Claude Code and Gemini CLI with their sandboxes off (their defaults). docs/run.md
says so. scrim does not add those settings itself: turning an agent's sandbox off is the user's
decision, and `run.fs-view: home` keeps it at the cost of absolute paths. scrim's own probe applies
an empty profile, so `scrim run` started from inside another sandbox falls back to the home mirror
with a warning (`auto`) or refuses (`seatbelt`).

### D8. No proxy-only network on macOS

Seatbelt can deny `network-outbound` except to scrim's loopback listeners, as Claude Code's
sandbox does. It does not give `run.network: proxy-only`'s guarantee: name resolution goes through
mDNSResponder over a Unix socket and XPC, which a profile cannot close without breaking every
lookup, and many services an agent can reach (launchd, XPC services) act outside the session on its
behalf and are reached over Mach, not sockets. A partial version would be one more thing that looks
like `proxy-only` and is not. `run.network: proxy-only` stays Linux only and is documented as a gap.

### D9. Detection and reporting

`fsview.Probe` on macOS checks that `/usr/bin/sandbox-exec` exists and applies an empty profile to
`/usr/bin/true`. `auto` resolves to `seatbelt` when it does, and to the home mirror with the reason
otherwise; `scrim run` then prints a warning that hidden files stay readable by their absolute
paths. The generated profile is applied to `/usr/bin/true` once before the agent starts, so a
profile `sandbox-exec` rejects stops `scrim run` with exit 125 instead of looking like the agent's
failure. `scrim run` prints a line naming the Seatbelt view and its gaps; `--print-env`, `scrim
status` and `scrim doctor` name it.

## Risks

- `sandbox-exec` could be removed in a future macOS. The probe then fails and `auto` falls back to the
  home mirror with a warning; `seatbelt` refuses.
- A path with non-ASCII characters is matched in the Unicode normalisation scrim sees; APFS also
  accepts other normalisations of the same name. Letters are matched in both cases; other
  characters are not folded.
- Services outside the session (launchd agents, a container engine) are not under the profile, as
  with the namespace view.
