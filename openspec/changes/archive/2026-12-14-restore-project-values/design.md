## Context

Project values (`internal/daemon/projectvalues.go`) are sent to the data plane as credentials with
reference `project://<file>#<key>` and store `scrim-project`, one set per `scrim run` session, and
are in every snapshot while their session lives. The restore path runs per provider request:
`scrim-llm` resolves each placeholder in a response through the redaction core and asks the
request's restore policy (`scrim-policy`'s `RestoreEngine` bound to the request's caller), which
already decides display values per tool role with escaping, and keeps every credential at three
points (scrim-llm's `Ctx::decide`, its `DisplayOnly` wrapper for complete tool calls, and the
engine's gate).

## Threat

Restoring a value into a tool call hands it to the agent's process. Today the overlay (docs/run.md,
"The overlay") keeps project values from that process: it reads copies with placeholders, and a
program it starts sends the placeholder, which the tool proxy swaps in only toward the bound hosts.
With this change, a process in the session that can steer the model (a prompt injection in a file or
web page, or the agent itself) can get the real value by having the model write the placeholder into
a command whose output it keeps: `echo <placeholder> > /tmp/x` is a data-only shell line, so the
value is restored. The overlay then no longer keeps the session's own project values from the
session; it still keeps them from the provider, since every request is redacted and guarded as
before, and from every other session.

What the session gains this way is bounded:

- It is the value the user wrote into the working tree the session was started in. Without the
  namespace view (macOS, Windows, `run.fs-view: home` or `off`) the session reads that file anyway.
- No value from a store, the catalog or the environment is restored: a project value bound by a
  catalog entry is that credential, so it keeps the credential rule, and a value another source holds
  too is not marked, so the placeholder of a store credential cannot be resolved through it.
- Only the session that registered the value gets it, proved by its session token. A placeholder of
  another session's project value is kept, even when both use the same reference
  (`project://.env#DB_PASSWORD` in two checkouts).

The overlay's other purposes stay: the value does not reach the provider, and programs that send the
placeholder over HTTPS get it injected toward bound hosts only.

Users who keep production secrets in project files and rely on the overlay to keep them from the
agent turn `run.restore-project-values` off, or move them into a store with `scrim project move`.

## Decisions

### D1. A credential restored as display, decided per request

The value keeps class credential in the snapshot, so injection, redaction scopes, rules
(`secret.class`) and `scrim reveal` see no change. What changes is the class the restore path uses
for one response: display when the placeholder's entry lists the request's proved session in
`restore_sessions`, credential otherwise. A new class value would have to be understood by every
consumer of `class`; an older data plane would read an unknown class as credential anyway, but the
tool proxy and the rule attributes would need a third case for no gain.

### D2. Checked per entry, then per reference

Two sessions can register the same reference with different values. scrim-llm resolves a
placeholder to one redaction core entry (by its code), so the effective class is decided on that
entry's `restore_sessions` (`Resolved.restore_sessions`). The restore engine looks values up by
reference, which is ambiguous here, so its gate accepts a credential only when the caller passed
display and some entry with that reference is restored for the caller's session; scrim-llm's per
entry check is the one that tells two sessions apart. Both have to agree.

### D3. The session is proved, not claimed

`Caller.session` is set only when the request carried the session's token and the snapshot lists
the session as live (`Sessions::proven`, the same check as the per-session chain). A bare
`x-scrim-session` id proves nothing.

### D4. The control plane narrows, the data plane checks again

The control plane sets `restore_sessions` only on `scrim-project` entries with a `project://`
reference outside `$env`, with no catalog binding, whose value no non-project entry holds; it lists
every live session whose project files hold the same value, since the redactor writes one entry's
placeholder for a value whichever session sent it. The data plane ignores `restore_sessions` on any
entry that is not a `scrim-project` credential with a `project://` reference.

### D5. Placeholder forms

Bracket and percent-form placeholders are restored. Format-preserving placeholders are not found by
the response restorer (they look like real tokens) and stay as they are; values that need them are
16 characters or longer, and rarely part of paths.

## Risks

- The weakening is on by default. The owner chose it: a session that cannot use its own folder
  names is broken, and the value is one the session's user wrote into its working tree.
- A deny or ask rule on `op == "restore"` with `secret.store == "scrim-project"` turns it off per
  agent or tool without the setting.
