## Why

`scrim run` registers every value it finds in project files for redaction, whatever its length or
strength, so a development password such as `POSTGRES_PASSWORD=postgres` is redacted too. Ordinary
text the model sees then changes: a folder `eltpostgres` reaches the model as
`elt⟦scrim:...⟧`, and so does every connection string and path that contains the value. When the
model writes that text back in a tool call (a path in a Read or Edit call, a `cd` or `ls` in a shell
command), the agent runs it with the placeholder and the call fails. Project values are classed as
credentials, and credentials are never restored into responses, so nothing repairs it.

## What Changes

- **Project values are restored for their own session.** A placeholder of a value registered from
  the session's project files is restored in responses to that session's own provider requests,
  under the same rules as a display value: per tool role, escaped for the shell, SQL, JSON or YAML it
  lands in, kept where escaping cannot vouch for it, in assistant text only under
  `restore.display-mode: values`, never into write or network tools, never under break-glass, and a deny
  or ask rule on `op == "restore"` still keeps it. The value stays a credential everywhere else: it
  is redacted from every provider request, injected only toward its bound hosts, kept in responses
  to every other caller, and reported to rules as `secret.class == "credential"`.
- Scope: only values `scrim run` read from the session's project files (`project://<file>#<key>`,
  not the environment's `project://$env#<NAME>`), only when no catalog entry binds the value (by
  its reference or by the same value), and only when no other source of the snapshot (a store, a
  session token) holds the same value. A request proves its session with the session token, as for
  the per-session chain; a bare session id, another session's token or any other caller keeps the
  placeholder.
- New setting `run.restore-project-values` (default on). Off, project values are credentials as
  before. It weakens the rule that a credential is never restored, for the session's own project
  values; the registry does not let a default-on boolean be marked weakening, so the spec, the
  setting's description and docs/run.md state the trade-off instead, and AGENTS.md names the
  exception.
- Boundary: `ValueEntry.restore_sessions` (new field 17) lists the sessions a project value is
  restored for. A data plane that does not know the field restores nothing, the old behaviour.

## Impact

- Specs: `redaction` ("Credentials are never restored into commands" gains the exception, new
  "Project values are restored for their own session").
- Code: `internal/daemon` (setting, `restore_sessions`), `proto/scrim/dataplane/v1`,
  `scrim-llm` (per-request effective class), `scrim-policy` (caller session, index),
  `scrim-dataplane` (proved session, core entries).
- Docs: `docs/run.md` ("Placeholders in tool calls"), AGENTS.md security invariants, settings
  reference.
- Security: the agent's process can obtain the real value of its own project files by having the
  model write the placeholder into a command (`echo <placeholder>`). See design.md, "Threat".
