# Troubleshooting

## Troubleshooting a 422

scrim answers 422 when it refuses to forward a request because redaction failed. Nothing reached
the provider. The response has the provider's error shape, so the agent shows the message, and it
carries an `x-scrim-error` header with the reason code. The other 422 codes (`malformed_body`,
`redactor_failed`, `guard_failed`, `unscannable_content`, `secret_in_binary`, `remote_attachment`)
say what to change in the message itself; the one that needs explaining is `guard_refused`.

### `guard_refused`

Every request passes the redactor, then an independent guard that checks the exact outgoing bytes
(see [leak-assurance.md](leak-assurance.md)). When the guard still finds a known value, it replaces
it. When it cannot, it withholds the request, and the agent sees a message like this one:

```text
API Error: 422 scrim: redaction failed, the request still contained a secret value: too many
places needed repair (70, limit 64); references:
project://eltpostgres/docker-compose.yml#POSTGRES_PASSWORD; next step: start a new conversation,
or remove the text that repeats this value; see docs/troubleshooting.md in the scrim repository
```

The message names the reason, the references of the values involved (up to three, the rest are
counted) and a next step. It never contains a value. The reason is one of two:

| Reason | What happened | What to do |
| --- | --- | --- |
| `too many places needed repair (N, limit 64)` | The guard found the value, or several values, in more places in one request than it repairs (`redaction.guard.max-repairs`, 64 by default) and stops repairing there. The redactor should have replaced them first; usually the same value is repeated through the conversation in a form the redactor did not match. | Start a new conversation, or remove the text that repeats the value (a file the agent read several times, a long log). Then report the reference and the reason, without the value, so the redactor can be fixed. |
| `a value was still present after repair` | A known value was still there after the guard's repair, or it sits where nothing can be repaired, such as a header name or a value split across two headers. | Remove the text that holds the value from the conversation, or the header from the client's configuration. Report the reference and the reason. |

The guard repairs at most `redaction.guard.max-repairs` places of one request (64 by default, at
most 4096). Raising it lets a request that reached the limit through, every place repaired and
audited, but it is not a fix: the guard only repairs what the redactor left, and a request that
needs many repairs means the redactor misses a form of the value. Report it so the redactor can
be fixed rather than raising the limit for good.

The redactor replaces a value in any letter case, in its encoded forms, and, for a value of
several words of up to 64 bytes (a name, an address, a passphrase), every run of at least half of
it (at least the minimum length): the first name and the space after it in `Firstname Lastname`,
before any other word, or `Lastname,` of `Lastname, Firstname`. The guard finds those runs too, so
before the redactor replaced them, a conversation that repeated a name (text extracted from
receipts, a padded table) could reach the limit. What the guard still finds on its own, and counts
against the limit, are pieces shorter than half a value that together cover it from several places
of one request (`split-fragments`), and a value written with every character escaped, reversed, or
in look-alike Unicode.

The references tell you which secret it is: a store reference such as `bao://kv/db#password`, or
for a value found in a project file, `project://<project>/<file>#<key>`. Look for that value in
what the agent was sending (files it read, command output, pasted text), not in the store.

### The same refusal in the log and the audit log

The data plane's log line for the refusal, `request refused` (or `websocket message refused`),
carries `reason=guard_refused`, `why` (the reason in words) and `refs` (every reference, not only
the first three). A daemon that `scrim run` started in the background logs to
`$XDG_STATE_HOME/scrim/run-daemon.log` (`~/.local/state/scrim/run-daemon.log`); a service logs to
its journal ([service.md](service.md)).

The audit entry has the action `dataplane.guard_refusal` and the attributes `why`
(`still_present` or `too_many_repairs`), `detail` (the reason in words), `repairs` and
`repair_limit` (for too many repairs) and `refs`. Show the latest one with:

```text
scrim audit log --action dataplane.guard_refusal --limit 1 -o json
```

With the SQLite state backend only one scrim process opens the file, so run this once the daemon
has stopped, or read the log line while it runs.
