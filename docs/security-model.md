# Security model

What scrim guarantees, what it trusts and what it does not protect. Every known limitation is
in [limitations.md](limitations.md).

## Invariants

- No API, MCP tool, CLI command, error, log line, metric, trace or audit entry contains a secret
  value.
- A redaction or guard failure refuses the request.
- Every provider request passes two independent checks: the redactor, then the guard over the exact
  outgoing bytes.
- A credential is injected only on connections to the hosts it is bound to, and never restored into
  an agent's command, file edit or tool argument. The one exception is a session's own project
  values (`run.restore-project-values`, on by default): the session's tool calls get them back where
  the tool policy keeps them data, so paths and names that contain them keep working. They still
  never reach the provider ([run.md](run.md#secrets-in-project-files)).
- A restored display value is escaped for the language it lands in, and not restored at all where
  its output would become code.
- A value a `scrim run` session reads in clear leaves through scrim's forward proxy only toward a
  host it is bound to, a host a rule allows, or a host a person approved; anything else is refused
  with `egress_denied` ([run.md](run.md#real-values-and-egress)). Under the scrim network (Linux,
  the default where the host allows it) every TCP connection and DNS query of the session reaches
  scrim: a connection scrim cannot read leaves for a public address only when a person or a rule
  allowed that address, and a name that carries a watched value is not resolved
  ([run.md](run.md#the-scrim-network)). The session cannot reach the systemd user manager, the
  D-Bus session bus or the container engines' sockets, so it cannot have a process started outside
  it. What this leaves open is in [limitations.md](limitations.md#real-values-in-the-session).
- Agents can create and update secrets but never read them back.
- No state backend stores a secret value or a mapping from placeholder to value.

## What is trusted

- The machine scrim runs on, and the user account that runs it.
- scrim's own store credentials, placeholder key and CA key. Give scrim a dedicated store identity
  (an AppRole, an Infisical machine identity, a Vaultwarden account for agents only), so a
  compromised scrim exposes the agent secrets and not yours.
- scrim's two processes. The data plane holds the value dictionary, and a crash on either side
  makes the other refuse traffic.

The model, the agent, the agent's tools and anything they fetch from the network are untrusted.

## What scrim does not protect

- The agent's local transcript, memory and history files. scrim protects the wire, not the agent's
  disk.
- Values programs in a `scrim run` session read in clear (the default), sent by a path that does
  not go through scrim's forward proxy, or by a process started outside the session. See
  [limitations.md](limitations.md#real-values-in-the-session).
- Text rendered into image pixels (no OCR). Attachments referenced by URL are fetched and scanned,
  but without the agent's credentials, so a URL that needs them fails.
- Transforms the guard does not read: spelling in other languages, look-alikes outside Unicode's
  Cyrillic, Greek, Armenian and Latin confusables, and encodings of encodings beyond the listed
  ones. Compressed and base85 content are read only when `redaction.guard.enable` names them.
- Values the agent splits across requests. Each request is checked alone, so only a piece of at
  least half the value is caught; within one request, pieces of at least the minimum length are
  joined.
- Secrets that no configured store holds and the fallback detectors miss.
- Part of a short value. A value shorter than 8 bytes is always replaced whole, in any case and
  encoding, but a piece of it (three digits of a six-digit PIN) is not caught.
- Clients that pin certificates. Under TLS interception they fail to connect rather than leak.

[limitations.md](limitations.md) lists every known limitation, including the ones in
scrim's own implementation and test coverage, and
[leak-assurance.md](leak-assurance.md#known-limitations) maps them to matrix rows.
Report vulnerabilities as described in [SECURITY.md](../SECURITY.md).
