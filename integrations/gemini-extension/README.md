# scrim extension for Gemini CLI

[scrim](https://github.com/heliopsy/scrim) keeps secret values out of what coding agents send to
model providers. This extension adds scrim's tool-call hook (`BeforeTool`) and MCP server to Gemini
CLI: tool calls are checked against scrim's tool rules before they run, and the agent gets scrim's
secret tools, which work with references and placeholders and never return a value. Tool results
and prompts are not redacted by hooks in Gemini CLI; run `scrim run gemini` for full request
redaction.

It needs the `scrim` binary on `PATH` and a running scrim (`scrim install --user`). Without the
binary the hook lets every call through and the session starts with a notice saying so.

```text
gemini extensions install https://github.com/heliopsy/scrim-gemini
```

The hook stands down where `scrim install --hooks` installed the same hook, and under `scrim run`
the session's own `scrim` MCP server is used. Gemini CLI never passes variables named like `*TOKEN*`
to an extension, so the extension declares no settings and needs no token. Details:
[docs/agent-plugins.md](https://github.com/heliopsy/scrim/blob/main/docs/agent-plugins.md).

## Publishing

This directory is the extension's source. Gemini CLI installs extensions from a repository whose
root holds `gemini-extension.json` and lists repositories with the `gemini-cli-extension` topic in
its gallery, so the extension is published from its own repository, `heliopsy/scrim-gemini`, with
this directory at its root.

The owner creates, once:

1. the public repository `heliopsy/scrim-gemini`, with the topic `gemini-cli-extension`;
2. its `LICENSE` (AGPL-3.0, as scrim);
3. a release per scrim release, tagged with `version` from `gemini-extension.json` (release-please
   bumps it with scrim's version), after copying this directory to the repository root. No release
   assets are needed.

The gallery picks the repository up on its daily crawl; nothing is submitted.

Licence: AGPL-3.0-only, as scrim.
