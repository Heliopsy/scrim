# Getting started with a secret store

`scrim run` needs no configuration: it redacts the values in the project's `.env` files and the
secrets in your environment ([README](../README.md#quick-start)). This page adds a configuration,
so scrim also redacts the secrets in a store and injects one of them toward the API it belongs to,
then checks what the provider received.

## 1. Install

Download the archive for your platform and the checksum files from the
[latest release](https://github.com/heliopsy/scrim/releases/latest), check the signature over
`checksums.txt`, then check the archive against it. Replace `X\.Y\.Z` with the version you
downloaded, dots escaped (`1\.3\.0`):

<!-- docs-test: skip: verifies the release files downloaded from GitHub; docs/install.md has the full steps -->

```sh
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/Heliopsy/scrim/\.github/workflows/release\.yaml@refs/(heads/main|tags/vX\.Y\.Z)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
sha256sum --check --ignore-missing checksums.txt
```

[install.md](install.md) has the full steps, the provenance check, the container images
and how to build a release-identical binary.

## 2. Configure

This `~/.config/scrim/config.yaml` redacts every variable in scrim's environment whose name starts
with `SCRIM_SECRET_`, and lets one of them, a GitHub token, be injected toward the GitHub API:

```yaml config
apiVersion: scrim.dev/v1
kind: Config

stores:
  local:
    kind: env
    prefix: SCRIM_SECRET_
    redact:
      - local://SCRIM_SECRET_*

catalog:
  entries:
    github:
      ref: local://SCRIM_SECRET_GITHUB_TOKEN
      hosts: [api.github.com]
      placeholder: SCRIM_GITHUB_TOKEN
      inject: ["header:Authorization"]
```

```sh test
scrim config validate
scrim doctor
```

For real use, point a store at the secret manager you already run instead of the environment. See
[stores](stores/README.md).

## 3. Run an agent through scrim

```sh test
scrim run -- claude
```

`scrim run` starts the agent with provider base URLs, MCP registration, CA trust and a session
identity set for that process only. Running `claude` later without the wrapper finds its
configuration unchanged. Codex, OpenCode and Gemini CLI work the same way: `scrim run -- codex`,
`scrim run -- opencode`, `scrim run -- gemini`. If scrim cannot redact the session, the agent is not
started.
`scrim run --print-env -- claude` shows what would be set; [run.md](run.md) has the
details per agent.

## 4. Check what the provider saw

Start the proxy with capture mode on and run a session that reads a secret:

```sh test daemon
scrim proxy --capture
```

Each request is written to the capture directory (`$XDG_STATE_HOME/scrim/capture`, or the
directory you pass as `--capture=DIR`) byte for byte as it left for the provider. Search
it for the secret value: it is absent, and its placeholder is there instead. To run the whole leak
suite against your setup, see [leak-assurance.md](leak-assurance.md).
