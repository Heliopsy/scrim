# scrim (scrim)

Installs [scrim](https://github.com/Heliopsy/scrim), which keeps secret values away from LLM
providers while AI agents keep working. The Feature installs the signed release binary for the
container's architecture (linux amd64 or arm64) and changes nothing else: no entrypoint, no
lifecycle command, no capability, no security option. It therefore also works in builders that
ignore those, such as envbuilder.

## Example Usage

```json
"features": {
    "ghcr.io/heliopsy/devcontainer-features/scrim:1": {}
}
```

## Options

| Options Id | Description | Type | Default Value |
| --- | --- | --- | --- |
| version | scrim release to install, for example 3.1.0, or latest. | string | latest |
| installPath | Directory the scrim binary is installed into. | string | /usr/local/bin |
| skipSignatureCheck | Install without verifying the cosign signature of checksums.txt. The archive is still checked against checksums.txt, which then only proves download integrity. Leave off. | boolean | false |

## Verification

`install.sh` downloads `scrim_<version>_linux_<arch>.tar.gz`, `checksums.txt` and
`checksums.txt.sigstore.json` from the GitHub release, then:

1. verifies `checksums.txt` with `cosign verify-blob --bundle` against the identity of scrim's
   release workflow (`https://github.com/Heliopsy/scrim/.github/workflows/release.yaml` on `main`
   or a release tag, issuer `https://token.actions.githubusercontent.com`). It uses the `cosign` on
   `PATH` if the image has one, otherwise a cosign release pinned in `install.sh` by version and
   sha256, which it checks before use and does not leave in the image;
2. checks the archive's sha256 against its line in `checksums.txt`;
3. installs `scrim` and runs `scrim version`.

Any failure stops the build. `skipSignatureCheck: true` skips step 1 and prints a warning; use it
only where Sigstore cannot be reached and you trust the download path.

curl, CA certificates and tar are installed with the image's package manager (apt, apk, dnf,
microdnf or yum) when they are missing. The script is POSIX `sh`, so images without bash work.

## Seccomp and `scrim run`

`scrim run` isolates an agent in its own user and mount namespaces. Whether a container may create
them depends on the seccomp profile it runs under:

- Docker-backed devcontainers (Docker Engine, Docker Desktop, and builders on top of them) use
  Docker's default seccomp profile. It refuses those namespaces, so `scrim run` refuses to start
  the agent and names the fix. With `run.allow-degraded` set it starts it with the home mirror
  (files stay readable at their real paths) and the open network instead, and says so; model
  traffic is still redacted and proxied egress still watched.
- Podman's default profile allows them: `scrim run` keeps its namespace view and routes the
  network through scrim.
- A profile that adds the namespace calls to Docker's default restores the namespace view under
  Docker, with less given up than `seccomp=unconfined`, which removes the filter from the whole
  container. Both go in your own `devcontainer.json` (`runArgs`); this Feature never sets either.
  See [Containers: seccomp and the namespace view](https://github.com/Heliopsy/scrim/blob/main/docs/install.md#containers-seccomp-and-the-namespace-view).

`scrim doctor` inside the container reports which mode `scrim run` gets.
