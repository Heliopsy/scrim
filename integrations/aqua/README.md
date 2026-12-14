# aqua registry entry

`registry.yaml` and `pkg.yaml` are the files for `pkgs/Heliopsy/scrim/` in
[aquaproj/aqua-registry](https://github.com/aquaproj/aqua-registry). They are kept here so the entry
can be tested against the published releases before it is submitted, and changed in the same pull
request as anything that changes the release assets.

What the entry checks:

- the archive `scrim_<version>_<os>_<arch>.tar.gz` against `checksums.txt`;
- `checksums.txt` with cosign against `checksums.txt.sigstore.json`, for the identity of
  `.github/workflows/release.yaml` at `refs/heads/main` (release-please releases are built from
  `main`, every release up to 3.1.0 was) or at a `v*` tag (a hand-pushed tag);
- the archive's GitHub artifact attestation, signed by `Heliopsy/scrim/.github/workflows/release.yaml`.

Releases up to 1.0.0 have no Windows archives (`supported_envs`); from 1.1.0 there are six
platforms and the Windows archives hold `scrim.exe`, which aqua finds on its own.

## Test it locally

With [aqua](https://aquaproj.github.io/) installed and `GITHUB_TOKEN` set (aqua runs
`gh attestation verify`), from an empty directory:

<!-- docs-test: skip: downloads aqua tools and a scrim release from GitHub -->

```sh
cat > aqua.yaml <<'EOF'
checksum:
  enabled: true
  require_checksum: true
registries:
  - name: local
    type: local
    path: /path/to/scrim/integrations/aqua/registry.yaml
packages:
  - name: Heliopsy/scrim@v3.1.0
    registry: local
EOF
AQUA_DISABLE_POLICY=true aqua update-checksum -a   # cosign prints "Verified OK"
AQUA_DISABLE_POLICY=true aqua install -a           # checks the sum and the attestation
AQUA_DISABLE_POLICY=true aqua exec -- scrim version
```

## Submit it

The registry's rules are in its `CONTRIBUTING.md` and `docs/`; in short:

1. Fork and clone aquaproj/aqua-registry, then run `argd s Heliopsy/scrim`
   (`docs/add_package.md`). It creates the branch `feat/Heliopsy/scrim`, a scaffold commit and
   container tests. Do not amend or rebase that commit; add changes as new commits.
2. The scaffold pins the cosign identity to `refs/tags/<version>`, which does not match scrim's
   signatures (they come from `refs/heads/main`), and has no `github_artifact_attestations`. Copy
   `registry.yaml` and `pkg.yaml` from here over the scaffold in a second commit and say why in its
   message. Run the container tests again (`argd test Heliopsy/scrim`).
3. Sign every commit: the registry does not merge unsigned commits.
4. Say that AI helped where it did (`docs/ai.md`), for example with a `Co-authored-by:` trailer
   naming the agent, and answer review questions yourself.
5. Fill in the pull request template; no issue is needed first.

After the merge, `aqua g -i Heliopsy/scrim` and `mise use aqua:Heliopsy/scrim` work, and
docs/install.md can drop "after the registry pull request".
