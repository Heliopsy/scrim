# Contributing to scrim

See "Building from source" in the README for toolchains. Coding rules are in [AGENTS.md](AGENTS.md).

## Before you push

`just check` runs the fast gates: formatting, `go vet`, golangci-lint and clippy, Markdown lint,
the Rust and Go tests (`just test`), OpenSpec validation, generated protobuf and eBPF code,
govulncheck and cargo-deny (when installed), dependency freshness and the monitoring assets. Run it
before pushing.

CI runs more than that. These jobs only run there, or need a recipe of their own locally:

- documented shell blocks (`just docs-test`, below);
- containers and clusters: store conformance, database proxies, ssh-agent, scale backends and
  audit sinks, ntfy, the end-to-end matrices (`just e2e-matrix <store>`), tool clients, tool
  profiles and agent CLIs, the Helm chart (`just helm-test`) and the chart and edge forwarder on
  kind;
- the eBPF kernel and install tests and the Ubuntu AppArmor test in VMs (`just ebpf-vm-test`,
  `just ebpf-install-vm-test`, `just apparmor-vm-test`);
- the macOS and Windows builds and their tests;
- pinned checksums (`just pin-sums-check`) and gitleaks;
- the separate workflows: leak suite (`just leak`), fuzzing, OpenSpec, deploy examples, CodeQL
  and Scorecard.

Run the ones your change touches.

## Specs come first

[OpenSpec](https://openspec.dev) is the normative contract. A change to behaviour updates
`openspec/` before the code, and a pull request that changes behaviour without a spec change is not
merged.

```sh
openspec validate --all --strict
```

## Documented commands

Shell blocks in the README and the user docs listed in `test/e2e/docs` run in CI as written. Mark a
runnable block with `test` after the language (and a mode where it needs one, see the package
comment of `test/e2e/docs/docs_test.go`):

````markdown
```sh test
scrim config validate
```
````

A command that cannot run in the sandbox (it needs the network, a published release or root) says
why on the line above the block, `<!-- docs-test: skip: downloads a release from GitHub -->`. A
shell block with neither fails the test. Run it with `just docs-test`.

## Fuzzing

`scripts/fuzz.sh targets` lists every fuzz target, cargo-fuzz and Go; `scripts/fuzz.sh run KIND UNIT
TARGET SECONDS` runs one as CI does (cargo-fuzz needs `scripts/fuzz.sh tools DIR` first). A pull
request fuzzes the targets it touches for 5 minutes, the nightly run every target for an hour, a
release every target for 45 minutes. When a target finds something, the job uploads the input;
[docs/leak-assurance.md](docs/leak-assurance.md#fuzzing) says how it becomes a regression test.
Fuzz seeds are built from the fixtures: after changing a
fixture, rewrite them with `SCRIM_FUZZ_SEEDS=update cargo test -p scrim-redact -p scrim-toolproxy
--test fuzz_seeds` in `dataplane/`.

## Dependencies

Before you add or bump a dependency, Go module or Rust crate, look up its latest stable release in
the registry ([pkg.go.dev](https://pkg.go.dev) or the module proxy for Go, including newer major
paths such as `/v2`; [crates.io](https://crates.io) for Rust) and use that version. Never write a
version from memory or copy one from an older crate in the tree. CI enforces it: `just deps-fresh`
fails when a direct dependency is behind its latest major (its latest 0.x minor before 1.0), and
runs weekly as well. When a new major cannot be adopted yet, add a line to `.deps-fresh-ignore`
with an expiry date and the reason.

## Commit messages

[Conventional Commits](https://www.conventionalcommits.org/):

```text
<type>[optional scope]: <description>

Types: feat, fix, docs, style, refactor, perf, test, build, ci, chore, revert
```

Types map to semver: `fix:` is a patch, `feat:` a minor, `feat!:` or `BREAKING CHANGE:` a major.
Release notes and version bumps are generated from them, so the type matters. The pull request
title must be a conventional commit too, because squash merges use it.

Do not add `Co-Authored-By` trailers.

## Secrets in contributions

Never commit, paste or attach a real secret, not even an expired one. Test fixtures use generated
values. Bug reports use placeholders.

## Third-party material in tests

Write test fixtures yourself. Do not copy example responses, IDs, tokens, keys, prompts or test
vectors from a vendor's API reference, OpenAPI document, SDK or tests: most documentation carries no
licence that lets scrim redistribute it, and a contribution has to fit the [CLA](CLA.md). Keep the
documented shape (field names, types, ID formats) and use your own values; mark them as fixtures
(`scrimfixture...`, `example.test`) so nobody mistakes them for real data.

A fixture that must be byte-identical to an upstream file, because a test checks compatibility with
it, may be copied only when its licence allows redistribution (Apache-2.0, MIT, BSD). Keep it
unchanged and put the upstream `LICENSE` next to it with a `NOTICE` naming the repository, the path
and the commit it came from, as `internal/notify/webhook/testdata` and
`dataplane/crates/scrim-toolproxy/testdata/aws-sigv4-test-suite` do. Files derived from such a
fixture (fuzz seeds, for example) carry the same `LICENSE` and `NOTICE`. Never copy from a source
whose licence forbids it or that has none.

## Contributor License Agreement

scrim is released under the AGPL-3.0. Contributions are accepted under the [CLA](CLA.md). The CLA
assistant comments on your first pull request with a link; signing is one comment and covers all
your future contributions.

## Credit and conduct

Add yourself to [CONTRIBUTORS.md](CONTRIBUTORS.md) in the pull request that brings your change. The
[Code of Conduct](CODE_OF_CONDUCT.md) applies in issues, reviews and discussions.
