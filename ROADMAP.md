# Roadmap

Work the maintainers have decided to do that is not on `main` yet. What scrim does not protect
against today is in [docs/limitations.md](docs/limitations.md); an item leaves this page when it
reaches `main` and its limitation is removed there. What each release added is in
[CHANGELOG.md](CHANGELOG.md).

## Redaction

- **Text in images (OCR).** Read text rendered into image pixels and PDF pages drawn without a
  ToUnicode map, so a screenshot of a terminal showing a secret is caught like the same text would
  be. Needs an OCR engine that runs in the data plane within the scan bounds and the latency
  budgets, behind a setting. Audio and video stay out of scope.
- **Values split across requests.** Join the pieces of a value that an agent sends over several
  requests of one session, including through server-side state such as `previous_response_id`, so
  short pieces are caught as they are within one request
  ([limitations.md](docs/limitations.md#redaction)). In review in
  [#192](https://github.com/Heliopsy/scrim/pull/192).

## Performance

- **Next-turn latency within the 5 ms target.** Cache the redactor's segments and the codec's JSON
  plan across an agent's turns, as the guard already caches its clean verdicts, so an agent's next
  request meets the performance spec's target on the reference runner
  ([performance.md](docs/performance.md)). In review in
  [#194](https://github.com/Heliopsy/scrim/pull/194).

## Platforms

- **Windows parity.** Windows runs a subset of scrim ([install.md](docs/install.md#windows)). Open
  items: transparent and eBPF interception equivalents, brokered commands, the database proxies,
  plugins, `scrim install`, the ssh-agent and the session filesystem view in `scrim run`, telling
  accounts apart on scrim's sockets, locking the data plane's memory and suppressing crash dumps,
  the certificate store, Authenticode-signed binaries and a race detector run in CI.
- **Notarised macOS binaries.** The release workflow signs and notarises the darwin binaries once
  the maintainers add the Apple Developer ID certificate and App Store Connect API key as repository
  secrets ([install.md](docs/install.md#for-maintainers-macos-signing-and-notarisation)).

## Testing

- **Live store checks.** Google Secret Manager, Azure Key Vault, Infisical, 1Password, Doppler and
  Bitwarden Secrets Manager are tested against fakes, and Google and Azure token exchange against
  in-process fakes. Run the store conformance suite and the per-agent identity tests against the
  real services with maintainer credentials.
