# Detection

scrim replaces the values your stores hold wherever they appear. For secrets no store holds, it
runs fallback detectors over the rest of each request: about 66 built-in pattern rules for known
token formats, an opt-in entropy detector, and, opt-in as well, rules you import from gitleaks or
betterleaks rule files. Every detector match becomes a placeholder with the slug `det-<rule>`,
which never resolves: there is no value behind it to restore. The settings, their cost and false
positive rates are in [configuration.md](configuration.md#fallback-detectors).

## Imported rules

Teams that already keep a gitleaks configuration, their own `.gitleaks.toml` rules or the
betterleaks catalog can run those rules over agent requests too:

```yaml
redaction:
  rules:
    import:
      enabled: true
      files:
        - ~/.config/scrim/rules/acme.toml
        - ~/.config/scrim/rules/gitleaks.toml
```

The import is off by default. Off, scrim reads no rule file and redacts exactly as without the
setting. It also does nothing while `redaction.detectors.enabled` is false. Like every setting it
can be locked with `enforce: [redaction.rules.import]` in a system file
([configuration.md](configuration.md#enforcing-settings)).

scrim ships no third-party rule file. Point `files` at your own, or download one yourself: the
gitleaks configuration (`config/gitleaks.toml` in gitleaks/gitleaks) and the betterleaks catalog
(`config/betterleaks.toml` in betterleaks/betterleaks) are both MIT licensed.

### How imported rules run

- **After the built-in rules.** Imported rules only see the text no built-in detector matched, so a
  GitHub token keeps the `det-github-token` placeholder even if an imported rule matches it too.
  Between imported rules, the leftmost match wins, then the longest, then the rule listed first.
- **Placeholders** carry `det-<rule id>`, the id lowered to letters, digits and dashes. A
  placeholder already in a request (an earlier turn the agent resends) is never matched again, so
  a resent conversation redacts to the same bytes and the provider's prompt cache keeps working.
- **Same rules everywhere.** The data plane compiles the rules once per snapshot; the LLM proxy,
  the tool proxy, `POST /v1/redact` and the narrower redaction of `redaction.limit-to-agent-identity`
  sessions all use that one set. The guard does not run detectors, built-in or imported: it checks
  the outgoing bytes for known values only.
- **Reload.** The files are read on every snapshot push and watched, so an edit to a rule file, or
  a change to the settings, applies without a restart.
- **Not over encoded forms.** `redaction.detectors.encoded` decodes base64, hex and percent-encoded
  text for the built-in rules only.

### What is supported

| gitleaks field | In scrim |
| --- | --- |
| `id` | Rule name and placeholder slug. Ids are unique across files: a later duplicate is skipped. |
| `regex` | Compiled with Rust's `regex` crate, ASCII classes as in Go (`\w`, `\d`, `\s`, `\b`). |
| `secretGroup` (betterleaks `valueGroup`) | The capture group replaced; without it, the first non-empty group, or the whole match. |
| `entropy` | A secret with at most this Shannon entropy (bits per byte) is dropped; a `generic*` rule also needs a digit, as in gitleaks. |
| `keywords` | The rule only runs over text holding one, in any ASCII case. |
| `[[rules.allowlists]]`, `[rules.allowlist]` | `regexes` against the secret, the match or the line (`regexTarget`), `stopwords` in any case, `condition`. |
| `[allowlist]`, `[[allowlists]]` | Global allowlists, with `targetRules`. |
| `paths`, `commits` in an allowlist | Never match a request: an `OR` list ignores them, an `AND` list holding them is dropped. |
| `path` on a rule | Skipped: a request has no file path. |
| `[[rules.required]]` (composite rules) | The rule loads and matches alone; reported as partial. |
| `[extend]` | Not followed: list every file in `redaction.rules.import.files`. |
| `tags`, `description`, `title`, `minVersion` | Ignored. |

betterleaks files load as well. Its `filter` is an expression that discards a finding when true;
scrim reads the parts of its top-level `||` that make sense for a request body:
`entropy(finding["secret"]) <= N` (or `<`) becomes the entropy bound, and `matchesAny` or
`containsAny` over `finding["secret"]`, `["match"]` or `["line"]` become allowlists. A part over
`attributes["path"]` is false for a request and dropped. Any other part (`tokenRatio(...)`,
a program with `let` bindings) is dropped and the rule is reported as **partial**: dropping a
discard condition can only make the rule match more, never less. `skipReport` rules are skipped,
and `validate`, `analyze` and `revoke` are ignored: scrim never sends a found value to a provider.

### What is skipped

A rule that cannot run is skipped with a reason, never failing the load or the snapshot:

- lookaround (`(?=`, `(?!`, `(?<=`, `(?<!`), backreferences and octal escapes, `\Q...\E` and
  `\C`, which the `regex` crate does not support;
- a regex longer than 4096 bytes, or one that compiles to more than 10000 instructions;
- no `regex`, a `path`, `skipReport`, a secret group the regex does not have;
- more than 2000 rules in total, or a file over 8 MiB, which is not read;
- an id listed in `redaction.rules.import.disable`, for a rule of a file you do not maintain.

The `regex` crate runs in linear time, so no expression can backtrack catastrophically; the
limits bound memory and compile time. The data plane compiles each rule with a size limit of
1 MiB as well, and skips (and reports in `scrim status`) one it still cannot compile.

### Checking what loaded

`scrim status` adds the counts to the `fallback detectors` protection, and the data plane section
shows how many rules the data plane compiled:

```text
fallback detectors  65 of 66 pattern rules; ...; imported rules: 217 rules imported, 5 skipped, 0 partial
```

`scrim doctor` lists each skipped and partial rule under the `redaction: imported rules` check:

```text
redaction: imported rules  warn  imported detection rules: 2 rules imported, 1 skipped, 1 partial
  skipped acme-lookahead: lookaround ((?=, (?!, (?<=, (?<!) is not supported
  partial beta-token: filter term dropped: tokenRatio(finding["secret"]) >= 2.5
```

### Cost and false positives

Measured on an Intel Xeon W-2295, one core, release build, over 1 MB of generated agent request
bodies, with the files as published in December 2026:

| File | Rules loaded | Skipped | Redaction time per MB | Matches per MB of generated bodies |
| --- | --- | --- | --- | --- |
| none (built-in rules only) | | | about 1 ms | 0 |
| gitleaks `config/gitleaks.toml` | 217 of 222 | 5 (`path`) | about 80 ms | 65, all `generic-api-key` |
| betterleaks `config/betterleaks.toml` | 445 of 504 | 59 (51 `skipReport`, 7 `path`, 1 too large) | about 30 ms | 94, all `generic-api-key` |

130 betterleaks rules load as partial, mostly for a dropped `tokenRatio` term. The
`generic-api-key` rule matches identifiers and hashes assigned to names like `key` or `token` in
ordinary agent traffic; those become placeholders the agent cannot send back. Leave it out with
`redaction.rules.import.disable: [generic-api-key]` unless you want that trade. Imported rules
also turn off the redactor's segment cache (see [performance.md](performance.md#redactor-segment-cache)), so a long
conversation is scanned whole on every turn.

A streaming caller holds back 4 KiB for imported rules: a match longer than that is replaced
where the redactor sees it whole, but may be missed when a stream splits it.
