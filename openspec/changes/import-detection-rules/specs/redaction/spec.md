## ADDED Requirements

### Requirement: Imported detection rules

When `redaction.rules.import.enabled` is true, redaction SHALL also run the rules of the files
`redaction.rules.import.files` names, in gitleaks TOML format (betterleaks files accepted), as
fallback detectors. A match SHALL be replaced by a placeholder with the slug `det-<rule id>` that
never resolves.

#### Scenario: Imported rule redacts a token no store holds

- **WHEN** import is on, a rule file holds a rule matching `acme_` followed by 32 letters and
  digits, and a request body holds such a token no store holds
- **THEN** the provider receives a placeholder with the slug `det-<rule id>` instead of the token

### Requirement: Imported rules are off by default

When `redaction.rules.import.enabled` is false, or `redaction.detectors.enabled` is false, no
imported rule SHALL run, the files SHALL not be read and redaction SHALL be unchanged.

#### Scenario: Import off

- **WHEN** `redaction.rules.import.enabled` is false and the same files are configured
- **THEN** the token reaches the provider unchanged

### Requirement: Built-in detectors keep priority

Imported rules SHALL run only over text no built-in detector matched, and every redaction path of a
snapshot SHALL use the same compiled rule set.

#### Scenario: Built-in rule first

- **WHEN** an imported rule and a built-in rule both match a GitHub token
- **THEN** the placeholder carries the built-in rule's slug

### Requirement: Imported rule fields

The loader SHALL honour `id`, `regex`, `secretGroup` (betterleaks `valueGroup`; with none, the
first non-empty capture group, as gitleaks does), `entropy` (a secret with at most that Shannon
entropy is dropped) and `keywords` (the rule runs only over text holding one, in any ASCII case).

#### Scenario: Secret group

- **WHEN** a rule's regex matches `acme_key = "<token>"` and its secret group is the token
- **THEN** only the token is replaced and `acme_key = "` reaches the provider

### Requirement: Imported allowlists

Rule and global allowlists SHALL apply: `regexes` against the secret, the match or the line
(`regexTarget`), `stopwords` against the secret in any case, and `condition`. `paths` and
`commits` SHALL never match a request.

#### Scenario: Allowlisted value

- **WHEN** a rule's allowlist has the stopword `example` and the secret holds `EXAMPLE`
- **THEN** the secret is not replaced

### Requirement: Betterleaks filters

The betterleaks `filter` disjuncts `entropy(...)`, `matchesAny` and `containsAny` over the secret,
match or line SHALL apply as an entropy bound and allowlists. A disjunct the loader cannot express
SHALL be dropped and the rule reported as partial, which only makes the rule match more.

#### Scenario: Unexpressible filter

- **WHEN** a betterleaks rule's filter is `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`
- **THEN** the rule loads with entropy 3.5 and is reported as partial because `tokenRatio` was dropped

### Requirement: Imported rules that cannot run

A rule SHALL be skipped with a reason, never failing the load, when it has no `regex`, is scoped to
file paths (`path`), is `skipReport`, or uses syntax the data plane's regular expression engine does
not run (lookaround, backreferences, `\Q`, `\C`, octal escapes).

#### Scenario: Lookaround

- **WHEN** a rule's regex holds `(?=`
- **THEN** the rule is skipped with the reason that lookaround is not supported and the other
  rules of the file load

### Requirement: Imported rule limits

The loader SHALL skip a rule whose pattern is longer than 4 KiB or compiles to a program over the
size limit, before the data plane compiles it, and SHALL read at most 2000 rules and 8 MiB per file.
The data plane SHALL compile with size limits and skip, not reject, a rule it cannot compile.

#### Scenario: Pathological expression

- **WHEN** a rule's regex compiles to a program over the size limit
- **THEN** the rule is skipped as too large and the snapshot still applies

### Requirement: Unreadable rule files

A file that cannot be read or parsed SHALL be reported and its rules skipped; the other files
SHALL still load.

#### Scenario: Broken file

- **WHEN** one of two configured files is not valid TOML
- **THEN** the rules of the other file run and `scrim doctor` names the broken file

### Requirement: Imported rule status

`scrim status` SHALL report under the `fallback detectors` protection how many imported rules are
in force, skipped and partial, and the data plane info how many it compiled. `scrim doctor` SHALL
report the check `redaction: imported rules`, warning with each skipped rule's id and reason.

#### Scenario: Skipped rule in doctor

- **WHEN** import is on and one rule uses a backreference
- **THEN** `scrim doctor` warns naming that rule and `backreference`, and `scrim status` counts it
  as skipped

### Requirement: Imported rules reload

The rule files SHALL be read on every snapshot build, and a change to a configured file SHALL push
a new snapshot without a restart.

#### Scenario: Rule file edited

- **WHEN** a rule is added to a configured file while the daemon runs
- **THEN** a token matching it is redacted in the next request after the push
