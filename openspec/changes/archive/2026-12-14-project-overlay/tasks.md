## 1. Scan and copies

- [x] 1.1 projectscan: keep scanned content, record URL hosts and value contexts, skip generated placeholders
- [x] 1.3 dotenv reader, fail-closed files; `TestDotenvFormatMatrix`, `TestDotenvUnparsedFailsClosed`, `TestYAMLBlockScalarFailsClosed`, `TestAllKeys`, `TestParsePattern`
- [x] 1.4 sops ciphertext and metadata skipped; `TestSopsCiphertextIsNotASecret`, `TestSopsMixedAndLookalike`
- [x] 1.5 no minimum length: every value under a secret key is registered and gets a placeholder; values the data plane reports unprotected are named in a warning and shown as asterisks; `scrim doctor` passes project values; `TestShortAndWeakValuesRegistered`, `TestProjectValuesReportUnprotected`, `TestRunRegistersShortProjectValues`, `TestOverlayHidesUnprotectedValues`, `TestDoctorPassesProjectValues`
- [x] 1.2 `Result.Render` and `Fit`; `TestRenderReplacesOnlyTheValues`, `TestRenderFailsClosed`, `TestFitPercentEncodesAURLPassword`, `TestPlaceholdersAreNotValues`, `TestScanRecordsURLHosts`

## 2. Bindings

- [x] 2.1 catalog: `URLPrefix`, `InferHost` (used by `scrim catalog suggest` too), `ValidHost`
- [x] 2.2 localapi: hints in the values framing (new content type), placeholders and bindings in the answer; `TestValuesFramingRoundTrip`, `TestSessionValuesRoute`
- [x] 2.3 daemon: binding order, shaped format, report; `TestProjectValueBindings`
- [x] 2.4 only the session's root process registers values (`Identity.SessionRoot`); `TestSessionRootIsTheMinterOnly`, `TestAgentCannotRegisterValues`

## 3. View

- [x] 3.1 fsview: overlay entries (read-only), visible project files, `**` patterns with a bounded walk, default list; `TestMatchPath`, `TestHomeWideHide`, `TestHomeWideHideBounds`, `TestCheckPatternDoubleStar`, `TestOverlayEntries`
- [x] 3.3 working directory and parents checked directly, absolute patterns; `TestAncestorsAlwaysHidden`, `TestAbsoluteHidePatterns`, `TestBuildRejectsPaths`
- [x] 3.2 keeper in the namespace helper, `Launch.Ensure`; `TestProjectOverlayNamespace` (replacement outside the session)

## 4. scrim run

- [x] 4.1 `run.project-overlay`; copies written before the view is built, rewritten on rescans, new files overlaid and announced
- [x] 4.2 covered paths checked twice a second, keeper asked, agent stopped when it cannot
- [x] 4.3 protections lines (the open-network warning with the overlay); overlay listing; `run.network` keeps `open`
- [x] 4.4 `TestProjectOverlayNamespace` (placeholders, read-only, replaced file, sibling, parent and unparsed files hidden, the warning)
- [x] 4.5 `run.project-files` with `all-keys:`; unparsable files hidden, also mid-session
- [x] 4.6 `run.environment-placeholders`: secret-looking inherited variables registered with every registration and given placeholders; `TestSecretEnvSelects`, `TestRunGivesSecretEnvironmentPlaceholders`, `TestRescanKeepsEnvironmentValues`, `TestRunRefusesWhenEnvironmentValuesCannotBeRegistered`, `TestRunEnvironmentPlaceholdersOff`, `TestPrintEnvShowsEnvironmentPlaceholders`, `TestSecretValue`

## 5. End to end

- [x] 5.1 `TestProjectOverlay` in test/e2e/tools (with the dotenv matrix): placeholders in `cat .env`, real file unreadable, bound host gets the value, unbound host refused, sibling project's `.env` hidden

## 6. Docs

- [x] 6.1 run.md (Secrets in project files, Secrets in the environment, Filesystem view, Agent network, walkthrough), limitations.md, configuration.md (generated)
