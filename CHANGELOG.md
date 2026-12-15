# Changelog

## [3.2.3](https://github.com/Heliopsy/scrim/compare/v3.2.2...v3.2.3) (2026-12-15)


### Bug Fixes

* **redaction:** find a separated value that starts on the last unit of an earlier run ([#345](https://github.com/Heliopsy/scrim/issues/345)) ([39559be](https://github.com/Heliopsy/scrim/commit/39559be74ace583c00235614befb3fff9efee775))

## [3.2.2](https://github.com/Heliopsy/scrim/compare/v3.2.1...v3.2.2) (2026-12-15)


### Bug Fixes

* **ca:** lock the CA directory on Windows and retry replacing an open file ([#339](https://github.com/Heliopsy/scrim/issues/339)) ([ac3aa34](https://github.com/Heliopsy/scrim/commit/ac3aa34fb2002f6c1739dee2e17954ffd10de3c6))
* **redaction:** replace a value that starts inside the digits of a \u escape ([#344](https://github.com/Heliopsy/scrim/issues/344)) ([56934a9](https://github.com/Heliopsy/scrim/commit/56934a9be03552a9ad0199d1821b70d275bdc631))
* **run:** use the next daemon when the background one is replaced before mint, fix three flaky checks ([#342](https://github.com/Heliopsy/scrim/issues/342)) ([e5d1143](https://github.com/Heliopsy/scrim/commit/e5d114332c477041b766ded7f93df6bf216e5cc3))

## [3.2.1](https://github.com/Heliopsy/scrim/compare/v3.2.0...v3.2.1) (2026-12-15)


### Bug Fixes

* **redaction:** own forms win over overlapping whole values, enclosing spans keep escapes whole ([#340](https://github.com/Heliopsy/scrim/issues/340)) ([4f66d0f](https://github.com/Heliopsy/scrim/commit/4f66d0f186018c907451141bcfb5ea552f26200d))

## [3.2.0](https://github.com/Heliopsy/scrim/compare/v3.1.0...v3.2.0) (2026-12-14)


### Features

* Claude Code and Codex plugins and a Gemini CLI extension ([#328](https://github.com/Heliopsy/scrim/issues/328)) ([78f38cd](https://github.com/Heliopsy/scrim/commit/78f38cd9c7a17867fbc11fd024d57fe5ab0a408f))
* diagnose container seccomp, add agent-sandbox and Dev Container examples, Artifact Hub, Homebrew and aqua ([#331](https://github.com/Heliopsy/scrim/issues/331)) ([63711cb](https://github.com/Heliopsy/scrim/commit/63711cb5ff2ce6f5f37a03fd01f4802de4a7608b))
* **gateway:** guardrail endpoint for LiteLLM, Portkey and agentgateway ([#334](https://github.com/Heliopsy/scrim/issues/334)) ([066dfb6](https://github.com/Heliopsy/scrim/commit/066dfb661ee5b1821368476c6109c4dfce5c7b84))
* **redaction:** import gitleaks-format detection rules behind a flag ([#333](https://github.com/Heliopsy/scrim/issues/333)) ([826c5fd](https://github.com/Heliopsy/scrim/commit/826c5fd2a7a41c2e4e81f0ef3820dd16e9061f0d))
* **release:** list scrim mcp in the MCP Registry and on Glama ([#327](https://github.com/Heliopsy/scrim/issues/327)) ([9a3caa8](https://github.com/Heliopsy/scrim/commit/9a3caa8277dfdde191011f003599b9a061a94977))
* **run:** presets for Goose, Crush, Kilo Code, Aider and Zed ([#329](https://github.com/Heliopsy/scrim/issues/329)) ([1f2933f](https://github.com/Heliopsy/scrim/commit/1f2933fc24c63cabb139b51026892a2e72a2f369))


### Bug Fixes

* **run:** run OpenCode 2 with a server of its own in the session ([#330](https://github.com/Heliopsy/scrim/issues/330)) ([f9b2efa](https://github.com/Heliopsy/scrim/commit/f9b2efa7039952a9553007dde179ef99e5114657))
* **update:** refuse binaries Scoop, WinGet, mise, aqua, asdf and Homebrew casks own ([#335](https://github.com/Heliopsy/scrim/issues/335)) ([66f10e3](https://github.com/Heliopsy/scrim/commit/66f10e392a337f525c2374be182d9ca201ad5a6d))

## [3.1.0](https://github.com/Heliopsy/scrim/compare/v3.0.2...v3.1.0) (2026-12-13)


### Features

* **config:** let a more general config file enforce settings ([#315](https://github.com/Heliopsy/scrim/issues/315)) ([3487c9c](https://github.com/Heliopsy/scrim/commit/3487c9c9f114607c826471c48f4c153ac7e18f8a))


### Bug Fixes

* **approval:** keep "always" grants usable across sessions ([#296](https://github.com/Heliopsy/scrim/issues/296)) ([ef54264](https://github.com/Heliopsy/scrim/commit/ef542646fb11b94a3ad3b55006da7a73924fb61d))
* **approval:** share identical approvals, close settled notifications, answer without ids ([#305](https://github.com/Heliopsy/scrim/issues/305)) ([41d1e46](https://github.com/Heliopsy/scrim/commit/41d1e461be702bc067f70a86dc66b37b7286c45a))
* **daemon:** count a background daemon's idle time from data plane ready ([#320](https://github.com/Heliopsy/scrim/issues/320)) ([e5cf847](https://github.com/Heliopsy/scrim/commit/e5cf847ea180a1df63f6dffd633f524aa23c787f))
* **redact:** a value's own form wins over another value's overlapping run ([#312](https://github.com/Heliopsy/scrim/issues/312)) ([fbea530](https://github.com/Heliopsy/scrim/commit/fbea53005f9f3195d94c2eea89f3db6e315db0b1))
* **redaction:** repair and send past the guard's limit instead of refusing ([#310](https://github.com/Heliopsy/scrim/issues/310)) ([f1f631f](https://github.com/Heliopsy/scrim/commit/f1f631ffe3eeae989794044d82e6cfd7c0749ff7))
* **redact:** keep protocol tokens, thinking and attachments intact ([#309](https://github.com/Heliopsy/scrim/issues/309)) ([61bc056](https://github.com/Heliopsy/scrim/commit/61bc056022f2b1cae9e2cbde5f3f69c73639df98))
* **redact:** match the bytes a cut run leaves before another value's own form ([#316](https://github.com/Heliopsy/scrim/issues/316)) ([f33811f](https://github.com/Heliopsy/scrim/commit/f33811f9e415e78567a5244bc3a5288d504a79a7))
* **redact:** redact runs of multi-word values before the guard does ([#298](https://github.com/Heliopsy/scrim/issues/298)) ([ae668ee](https://github.com/Heliopsy/scrim/commit/ae668eefa865a7758af0fe710c055aa7f46812de))
* **run:** fail loudly when the session's nftables table is dropped; known labels for connection:// and project:// ([#311](https://github.com/Heliopsy/scrim/issues/311)) ([2abec00](https://github.com/Heliopsy/scrim/commit/2abec0058b3cd5f2c26a96a709ec9b6ee9ef6667))
* **run:** give each session its repository's configuration ([#307](https://github.com/Heliopsy/scrim/issues/307)) ([d486e08](https://github.com/Heliopsy/scrim/commit/d486e080210363b9a728f23add86aa60ffff2231))
* **run:** keep git working on tracked project files in sessions ([#300](https://github.com/Heliopsy/scrim/issues/300)) ([33b4c06](https://github.com/Heliopsy/scrim/commit/33b4c06197df4cb9c51cde2dfb1fd2f0c61289e4))
* **run:** keep loopback inside the scrim session network, ask per port for the host's ([#303](https://github.com/Heliopsy/scrim/issues/303)) ([195d7f2](https://github.com/Heliopsy/scrim/commit/195d7f2ed6a231f85df33e83a7a9c7b27a48aeaf))
* **run:** keep the daemon scrim run starts alive for every session ([#302](https://github.com/Heliopsy/scrim/issues/302)) ([9af99c5](https://github.com/Heliopsy/scrim/commit/9af99c50f04725c212d3628395c29d4c14350692))
* **run:** make the data plane know a session before its agent starts ([#318](https://github.com/Heliopsy/scrim/issues/318)) ([32e9af4](https://github.com/Heliopsy/scrim/commit/32e9af4b4a2dd844eb6f859dfa9d0006c0da2361))
* **run:** never write session copies relative to the working directory ([#313](https://github.com/Heliopsy/scrim/issues/313)) ([e3ad202](https://github.com/Heliopsy/scrim/commit/e3ad2027950842f72ef881760d4ef29da227c5e5))
* **run:** renew scrim run sessions and keep session DNS names ([#301](https://github.com/Heliopsy/scrim/issues/301)) ([cd33f19](https://github.com/Heliopsy/scrim/commit/cd33f19e4d417704d2396506223137f439830a36))
* **run:** sessions read scrim's config files read-only ([#294](https://github.com/Heliopsy/scrim/issues/294)) ([c3eb2d7](https://github.com/Heliopsy/scrim/commit/c3eb2d7c5cdbbe3af6ecc5e23e3202f065634337))
* **run:** skip covered paths that vanish before the view is mounted ([#306](https://github.com/Heliopsy/scrim/issues/306)) ([7182229](https://github.com/Heliopsy/scrim/commit/7182229a6fdfdb9d1c7bdc165b765c701fbeba1e))
* **run:** wait for a starting daemon and use the next one when a found daemon stops ([#319](https://github.com/Heliopsy/scrim/issues/319)) ([df34805](https://github.com/Heliopsy/scrim/commit/df34805e80795959594427e5562a40a3b089d080))
* **run:** write nothing into the agent's terminal while it runs ([#297](https://github.com/Heliopsy/scrim/issues/297)) ([4def134](https://github.com/Heliopsy/scrim/commit/4def13488d71c12290faa56f6c4dbc5937babb6f))
* **state:** expire stale approvals on SQLite restart, read held state ([#299](https://github.com/Heliopsy/scrim/issues/299)) ([c534d89](https://github.com/Heliopsy/scrim/commit/c534d89494b24507a8517998e42407cc9c18e463))
* **toolproxy:** relay tunnels and upgrades scrim cannot intercept after egress.raw ([#304](https://github.com/Heliopsy/scrim/issues/304)) ([3a22c4f](https://github.com/Heliopsy/scrim/commit/3a22c4f56bce2868c5e8a32cafb9f95c459b364c))

## [3.0.2](https://github.com/Heliopsy/scrim/compare/v3.0.1...v3.0.2) (2026-12-11)


### Bug Fixes

* **run:** refuse a running daemon of another major version ([#290](https://github.com/Heliopsy/scrim/issues/290)) ([2a32e4e](https://github.com/Heliopsy/scrim/commit/2a32e4eb88313d1605f7afee196b20b09c8edb7f))
* **run:** ssh reads the system configuration in a session ([#288](https://github.com/Heliopsy/scrim/issues/288)) ([40bb9b5](https://github.com/Heliopsy/scrim/commit/40bb9b51bd8f93a99f81149ceed3d9983eb90fb5))
* **sops:** sessions see the store's encrypted files ([#289](https://github.com/Heliopsy/scrim/issues/289)) ([1aa3d94](https://github.com/Heliopsy/scrim/commit/1aa3d94b5add98f648a970adac2352eb652af26e))

## [3.0.1](https://github.com/Heliopsy/scrim/compare/v3.0.0...v3.0.1) (2026-12-10)


### Bug Fixes

* **redact:** keep JSON bodies valid UTF-8 and whole escapes ([#286](https://github.com/Heliopsy/scrim/issues/286)) ([fa1c252](https://github.com/Heliopsy/scrim/commit/fa1c2526a37f457282862d82a7fea8c6dbb2c8c4))

## [3.0.0](https://github.com/Heliopsy/scrim/compare/v2.3.0...v3.0.0) (2026-12-10)


### ⚠ BREAKING CHANGES

* **run:** run.network defaults to auto, which is scrim on Linux hosts that allow unprivileged user namespaces. Programs in a session can no longer reach the session bus, systemd --user, container engine sockets, tmux, ssh-agent or gpg-agent sockets other than scrim's, X11 or Wayland, and connections to public addresses that scrim cannot read are asked about. Set run.network: open to keep the previous network.
* **run:** run.project-overlay and run.environment-placeholders default to off. Programs in a scrim run session read the real project files and inherited variables; the values stay redacted from the model, and a request carrying one toward a host it is not bound to is asked about and refused with 403 egress_denied when denied. To keep the 2.2 behaviour set run.project-overlay: true and run.environment-placeholders: true.

### Features

* **run:** real values in sessions, ask before they leave through scrim ([#277](https://github.com/Heliopsy/scrim/issues/277)) ([8323aa6](https://github.com/Heliopsy/scrim/commit/8323aa6d23f3c5d02d1cdc20ad8e8a8c1f6ad88d))
* **run:** the scrim session network, all egress and DNS through scrim ([#280](https://github.com/Heliopsy/scrim/issues/280)) ([9edb956](https://github.com/Heliopsy/scrim/commit/9edb956647f20983ec900e85d4290b1ab214f873))

## [2.3.0](https://github.com/Heliopsy/scrim/compare/v2.2.0...v2.3.0) (2026-12-10)


### Features

* **catalog:** bind a credential to every host with "*" ([#275](https://github.com/Heliopsy/scrim/issues/275)) ([248a6f8](https://github.com/Heliopsy/scrim/commit/248a6f8a05b068734b82dcd06a33fb62b853cf6c))
* **injection:** inject anywhere in requests to bound hosts by default ([#278](https://github.com/Heliopsy/scrim/issues/278)) ([1c25277](https://github.com/Heliopsy/scrim/commit/1c2527759cc51b9a11091affc37a9b33d29a8e89))
* **update:** scrim update installs a signed release ([#276](https://github.com/Heliopsy/scrim/issues/276)) ([e177e7c](https://github.com/Heliopsy/scrim/commit/e177e7c876b1983bc0cfcfd380e84b97c88afa50))


### Bug Fixes

* **redact:** keep JSON \uXXXX escapes whole ([#282](https://github.com/Heliopsy/scrim/issues/282)) ([b9c5910](https://github.com/Heliopsy/scrim/commit/b9c591048f37f5922390cc5fa624f5c3dda8c319))

## [2.2.0](https://github.com/Heliopsy/scrim/compare/v2.1.0...v2.2.0) (2026-12-09)


### Features

* **guard:** say why a request was withheld and which references ([#267](https://github.com/Heliopsy/scrim/issues/267)) ([e63cfcc](https://github.com/Heliopsy/scrim/commit/e63cfcced3a066a80773cbada5a5200ac80b6239))
* **run:** restore a session's own project values in its tool calls ([#268](https://github.com/Heliopsy/scrim/issues/268)) ([c400117](https://github.com/Heliopsy/scrim/commit/c400117537428e0a75a19aeeafdb29aa80a4edf6))


### Bug Fixes

* **chart:** pass the CI image tag as a string ([#271](https://github.com/Heliopsy/scrim/issues/271)) ([1816b31](https://github.com/Heliopsy/scrim/commit/1816b3179ba6982f8c95e628e5eff3cbba6a441f))
* **dataplane:** keep the executable's descriptor above the child's ([#263](https://github.com/Heliopsy/scrim/issues/263)) ([8f69ba3](https://github.com/Heliopsy/scrim/commit/8f69ba339cff6f35ee49a4fee72bb59e82420476))
* **redact:** replace case variants and short values as whole words ([#270](https://github.com/Heliopsy/scrim/issues/270)) ([097f61f](https://github.com/Heliopsy/scrim/commit/097f61f3fb57817f5e07b65eb1287922eaaebf53))
* **refresh:** read the store again when a watch begins ([#261](https://github.com/Heliopsy/scrim/issues/261)) ([0c80898](https://github.com/Heliopsy/scrim/commit/0c808989b7952f2d17edc6e397b26bacb0febe4e))
* **run:** redact project file values of any length ([#266](https://github.com/Heliopsy/scrim/issues/266)) ([af8c107](https://github.com/Heliopsy/scrim/commit/af8c1076a5c55757c1e4fa178dd4d3f1920e9bef))

## [2.1.0](https://github.com/Heliopsy/scrim/compare/v2.0.0...v2.1.0) (2026-12-08)


### Features

* **providers:** serve self-hosted OpenAI-compatible servers ([#256](https://github.com/Heliopsy/scrim/issues/256)) ([c564448](https://github.com/Heliopsy/scrim/commit/c564448807161f3585fee9d43733392ff2c6f90c))


### Bug Fixes

* **mcpbroker:** take the server process under the lock when stopping ([#257](https://github.com/Heliopsy/scrim/issues/257)) ([14f18d0](https://github.com/Heliopsy/scrim/commit/14f18d0b4a3a57cc1af5aa0e239329ae56dcbb34))
* **run:** pin Claude Code's base URL with --settings ([#255](https://github.com/Heliopsy/scrim/issues/255)) ([cb52ed9](https://github.com/Heliopsy/scrim/commit/cb52ed998e95151479b78fb1d4c2f199625b994a))

## [2.0.0](https://github.com/Heliopsy/scrim/compare/v1.4.0...v2.0.0) (2026-12-07)


### ⚠ BREAKING CHANGES

* **run:** with the defaults, secret-looking variables exported in the shell reach the agent as placeholders, so a program in the session that uses such a value itself (a database password over its own protocol, a signing key) no longer works there.
* **run:** with the defaults, on Linux with the namespace view, overlaid project files are read-only for the agent and programs in the session read placeholders instead of values, so a value used inside a program (a signing key, a database password) no longer works there. The .env files of other projects under home and of parent directories are hidden from the session, and secret values under 8 bytes are masked. run.project-overlay: false and run.fs-view-hide restore the 1.x view.
* **identity:** identity.kubernetes.unmapped defaults to unknown (also the chart value) and identity.refuse-unchecked-writes to ["*"]. Kubernetes agents whose service account no identity.kubernetes.agents rule maps are unknown callers, and agents' writes to stores that cannot check them are refused. Set identity.kubernetes.unmapped: derive and identity.refuse-unchecked-writes: [] for the old behaviour (docs/identity.md, "Upgrading from 1.x").

### Features

* **helm:** generate a shared approvals signing key when none is set ([#219](https://github.com/Heliopsy/scrim/issues/219)) ([493f567](https://github.com/Heliopsy/scrim/commit/493f5679ae08e3db0090c8943a2bc8b94c0fb9a1))
* **hooks:** decide agent tool calls with policy rules and approvals ([#243](https://github.com/Heliopsy/scrim/issues/243)) ([8573d50](https://github.com/Heliopsy/scrim/commit/8573d50bd67a52ecd748307b365a4a8363c4beab))
* **identity:** refuse unmapped service accounts and unchecked writes by default ([#224](https://github.com/Heliopsy/scrim/issues/224)) ([35d4141](https://github.com/Heliopsy/scrim/commit/35d414176b7fea68d97a4a4e023d6fad8676379f))
* **mcp:** run brokered MCP servers outside the scrim run session ([#242](https://github.com/Heliopsy/scrim/issues/242)) ([f131eaa](https://github.com/Heliopsy/scrim/commit/f131eaaf3455a9b76887595959cbc1ad27c4880a))
* path variables in config, project-scoped hooks and exec broker scripts ([#236](https://github.com/Heliopsy/scrim/issues/236)) ([d7e4d92](https://github.com/Heliopsy/scrim/commit/d7e4d923b364270e46af32f70572c45772bb80ce))
* **proxy:** send database, Valkey, NATS and TokenReview connections through the upstream proxy ([#222](https://github.com/Heliopsy/scrim/issues/222)) ([f118e3d](https://github.com/Heliopsy/scrim/commit/f118e3da15f7d4aa969930a82a87e948e377d9a6))
* **run:** add a gemini preset for Gemini CLI ([#227](https://github.com/Heliopsy/scrim/issues/227)) ([ea8505b](https://github.com/Heliopsy/scrim/commit/ea8505bb1ec6144cffd0650b2171cd26006e09c5))
* **run:** give secret-looking environment variables placeholders ([#247](https://github.com/Heliopsy/scrim/issues/247)) ([1cd521a](https://github.com/Heliopsy/scrim/commit/1cd521a78a7a02c065d432879798743fdfa78fad))
* **run:** give the namespace view an AppArmor profile on Ubuntu ([#229](https://github.com/Heliopsy/scrim/issues/229)) ([be4ecd6](https://github.com/Heliopsy/scrim/commit/be4ecd6eeb534edeb634a4e16bead295d016f283))
* **run:** hide files from agents on macOS with a Seatbelt profile ([#228](https://github.com/Heliopsy/scrim/issues/228)) ([860ee26](https://github.com/Heliopsy/scrim/commit/860ee269927b295a871f477f652b82b1b6b34a95))
* **run:** per-session chain and provider keys by reference ([#239](https://github.com/Heliopsy/scrim/issues/239)) ([3d195cc](https://github.com/Heliopsy/scrim/commit/3d195cc381029bfcc4f59d2a0e3c26013bcc21ca))
* **run:** serve your own ssh keys to scrim run sessions through scrim's agent ([#241](https://github.com/Heliopsy/scrim/issues/241)) ([e056351](https://github.com/Heliopsy/scrim/commit/e0563516f4e7a472e752f6d7ef35bc8f8091cfde))
* **run:** show project files with placeholders and inject their values toward bound hosts ([#226](https://github.com/Heliopsy/scrim/issues/226)) ([476446c](https://github.com/Heliopsy/scrim/commit/476446c5f838355d444abed38f13d125a0687644))
* **stores:** write to sops files and define a sops store by a list of files ([#234](https://github.com/Heliopsy/scrim/issues/234)) ([8c4d7e3](https://github.com/Heliopsy/scrim/commit/8c4d7e3267ce3b98269cb39c7007c95fc98ab059))


### Bug Fixes

* correct leftover claims in running, vm, mcp help, admin reload and the Windows reload hint ([#216](https://github.com/Heliopsy/scrim/issues/216)) ([0f790e7](https://github.com/Heliopsy/scrim/commit/0f790e712ea765cbc947a46a5c0bdac320a34b93))
* **daemon:** refuse admin requests from scrim run sessions ([#253](https://github.com/Heliopsy/scrim/issues/253)) ([15b3746](https://github.com/Heliopsy/scrim/commit/15b37463b17237d70f27d37d0199b06e0f18de09))
* **dataplane:** check the capture directory's owner and ACL on Windows ([#220](https://github.com/Heliopsy/scrim/issues/220)) ([9c0e539](https://github.com/Heliopsy/scrim/commit/9c0e539fa5e0d290baaf34df85d82a3e7340afa8))
* **llm:** keep a PDF stream's last byte when it is CR before an LF ([#249](https://github.com/Heliopsy/scrim/issues/249)) ([54ae7ff](https://github.com/Heliopsy/scrim/commit/54ae7ff267b9bf5f91f4fab008696e5a46509378))
* **run:** give a provider key's env: source variable the session placeholder ([#246](https://github.com/Heliopsy/scrim/issues/246)) ([1d26f7b](https://github.com/Heliopsy/scrim/commit/1d26f7b562d3d0eb07a7debf97417e1c7054a5d7))
* **run:** mask container runtime, bus and agent sockets under proxy-only ([#221](https://github.com/Heliopsy/scrim/issues/221)) ([c18c16d](https://github.com/Heliopsy/scrim/commit/c18c16d14c196714bd8bae052b53991c39139ee3))
* **run:** show a hidden SSH key's public half so ssh -i picks scrim's agent key ([#248](https://github.com/Heliopsy/scrim/issues/248)) ([300d820](https://github.com/Heliopsy/scrim/commit/300d820765cb192ed3d442eb819b28c3e672e8bd))
* **run:** walk the home directory breadth first for home-wide hide patterns ([#244](https://github.com/Heliopsy/scrim/issues/244)) ([44dbe00](https://github.com/Heliopsy/scrim/commit/44dbe00e7a7c429071374e567d941f7b6cbb72b3))


### Performance Improvements

* **redaction:** cache redactor segments and codec plans across an agent's turns ([#194](https://github.com/Heliopsy/scrim/issues/194)) ([d1a527e](https://github.com/Heliopsy/scrim/commit/d1a527e17b4604a83b5687f4bfcc2bd5407d0613))

## [1.4.0](https://github.com/Heliopsy/scrim/compare/v1.3.0...v1.4.0) (2026-11-29)


### Features

* **redaction:** read look-alike Unicode, spelled-out values, split pieces, base85 and compressed data in the guard ([#188](https://github.com/Heliopsy/scrim/issues/188)) ([a8e035f](https://github.com/Heliopsy/scrim/commit/a8e035f871cce99fb6a96276d88798b10d3c4a83))


### Bug Fixes

* **monitoring:** fire ScrimStoreUnreachable at refresh.staleness and correct the metric docs ([#196](https://github.com/Heliopsy/scrim/issues/196)) ([8026008](https://github.com/Heliopsy/scrim/commit/8026008f8c11d381c29d5b053c3a91c2570738ae))
* **plugin:** report a hung plugin call as a timeout, not a raw gRPC error ([#207](https://github.com/Heliopsy/scrim/issues/207)) ([08fbfc8](https://github.com/Heliopsy/scrim/commit/08fbfc87e5322d3555b440039493fced0d3e6418))
* **redaction:** catch spelled-out values heavy in symbols in the guard ([#213](https://github.com/Heliopsy/scrim/issues/213)) ([61d4bf2](https://github.com/Heliopsy/scrim/commit/61d4bf258c9cff5c226b2a8aeb14abf13713d85b))
* **runtime:** use a per-user runtime directory for the admin socket and refuse a foreign one ([#208](https://github.com/Heliopsy/scrim/issues/208)) ([de56682](https://github.com/Heliopsy/scrim/commit/de566827afc0cd1b4484f20a50d0539d85b5e4e5))


### Performance Improvements

* **gate:** set the 10,000-secret first-sight budgets for the guard's default transforms ([#214](https://github.com/Heliopsy/scrim/issues/214)) ([c4d5d0f](https://github.com/Heliopsy/scrim/commit/c4d5d0fd8c3bdaf9b65a0990d513040efa1f52e0))
* **guard:** cache clean verdicts per body segment and prefilter the transform decoders ([#183](https://github.com/Heliopsy/scrim/issues/183)) ([c02b146](https://github.com/Heliopsy/scrim/commit/c02b14678db78ac56b8200151f45d2b7bc21c851))

## [1.3.0](https://github.com/Heliopsy/scrim/compare/v1.2.0...v1.3.0) (2026-11-28)


### Features

* Codex and OpenCode agent drivers, OpenCode preset for scrim run ([#179](https://github.com/Heliopsy/scrim/issues/179)) ([b86f9ac](https://github.com/Heliopsy/scrim/commit/b86f9acd926b3f39688bad5be5b507996b83f104))
* **identity:** check agent writes with the agent's own store identity ([#191](https://github.com/Heliopsy/scrim/issues/191)) ([9d7b3ae](https://github.com/Heliopsy/scrim/commit/9d7b3ae7b74a355b9ea5cefd1189a70c1b266d0f))
* **identity:** check client certificates with OCSP and serve the TLS tool proxy in the chart ([#178](https://github.com/Heliopsy/scrim/issues/178)) ([6f7f147](https://github.com/Heliopsy/scrim/commit/6f7f1471dccb608b4cdb2192b032e80558e9e0c6))
* **identity:** per-agent store identity for Doppler, 1Password, Bitwarden Secrets Manager and Vaultwarden ([#176](https://github.com/Heliopsy/scrim/issues/176)) ([f36c21c](https://github.com/Heliopsy/scrim/commit/f36c21c2c6cf4935c0afaff4770898ad0330036f))
* **llm:** restore Gemini Live and Realtime transcripts over WebSocket ([#174](https://github.com/Heliopsy/scrim/issues/174)) ([ea57969](https://github.com/Heliopsy/scrim/commit/ea57969ac8f7b5d6ff3c9158556c435773544901))
* **redaction:** detect 28 more token formats, encoded forms and keyed entropy ([#182](https://github.com/Heliopsy/scrim/issues/182)) ([2f229b5](https://github.com/Heliopsy/scrim/commit/2f229b594cdc302901b306bd1de4cd1d1b6be489))
* **redaction:** fetch, scan and inline attachments referenced by URL ([#193](https://github.com/Heliopsy/scrim/issues/193)) ([99a8a41](https://github.com/Heliopsy/scrim/commit/99a8a41b724143e463fbce076cf471428d79a686))
* **run:** hide scrim's own secret files from scrim run sessions ([#189](https://github.com/Heliopsy/scrim/issues/189)) ([425ab81](https://github.com/Heliopsy/scrim/commit/425ab8199d8485835af277059fef39e131242bb0))
* **run:** proxy-only agent network without root (run.network) ([#190](https://github.com/Heliopsy/scrim/issues/190)) ([df7516e](https://github.com/Heliopsy/scrim/commit/df7516e3573817b2d8ed539988ecfa34ce737fad))


### Bug Fixes

* **guard:** decode the backslash cell GNU od -c prints ([#201](https://github.com/Heliopsy/scrim/issues/201)) ([6c59d3e](https://github.com/Heliopsy/scrim/commit/6c59d3e6e78f828db4a7c983293aade17720bad0))
* regenerate the certificate checks service and the toolproxy fuzz lockfile after [#175](https://github.com/Heliopsy/scrim/issues/175) ([#181](https://github.com/Heliopsy/scrim/issues/181)) ([dec6b38](https://github.com/Heliopsy/scrim/commit/dec6b385e766bfb36ef32c0ecd277cfedf841b4b))
* zero gRPC boundary buffers and shorten credential strings ([#175](https://github.com/Heliopsy/scrim/issues/175)) ([9c25693](https://github.com/Heliopsy/scrim/commit/9c25693d42ad82dc0f1728d2eed6308b190cc47d))

## [1.2.0](https://github.com/Heliopsy/scrim/compare/v1.1.0...v1.2.0) (2026-11-25)


### Features

* **chart:** client certificate identity and upstream proxy values ([#164](https://github.com/Heliopsy/scrim/issues/164)) ([ecaedb9](https://github.com/Heliopsy/scrim/commit/ecaedb93b2a7733310344719a4c1a59af17c24d0))
* **identity:** present an operator's certificate on the client certificate listeners ([#166](https://github.com/Heliopsy/scrim/issues/166)) ([b07e5b0](https://github.com/Heliopsy/scrim/commit/b07e5b0e12f35c319ff09c3c89bfc69d9915d1f6))


### Bug Fixes

* **dataplane:** drain the agent's socket after a failed WebSocket stream ([#170](https://github.com/Heliopsy/scrim/issues/170)) ([2003834](https://github.com/Heliopsy/scrim/commit/2003834f2908dc2a43e0890c3b19801e190124d2))
* **dataplane:** drain the agent's socket whenever a refusal ends without its close frame ([#171](https://github.com/Heliopsy/scrim/issues/171)) ([a207434](https://github.com/Heliopsy/scrim/commit/a20743463d8cf33e585a62356d1ee153ae798941))
* **test:** stop leaking test containers into deleted test homes ([#168](https://github.com/Heliopsy/scrim/issues/168)) ([28f90dc](https://github.com/Heliopsy/scrim/commit/28f90dcb0617aab8ee215cb539ea924a9c328651))

## [1.1.0](https://github.com/Heliopsy/scrim/compare/v1.0.0...v1.1.0) (2026-11-24)


### Features

* **edge:** give the edge listener its own CA ([#151](https://github.com/Heliopsy/scrim/issues/151)) ([0fd666b](https://github.com/Heliopsy/scrim/commit/0fd666bda1a540083422cd7775da6036ce9e3f34))
* **identity:** identify agents by client certificate ([#155](https://github.com/Heliopsy/scrim/issues/155)) ([9768457](https://github.com/Heliopsy/scrim/commit/9768457cec16cd743c6024da92d8cc6aec4bc71a))
* **interception:** chain scrim's outbound connections through an upstream proxy ([#157](https://github.com/Heliopsy/scrim/issues/157)) ([213f94e](https://github.com/Heliopsy/scrim/commit/213f94e23506be243a12049be79d0cea55a05880))
* **llm:** redact WebSocket connections to provider routes ([#156](https://github.com/Heliopsy/scrim/issues/156)) ([39b5821](https://github.com/Heliopsy/scrim/commit/39b58214266708ac07d0af910a9ca49f94aec735))
* **llm:** scan images, PDFs and other binary parts for secrets ([#159](https://github.com/Heliopsy/scrim/issues/159)) ([18235e8](https://github.com/Heliopsy/scrim/commit/18235e80d0042c8ad03b06e1ad3661814b26bfff))
* **redaction:** detect secrets in 37 known formats that no store holds ([#158](https://github.com/Heliopsy/scrim/issues/158)) ([8b84573](https://github.com/Heliopsy/scrim/commit/8b84573d984f356ced705a6abccd865a451d8890))
* **state:** redact every replica's session and service account tokens on every replica ([#154](https://github.com/Heliopsy/scrim/issues/154)) ([a7bbb15](https://github.com/Heliopsy/scrim/commit/a7bbb15d6ce2529d2e047cf10aba3401ae82df8e))
* Windows release and notarised macOS binaries ([#150](https://github.com/Heliopsy/scrim/issues/150)) ([d8f2500](https://github.com/Heliopsy/scrim/commit/d8f25004987418045ff78993aa35edb5df385d6d))


### Bug Fixes

* **interception:** send block_unrouted to the data plane ([#152](https://github.com/Heliopsy/scrim/issues/152)) ([39bf945](https://github.com/Heliopsy/scrim/commit/39bf945ca603ccee910300456a777d11b7600281))
* **llm:** wait for the agent's close after refusing a WebSocket message ([#161](https://github.com/Heliopsy/scrim/issues/161)) ([33f1637](https://github.com/Heliopsy/scrim/commit/33f1637f7d67c5619e4a88600e6ba6b8ba66efa2))

## [1.0.0](https://github.com/Heliopsy/scrim/compare/v0.6.0...v1.0.0) (2026-11-24)


### Features

* **chart:** expose the identity issuer ([#137](https://github.com/Heliopsy/scrim/issues/137)) ([9b792a0](https://github.com/Heliopsy/scrim/commit/9b792a0ffbcf2e926005b58fc35e92e5cac1cdbf))
* **identity:** per-agent store identity by token exchange ([#128](https://github.com/Heliopsy/scrim/issues/128)) ([6ec395b](https://github.com/Heliopsy/scrim/commit/6ec395bdb21c2646300173314f5c70438e97d976))
* **identity:** scrim as an identity provider for agents ([#123](https://github.com/Heliopsy/scrim/issues/123)) ([35b225d](https://github.com/Heliopsy/scrim/commit/35b225da556979324f32810ce22e2b5c05ee9ac4))
* **identity:** separate redaction identity and opt-in per-agent redaction ([#126](https://github.com/Heliopsy/scrim/issues/126)) ([17de7f7](https://github.com/Heliopsy/scrim/commit/17de7f76f5b053e9a2c180626a26cbd4c36ceeb1))
* **plugins:** store and notifier plugins with a versioned contract ([#125](https://github.com/Heliopsy/scrim/issues/125)) ([7ae1d4b](https://github.com/Heliopsy/scrim/commit/7ae1d4bd0c93972574430db0a06668ab57e4d0c4))


### Bug Fixes

* **config:** resolve store references in every secret setting ([#124](https://github.com/Heliopsy/scrim/issues/124)) ([d41fd89](https://github.com/Heliopsy/scrim/commit/d41fd89993b5c32196dfc9115eaef830c581af2d))
* **redaction:** keep unescaping JSON when a decoded backslash can start the next escape ([#142](https://github.com/Heliopsy/scrim/issues/142)) ([6c21a26](https://github.com/Heliopsy/scrim/commit/6c21a266a3d9cc71718f03772f40ffa4c74b9d73))
* **redaction:** redact scrim's own credentials from provider requests ([#140](https://github.com/Heliopsy/scrim/issues/140)) ([61f9fce](https://github.com/Heliopsy/scrim/commit/61f9fcebb0d007248545e5083dbd405d4e6b0cf6))
* **redaction:** replace a longer value whole around a value nested in it ([#135](https://github.com/Heliopsy/scrim/issues/135)) ([92aaba3](https://github.com/Heliopsy/scrim/commit/92aaba3da192f32490a8438848d7c00efbf82a60))
* **stores:** keep catalog secrets loaded across refreshes ([#130](https://github.com/Heliopsy/scrim/issues/130)) ([c67f0b8](https://github.com/Heliopsy/scrim/commit/c67f0b804ec178fa991ab95d78290781c1aa968e))
* **stores:** push values a store watch reports to the data plane ([#133](https://github.com/Heliopsy/scrim/issues/133)) ([48ff0b2](https://github.com/Heliopsy/scrim/commit/48ff0b2a53abc96b93c6e091297ff07fbb3ba948))


### Miscellaneous Chores

* **release:** release 1.0.0 ([#145](https://github.com/Heliopsy/scrim/issues/145)) ([becf3e7](https://github.com/Heliopsy/scrim/commit/becf3e7adb108a30e892d3f37cb4518753f27e43))

## [0.6.0](https://github.com/Heliopsy/scrim/compare/v0.5.0...v0.6.0) (2026-11-23)


### Features

* **database:** PostgreSQL and MySQL auth proxies and a read-only database tool ([#114](https://github.com/Heliopsy/scrim/issues/114)) ([a41a5a2](https://github.com/Heliopsy/scrim/commit/a41a5a2fa0904b2bb199e7689afc6ad66ce80f16))
* **edge:** edge forwarder for ssh-agent, database ports and the agent API in agent pods ([#121](https://github.com/Heliopsy/scrim/issues/121)) ([ce986f9](https://github.com/Heliopsy/scrim/commit/ce986f9cac3ff319228ed10ba8ccbf9c0629a74d))
* **exec:** run allow-listed commands with secrets as another user ([#108](https://github.com/Heliopsy/scrim/issues/108)) ([d51eb3a](https://github.com/Heliopsy/scrim/commit/d51eb3ace5ef8088b8c4ddc25e7132b46fbf20bd))
* **llm:** Bedrock, Claude Platform on AWS and Foundry routes signed after redaction ([#116](https://github.com/Heliopsy/scrim/issues/116)) ([349723e](https://github.com/Heliopsy/scrim/commit/349723e4925035712f7419c1cf2b13cd075a97da))
* **llm:** Gemini generateContent codec and route ([#107](https://github.com/Heliopsy/scrim/issues/107)) ([a6b50fb](https://github.com/Heliopsy/scrim/commit/a6b50fba34107cd7d933749a52a693666b906326))
* **llm:** Vertex AI and Foundry Entra ID routes with minted tokens ([#117](https://github.com/Heliopsy/scrim/issues/117)) ([48473a2](https://github.com/Heliopsy/scrim/commit/48473a2b08379186c9df30066f5b6a7ae5ac6739))
* **sshagent:** ssh-agent with keys from stores and a policy decision per signature ([#112](https://github.com/Heliopsy/scrim/issues/112)) ([3bfc553](https://github.com/Heliopsy/scrim/commit/3bfc553066e2a7c501d7e8e4a2ec9c5bc40c3556))
* **stores:** Bitwarden Secrets Manager adapter ([#104](https://github.com/Heliopsy/scrim/issues/104)) ([dce71b0](https://github.com/Heliopsy/scrim/commit/dce71b08a4c469aed07fe3cd3ee4b96b4653e14c))
* **stores:** Doppler, 1Password, AWS, OS keyring and Kubernetes Secrets adapters ([#119](https://github.com/Heliopsy/scrim/issues/119)) ([ea97293](https://github.com/Heliopsy/scrim/commit/ea97293b2192224a058b85f1692096f800a8d88a))
* **stores:** Google Secret Manager and Azure Key Vault adapters ([#109](https://github.com/Heliopsy/scrim/issues/109)) ([275e9fe](https://github.com/Heliopsy/scrim/commit/275e9fea4dfd9ade99839d27ec299f816baccc71))
* **stores:** HashiCorp Vault adapter with leases held per grant ([#113](https://github.com/Heliopsy/scrim/issues/113)) ([5cdb3ab](https://github.com/Heliopsy/scrim/commit/5cdb3aba863432f736d30b82a377dcb14eab39f8))
* **stores:** SOPS file source ([#111](https://github.com/Heliopsy/scrim/issues/111)) ([3273c3e](https://github.com/Heliopsy/scrim/commit/3273c3ef2aef02fac9d89443e51c214e85f82145))


### Bug Fixes

* **database:** resolve store references in database passwords ([#122](https://github.com/Heliopsy/scrim/issues/122)) ([b762003](https://github.com/Heliopsy/scrim/commit/b762003aa126a4b261956f250b18ecbde3811f48))

## [0.5.0](https://github.com/Heliopsy/scrim/compare/v0.4.0...v0.5.0) (2026-11-22)


### Features

* **interception:** original destination for eBPF-redirected connections ([#97](https://github.com/Heliopsy/scrim/issues/97)) ([11e8838](https://github.com/Heliopsy/scrim/commit/11e88380df12f1e2b827779e22528399fbd6c493))
* **interception:** reattach eBPF programs when scrim is upgraded ([#101](https://github.com/Heliopsy/scrim/issues/101)) ([965921d](https://github.com/Heliopsy/scrim/commit/965921d19ec81dd0794543470dda50a818292f5c))
* **interception:** scrim install --ebpf attaches at boot and uninstall detaches ([#93](https://github.com/Heliopsy/scrim/issues/93)) ([73a401f](https://github.com/Heliopsy/scrim/commit/73a401f6fc3b4f17e8b498f1dee47883b29ceafe))
* **stores:** read Vaultwarden and Infisical labels without values ([#92](https://github.com/Heliopsy/scrim/issues/92)) ([37d9ecc](https://github.com/Heliopsy/scrim/commit/37d9ecc78a9e8510d67fb52372be914fa4b44efc))


### Bug Fixes

* **interception:** take the eBPF port from the installed unit ([#98](https://github.com/Heliopsy/scrim/issues/98)) ([660fa91](https://github.com/Heliopsy/scrim/commit/660fa91b5e58cfc30f04435ca016ca713525fe6d))
* **status:** open PostgreSQL state read-only and never migrate it ([#100](https://github.com/Heliopsy/scrim/issues/100)) ([9141a27](https://github.com/Heliopsy/scrim/commit/9141a270f4a093ec07c64d1f05fa0eb6700f92cf))
* **status:** open SQLite state read-only without the process lock ([#95](https://github.com/Heliopsy/scrim/issues/95)) ([0ad799e](https://github.com/Heliopsy/scrim/commit/0ad799e2b3d74c06be119645b9f2b505137fe34e))
* **stores:** escape OpenBao paths once, read labels without the value ([#91](https://github.com/Heliopsy/scrim/issues/91)) ([6f2a7e0](https://github.com/Heliopsy/scrim/commit/6f2a7e061c2a19564fadc14b59ab51c0148c8c7d))
* **stores:** refuse an Infisical read whose value is hidden ([#96](https://github.com/Heliopsy/scrim/issues/96)) ([346acaf](https://github.com/Heliopsy/scrim/commit/346acaf79cf14916981dc011cd51040551173560))

## [0.4.0](https://github.com/Heliopsy/scrim/compare/v0.3.0...v0.4.0) (2026-11-22)


### Features

* **cli-tools:** credential helpers and secrets in project files ([#76](https://github.com/Heliopsy/scrim/issues/76)) ([b1fe2e3](https://github.com/Heliopsy/scrim/commit/b1fe2e3d3250a3a9074f2711e339a52941b864e0))
* **install:** managed agent settings and agent hooks interception modes ([#68](https://github.com/Heliopsy/scrim/issues/68)) ([e07ddc8](https://github.com/Heliopsy/scrim/commit/e07ddc82fa0da66979f6e1dcfb50c2a3cb3eca70))
* **interception:** eBPF cgroup transparent mode with a privileged loader ([#72](https://github.com/Heliopsy/scrim/issues/72)) ([d6b1784](https://github.com/Heliopsy/scrim/commit/d6b1784a37411086fc92abb0e36f793329344e58))
* **interception:** transparent mode, DNS override and Java trust ([#70](https://github.com/Heliopsy/scrim/issues/70)) ([3dafad6](https://github.com/Heliopsy/scrim/commit/3dafad68c19c8b557ded34c08f2809f0378eaac6))
* **profiles:** tool profiles for command-line tools with placeholder credentials ([#69](https://github.com/Heliopsy/scrim/issues/69)) ([7e91236](https://github.com/Heliopsy/scrim/commit/7e912364e5df25b21dd71324df318a386c5a7f0e))
* **run:** session filesystem view for credential files at fixed home paths ([#75](https://github.com/Heliopsy/scrim/issues/75)) ([5b62ad1](https://github.com/Heliopsy/scrim/commit/5b62ad1b83aea1d2b3d53b2e067c5580382acfe4))
* **state:** Valkey and NATS events, shared rate limits and external audit sinks ([#71](https://github.com/Heliopsy/scrim/issues/71)) ([0e82c5b](https://github.com/Heliopsy/scrim/commit/0e82c5ba0b634b86d217a406e61a08f1065065a9))
* store-native metadata as policy labels ([#84](https://github.com/Heliopsy/scrim/issues/84)) ([6b3c82b](https://github.com/Heliopsy/scrim/commit/6b3c82bb80a424e5da184dd8a1edd6b2352c9e03))
* **stores:** native OpenBao labels for policy rules ([#81](https://github.com/Heliopsy/scrim/issues/81)) ([fd3182d](https://github.com/Heliopsy/scrim/commit/fd3182d0b58398c9be38e1a5f2a83775bb2542bb))
* **stores:** native policy labels for Infisical secrets ([#83](https://github.com/Heliopsy/scrim/issues/83)) ([37a2a05](https://github.com/Heliopsy/scrim/commit/37a2a0519c02d9e1ff355faa0c717401a3867720))
* **stores:** native vaultwarden.* labels for policy rules ([#82](https://github.com/Heliopsy/scrim/issues/82)) ([bf5ae19](https://github.com/Heliopsy/scrim/commit/bf5ae1903fdaef4108779a6c5d20c76265e1cbfa))
* **toolproxy:** re-sign AWS SigV4, shape placeholders, present client certificates upstream ([#73](https://github.com/Heliopsy/scrim/issues/73)) ([f974f4a](https://github.com/Heliopsy/scrim/commit/f974f4a37f0b67d5c7da6bb56e1fdb41ddf5ddb6))


### Bug Fixes

* **helm:** size the scrim container's default requests from the load test ([#86](https://github.com/Heliopsy/scrim/issues/86)) ([8995e25](https://github.com/Heliopsy/scrim/commit/8995e25de6535cf0b19b841d761cdb6d24099ad0))
* **interception:** move the transparent listener off the metrics port ([#88](https://github.com/Heliopsy/scrim/issues/88)) ([60b1c94](https://github.com/Heliopsy/scrim/commit/60b1c94da4defb9433fbdc423c3d7858fd0bcc5f))
* **stores:** no size arithmetic in the label map allocation ([#90](https://github.com/Heliopsy/scrim/issues/90)) ([4573602](https://github.com/Heliopsy/scrim/commit/45736025ee5e95ff4fff5dbde4679ea06974cb43))

## [0.3.0](https://github.com/Heliopsy/scrim/compare/v0.2.0...v0.3.0) (2026-11-21)


### ⚠ BREAKING CHANGES

* **deploy:** kyverno.enabled needs Kyverno 1.17 or later. Upgrade the chart while Kyverno is still on 1.17 to 1.19, then Kyverno to 1.20 (docs/kubernetes.md, Kyverno versions).

### Features

* **deploy:** port the Kyverno policies to policies.kyverno.io/v1 ([#63](https://github.com/Heliopsy/scrim/issues/63)) ([664f9b4](https://github.com/Heliopsy/scrim/commit/664f9b4741dac63b0080c0f02f4454a727e2ace9))


### Bug Fixes

* **ci:** treat an empty 200 from the module proxy as not found ([#65](https://github.com/Heliopsy/scrim/issues/65)) ([69a6393](https://github.com/Heliopsy/scrim/commit/69a6393b46bf4d78eea7f1154a2a0b09346648ce))

## [0.2.0](https://github.com/Heliopsy/scrim/compare/v0.1.0...v0.2.0) (2026-11-20)


### Features

* **deploy:** Helm chart with Kyverno injection, NetworkPolicy and sidecar mode ([#46](https://github.com/Heliopsy/scrim/issues/46)) ([0389df2](https://github.com/Heliopsy/scrim/commit/0389df29e1bc66968f8536f3b53e2581a5968acf))
* **install:** scrim install and uninstall as a user, system or Quadlet service ([#45](https://github.com/Heliopsy/scrim/issues/45)) ([536fe6c](https://github.com/Heliopsy/scrim/commit/536fe6c79d5df37d248eec0adb23efc47a3baed8))
* Kubernetes service account identity, per-agent store identity and shared state across replicas ([#47](https://github.com/Heliopsy/scrim/issues/47)) ([e3a52d6](https://github.com/Heliopsy/scrim/commit/e3a52d647aca732fe5bd71a1ca7dbff93d59dfab))
* **metrics:** Prometheus monitoring behind metrics.enabled ([#44](https://github.com/Heliopsy/scrim/issues/44)) ([d4b5526](https://github.com/Heliopsy/scrim/commit/d4b55268374dbcc0152b1648caaea624e5975bdf))


### Bug Fixes

* CA rotation, git identity and snapshot bugs found running scrim against real tools ([#43](https://github.com/Heliopsy/scrim/issues/43)) ([885f36f](https://github.com/Heliopsy/scrim/commit/885f36fb559dd8586da439d3842637104ac57268))
* fail closed on empty redact targets, service-account tokens and unresolved placeholders ([#51](https://github.com/Heliopsy/scrim/issues/51)) ([2305f34](https://github.com/Heliopsy/scrim/commit/2305f34ccf5b6bee470b4215573182ed5a819b02))

## 0.1.0 (2026-11-20)


### Features

* **agent:** agent identity, local API, MCP server, CLI and entry page ([#12](https://github.com/Heliopsy/scrim/issues/12)) ([a59fd5d](https://github.com/Heliopsy/scrim/commit/a59fd5d1b7074824fab72aa163cd8019532c8798))
* **catalog:** secret catalog with profiles, bulk mapping, store metadata and hot reload ([#11](https://github.com/Heliopsy/scrim/issues/11)) ([dbcff98](https://github.com/Heliopsy/scrim/commit/dbcff98c568e69d43e25b77c7998a907751fb94a))
* **config:** config files, secret references, provenance and hot reload ([#6](https://github.com/Heliopsy/scrim/issues/6)) ([1514a25](https://github.com/Heliopsy/scrim/commit/1514a255e89ca167de109745e5b6f3b600aa1ef1))
* **daemon:** scrim proxy runs control plane, data plane and every socket ([#28](https://github.com/Heliopsy/scrim/issues/28)) ([375e278](https://github.com/Heliopsy/scrim/commit/375e27897ca6f1c7776eab97937ff505fbc38892))
* **dataplane:** decide with scrim-policy, ask the control plane, identify callers ([#32](https://github.com/Heliopsy/scrim/issues/32)) ([6d28dfb](https://github.com/Heliopsy/scrim/commit/6d28dfbd7c5ed20294f3bce9a87c8ba7fd2a52ba))
* **dataplane:** wire redaction core, LLM proxy and tool proxy into the data plane ([#24](https://github.com/Heliopsy/scrim/issues/24)) ([8182698](https://github.com/Heliopsy/scrim/commit/81826984ab858ba21df390432d0de10d09d2426a))
* **gate:** verify data-plane callers, decide asks with their identity, inject toward bound hosts by default ([#35](https://github.com/Heliopsy/scrim/issues/35)) ([d717204](https://github.com/Heliopsy/scrim/commit/d717204137032c896459630e3d143ba24c7e8cad))
* **llm:** fail-closed LLM proxy with Anthropic and OpenAI codecs ([#14](https://github.com/Heliopsy/scrim/issues/14)) ([d7a762f](https://github.com/Heliopsy/scrim/commit/d7a762fdff3f866896c7732d650799fc341612e6))
* **policy:** CEL rules, approvals with signed links, notifiers, JIT grants and break-glass ([#15](https://github.com/Heliopsy/scrim/issues/15)) ([5731f9b](https://github.com/Heliopsy/scrim/commit/5731f9b994a17d7d082fa10c614e50c647d2adc1))
* **policy:** data-plane decision table, restore policy and escaping ([#29](https://github.com/Heliopsy/scrim/issues/29)) ([2c57119](https://github.com/Heliopsy/scrim/commit/2c57119364b0c2cfc8db2363d8f6fd493b309bc0))
* **redact:** redaction core with dual matchers, guard and stream restorer ([#17](https://github.com/Heliopsy/scrim/issues/17)) ([639ba2a](https://github.com/Heliopsy/scrim/commit/639ba2a5f4ac17dc63a8608b91f0f0e0e77955cf))
* repository skeleton, data plane boundary and shared contracts ([#9](https://github.com/Heliopsy/scrim/issues/9)) ([eb59e01](https://github.com/Heliopsy/scrim/commit/eb59e018af31bb17f535cc0fe33f6afe5011e5af))
* **run:** scrim run wrapper for Claude Code, Codex and other agents ([#25](https://github.com/Heliopsy/scrim/issues/25)) ([4e6e550](https://github.com/Heliopsy/scrim/commit/4e6e5501aa817ba0da666b34cf796fbdb397dfbc))
* shared contracts ([#3](https://github.com/Heliopsy/scrim/issues/3)) ([bbb28f2](https://github.com/Heliopsy/scrim/commit/bbb28f243e6f29bfa777aa03de1d503463c33ae1))
* **state:** SQL state backends, transactional audit, observability, status and doctor ([#7](https://github.com/Heliopsy/scrim/issues/7)) ([136b688](https://github.com/Heliopsy/scrim/commit/136b6886c9affb551043d493dc36c778af367d9b))
* **stores:** OpenBao, Infisical, env and file adapters, conformance suite and outage handling ([#10](https://github.com/Heliopsy/scrim/issues/10)) ([b81bc94](https://github.com/Heliopsy/scrim/commit/b81bc948ec43d61fdb35308fd1cd09e3ef6f19b6))
* **stores:** Vaultwarden adapter with client-side decryption ([#5](https://github.com/Heliopsy/scrim/issues/5)) ([2130873](https://github.com/Heliopsy/scrim/commit/21308739c72650fc28dc311ad3f89146146b9fc0))
* **toolproxy:** HTTPS tool proxy with credential injection and response redaction ([#8](https://github.com/Heliopsy/scrim/issues/8)) ([ebfe225](https://github.com/Heliopsy/scrim/commit/ebfe2256216dfef78f58f8093e5d4df7cc1d6528))


### Bug Fixes

* **dataplane:** build on macOS ([#40](https://github.com/Heliopsy/scrim/issues/40)) ([8c88610](https://github.com/Heliopsy/scrim/commit/8c8861093b787862537c94f735ddb60507c72b9a))
* **llm:** ASCII header placeholders, fast WebSocket refusal, ChatGPT hosts ([#36](https://github.com/Heliopsy/scrim/issues/36)) ([2eb778a](https://github.com/Heliopsy/scrim/commit/2eb778a4ad6fb4c05b4146e762bb451117cd9fd7))
* **llm:** redact and guard request headers, path and query ([#33](https://github.com/Heliopsy/scrim/issues/33)) ([c66d5d1](https://github.com/Heliopsy/scrim/commit/c66d5d1dd5a08188d8c2de6de72e1e4f26d5da49))
* README table lint and just recipe groups CI cannot parse ([#22](https://github.com/Heliopsy/scrim/issues/22)) ([77d80b4](https://github.com/Heliopsy/scrim/commit/77d80b431a6f23f9ced2347ec22ce2a3e8af0aaf))
* **redact:** guard decodes the transforms agents' tools apply ([#37](https://github.com/Heliopsy/scrim/issues/37)) ([6f2f86f](https://github.com/Heliopsy/scrim/commit/6f2f86ff45d724bea98981062eae1a0e0d0fbf43))
* **redact:** guard fragments guess no token prefix ([#38](https://github.com/Heliopsy/scrim/issues/38)) ([54dc805](https://github.com/Heliopsy/scrim/commit/54dc80574fd7698a3ba6ed6be8e24cc4e5b018ab))
* **redact:** match values in JSON nested in JSON strings ([#30](https://github.com/Heliopsy/scrim/issues/30)) ([c22d32b](https://github.com/Heliopsy/scrim/commit/c22d32b01fa7f1985b9bf102c346a29d1d43c9df))


### Performance Improvements

* **redact:** single-decode guard, strided hash-window probes, parallel protect ([#31](https://github.com/Heliopsy/scrim/issues/31)) ([4b1a156](https://github.com/Heliopsy/scrim/commit/4b1a156f06b6f47aab0c543754ecf2ccdd54a0e8))
