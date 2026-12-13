## 1. Specification

- [x] 1.1 proposal.md and the credential-injection delta

## 2. Project scan

- [x] 2.1 `.envrc` matched; direnv commands skipped, `NAME=VALUE` words read, unclosed quote unparsed; tests
- [x] 2.2 symbolic links to files inside the project scanned under the link's name; tests

## 3. Filesystem view

- [x] 3.1 `.worktrees` walked; matching symbolic links hidden by their target, in the walk and the ancestor check; tests
- [x] 3.2 the working directory's repository and worktrees walked first with their own bounds; tests
- [x] 3.3 hidden entries of files git tracks unchanged dropped and listed (`Plan.Tracked`); tests

## 4. scrim run

- [x] 4.1 the overlay leaves files git tracks unchanged; warning; tests with git in a namespace session
- [x] 4.2 warning for files shown because git tracks them

## 5. Verification

- [x] 5.1 unit tests: projectscan, fsview, run (overlay on and off)
- [x] 5.2 end-to-end `scrim run` session in a repository tracking `.envrc`, a compose file, a linked `.env` and a worktree `.env`
- [x] 5.3 docs: run.md, upgrading.md
