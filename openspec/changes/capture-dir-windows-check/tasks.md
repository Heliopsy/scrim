# Tasks

## 1. Data plane

- [x] 1.1 Windows capture directory check matching `internal/fsperm/fsperm_windows.go` (owner, DACL); verify: `capture_windows::tests` on the Windows CI job (`accepts_a_private_directory`, `refuses_a_directory_others_can_read`, `deny_and_owner_rights_aces_are_not_grants`, `refuses_a_directory_owned_by_another_account`)
- [x] 1.2 Refuse a reparse point; verify: `refuses_a_junction`
- [x] 1.3 Type-check for `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc`

## 2. Docs

- [x] 2.1 docs/limitations.md: shrink the entry to the inherit-only ACE gap
- [x] 2.2 docs/running.md: the Windows check in "Capture mode"
