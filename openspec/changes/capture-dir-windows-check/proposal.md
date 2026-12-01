## Why

On Windows the data plane created the capture files without checking the capture directory. The
control plane refuses a `proxy.capture.dir` other accounts can reach, but the data plane can also
run on its own, and the directory can change between the two checks. On Unix the data plane
checks the mode again before it writes; Windows had no equivalent (docs/limitations.md).

## What Changes

- The data plane checks the capture directory on Windows with the control plane's rule
  (`internal/fsperm`): the owner is the current user, SYSTEM or Administrators, and the DACL grants
  no other account anything. Inherit-only ACEs are skipped, deny ACEs only take access away, OWNER
  RIGHTS counts as the owner, and any other kind of ACE counts as a grant to others.
- It also refuses a capture directory that is a symbolic link, junction or other reparse point,
  and reads the owner and DACL from the directory entry itself, not from a link's target.
- `windows-sys` becomes a direct, Windows-only dependency of `scrim-llm`.
- docs/limitations.md keeps only what the check does not cover (inherit-only ACEs).

## Impact

- `dataplane/crates/scrim-llm/src/capture_windows.rs` (new), `capture.rs` (two error variants),
  `Cargo.toml`, `Cargo.lock`.
- A Windows capture directory that other accounts can reach, or that is a junction, now stops the
  data plane from starting with an error naming the directory and what is wrong.
- No change on Unix, no configuration or API change.
