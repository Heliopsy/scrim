## Why

A `scrim run` session failed to start because the namespace view planned to hide a `.env` that the
home walk found in another project, and another process deleted that directory before the view was
mounted. The mount failed with "no such file or directory" and the whole session was refused. Build
tools, worktrees and temporary directories come and go all the time; a path that no longer exists
has nothing left to hide.

## What Changes

- When the helper mounts the view, an entry whose target no longer exists (the mount fails with
  ENOENT or ENOTDIR and the target is gone) is skipped and logged at debug level. Any other mount
  failure, or a missing source over a target that still exists, still refuses the start.
- The keeper does the same when it covers a path again: a target that disappears before or while it
  is mounted is skipped, and the agent keeps running. A target created again later is a changed
  covered path, which the keeper covers.

## Impact

- Code: `internal/fsview` (helper, keeper, `Launch.Skipped`), `internal/run`.
- Specs: credential-injection.
