// SPDX-License-Identifier: AGPL-3.0-only

package ca

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"

	"github.com/heliopsy/scrim/internal/fsperm"
)

// lockOffsetHigh places the locked byte far past the end of the lock file.
// Windows byte-range locks are mandatory; locking a byte nobody reads keeps
// them advisory in effect.
const lockOffsetHigh = 0x7fffffff

// lockDir takes the CA directory's lock with LockFileEx, shared for readers
// and exclusive for writers, as flock does on Unix: `scrim ca rotate` and a
// running daemon never write at the same time, and no reader has state.json
// open while a writer replaces it (Windows refuses to rename over a file
// another handle has open). LockFileEx waits until the lock is granted.
func lockDir(dir string, exclusive bool) (unlock func(), err error) {
	p := filepath.Join(dir, lockFile)
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 -- path inside the CA directory
	if err != nil {
		return nil, fmt.Errorf("ca: lock %s: %w", p, err)
	}
	var flags uint32
	if exclusive {
		flags = windows.LOCKFILE_EXCLUSIVE_LOCK
	}
	ol := windows.Overlapped{OffsetHigh: lockOffsetHigh}
	if err := windows.LockFileEx(windows.Handle(f.Fd()), flags, 0, 1, 0, &ol); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("ca: lock %s: %w", p, err)
	}
	return func() {
		ol := windows.Overlapped{OffsetHigh: lockOffsetHigh}
		_ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &ol)
		_ = f.Close()
	}, nil
}

// checkOwner refuses a file or directory owned by another account (the
// owner SID).
func checkOwner(path string, fi fs.FileInfo) error { return fsperm.Owned(path, fi) }

// renameRetryFor bounds how long rename keeps retrying a destination that
// another handle has open.
const renameRetryFor = 5 * time.Second

// rename replaces newpath with oldpath. MoveFileEx fails with
// ERROR_ACCESS_DENIED or ERROR_SHARING_VIOLATION while any handle without
// FILE_SHARE_DELETE has newpath open, which is how Go's os.Open opens files:
// a runtime reading a CA bundle file, a virus scanner or the search indexer.
// Those handles are short-lived, so the rename is retried with backoff for
// up to renameRetryFor before the error is returned.
func rename(oldpath, newpath string) error {
	deadline := time.Now().Add(renameRetryFor)
	wait := 5 * time.Millisecond
	for {
		err := os.Rename(oldpath, newpath)
		if err == nil || !renameBusy(err) || time.Now().After(deadline) {
			return err
		}
		time.Sleep(wait)
		wait = min(2*wait, 250*time.Millisecond)
	}
}

func renameBusy(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) ||
		errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
		errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}
