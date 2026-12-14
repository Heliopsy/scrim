// SPDX-License-Identifier: AGPL-3.0-only

//go:build !unix && !windows

package ca

import (
	"io/fs"
	"os"

	"github.com/heliopsy/scrim/internal/fsperm"
)

// lockDir is a no-op where neither flock nor LockFileEx is available.
func lockDir(string, bool) (func(), error) { return func() {}, nil }

// checkOwner refuses a file or directory owned by another account.
func checkOwner(path string, fi fs.FileInfo) error { return fsperm.Owned(path, fi) }

// rename replaces newpath with oldpath.
func rename(oldpath, newpath string) error { return os.Rename(oldpath, newpath) }
