// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package execbroker

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// openNoFollow opens path for reading without following a final link and
// without blocking on a pipe or device.
func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // a configured program path
}

// trustedPath checks that only root or scrim's own user can change what
// path names: the file and every directory above it are owned by one of
// them, and none is writable by others or by a group other than root's or
// scrim's own (a user-private group under umask 002), except a directory
// with the sticky bit (/tmp), where only an entry's owner can rename or
// remove it. A link on the way is checked as an entry; what it points to
// is checked by calling this on the resolved path as well.
func trustedPath(path string) error {
	euid, egid := uint32(os.Geteuid()), uint32(os.Getegid()) //nolint:gosec // IDs are non-negative
	p := "/"
	parts := strings.Split(strings.TrimPrefix(filepath.Clean(path), "/"), "/")
	for i := -1; i < len(parts); i++ {
		if i >= 0 {
			p = filepath.Join(p, parts[i])
		}
		st, err := os.Lstat(p)
		if err != nil {
			return fmt.Errorf("%s cannot be checked", p)
		}
		sys, ok := st.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("%s cannot be checked", p)
		}
		if sys.Uid != 0 && sys.Uid != euid {
			return fmt.Errorf("%s is owned by user %d, not root or scrim's user", p, sys.Uid)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			continue
		}
		writable := st.Mode().Perm()&0o002 != 0 || st.Mode().Perm()&0o020 != 0 && sys.Gid != 0 && sys.Gid != egid
		sticky := st.IsDir() && st.Mode()&os.ModeSticky != 0 && i < len(parts)-1
		if writable && !sticky {
			return fmt.Errorf("%s is writable by other users", p)
		}
	}
	return nil
}
