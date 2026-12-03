// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows

package install

import (
	"io/fs"
	"syscall"
)

// ownerUID is the uid that owns fi.
func ownerUID(fi fs.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}
