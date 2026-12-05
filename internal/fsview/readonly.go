// SPDX-License-Identifier: AGPL-3.0-only

package fsview

// DirRef is a directory as the caller resolved it: its path and the device
// and inode it found there. The helper refuses to go on when the path names
// another directory by the time it acts on it, so a directory swapped for a
// link after the caller checked it is not the one made read-only or
// entered.
type DirRef struct {
	Path string `json:"path"`
	Dev  uint64 `json:"dev"`
	Ino  uint64 `json:"ino"`
}
