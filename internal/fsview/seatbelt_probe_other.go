// SPDX-License-Identifier: AGPL-3.0-only

//go:build !darwin && !linux

package fsview

import (
	"context"
	"runtime"
)

// probeSeatbelt reports that Seatbelt exists on macOS only.
func probeSeatbelt(context.Context) (bool, string) {
	return false, "sandbox-exec (Seatbelt) exists on macOS only, not " + runtime.GOOS
}
