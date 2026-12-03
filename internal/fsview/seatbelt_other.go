// SPDX-License-Identifier: AGPL-3.0-only

//go:build !darwin

package fsview

import (
	"context"
	"errors"
)

// CheckSeatbeltProfile always fails: Seatbelt exists on macOS only.
func CheckSeatbeltProfile(context.Context, string) error {
	return errors.New("sandbox-exec (Seatbelt) exists on macOS only")
}
