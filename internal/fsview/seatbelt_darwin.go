// SPDX-License-Identifier: AGPL-3.0-only

package fsview

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// probeSeatbelt reports whether sandbox-exec is present and can apply a
// profile here. It fails inside another Seatbelt sandbox, which may not
// apply a second one (scrim run started from an agent's own sandbox).
func probeSeatbelt(ctx context.Context) (bool, string) {
	return checkSeatbelt(ctx, "(version 1)\n(allow default)\n")
}

// CheckSeatbeltProfile applies profile to /usr/bin/true, so a profile
// sandbox-exec refuses stops scrim run before the agent starts instead of
// looking like the agent's own failure.
func CheckSeatbeltProfile(ctx context.Context, profile string) error {
	if ok, why := checkSeatbelt(ctx, profile); !ok {
		return fmt.Errorf("sandbox-exec refused the generated profile: %s", why)
	}
	return nil
}

func checkSeatbelt(ctx context.Context, profile string) (bool, string) {
	if _, err := os.Stat(SandboxExec); err != nil {
		return false, SandboxExec + " is missing (" + err.Error() + ")"
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	f, err := os.CreateTemp("", "scrim-seatbelt-*.sb")
	if err != nil {
		return false, err.Error()
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if _, err := f.WriteString(profile); err != nil {
		_ = f.Close()
		return false, err.Error()
	}
	if err := f.Close(); err != nil {
		return false, err.Error()
	}
	out, err := exec.CommandContext(ctx, SandboxExec, "-f", f.Name(), "/usr/bin/true").CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return false, "sandbox-exec does not work here: " + msg
	}
	return true, ""
}
