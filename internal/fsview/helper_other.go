// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package fsview

import (
	"context"
	"errors"
	"net"
	"os/exec"
	"runtime"
)

// HelperName and ProbeName exist on Linux only; see helper_linux.go.
const (
	HelperName = "scrim-fsview"
	ProbeName  = "scrim-fsview-probe"
	KeeperName = "scrim-fsview-keeper"
)

// Main does nothing: there is no namespace helper on this platform.
func Main() {}

// Probe reports that this platform has no mount namespaces, and on macOS
// whether the Seatbelt view works.
func Probe(ctx context.Context, _ string) Availability {
	a := Availability{Reason: runtime.GOOS + " has no user or mount namespaces"}
	if runtime.GOOS == "darwin" {
		var why string
		if a.Seatbelt, why = probeSeatbelt(ctx); !a.Seatbelt {
			a.Reason += ", and " + why
		}
	}
	return a
}

// ProbeNetwork reports that this platform has no network namespaces.
func ProbeNetwork(context.Context, string) Availability {
	return Availability{Reason: runtime.GOOS + " has no unprivileged network namespaces"}
}

// ProbeScrimNetwork reports that there is no network namespace here.
func ProbeScrimNetwork(ctx context.Context, exe string) Availability { return ProbeNetwork(ctx, exe) }

// Launch is not used on this platform.
type Launch struct{}

// Wrap always fails: the namespace view exists on Linux only.
func Wrap(*exec.Cmd, string, *Plan, *Network) (*Launch, error) {
	return nil, errors.New("the namespace filesystem view and network namespace need Linux")
}

// WrapReadOnly always fails: read-only directories need a Linux mount
// namespace.
func WrapReadOnly(*exec.Cmd, string, []DirRef, *DirRef) (*Launch, error) {
	return nil, errors.New("read-only directories need a Linux mount namespace")
}

// Listeners is never reached.
func (*Launch) Listeners() []Listener { return nil }

// Started is never reached.
func (*Launch) Started() error { return nil }

// Ensure is never reached.
func (*Launch) Ensure([]Entry) error { return errors.New("the namespace filesystem view needs Linux") }

// Close does nothing.
func (*Launch) Close() {}

// Dial is never reached.
func (*Launch) Dial(string) (net.Conn, error) {
	return nil, errors.New("the session network needs Linux")
}

// EnvIDMapSocket exists for the session network on Linux only.
const EnvIDMapSocket = "SCRIM_IDMAP_SOCKET"

// SubordinateRanges reports none: there are no user namespaces here.
func SubordinateRanges(string, int, int) (uids, gids []IDRange) { return nil, nil }

// Mapped reports false: there are no user namespaces here.
func Mapped(string, []IDRange) bool { return false }
