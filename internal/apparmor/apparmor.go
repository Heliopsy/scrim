// SPDX-License-Identifier: AGPL-3.0-only

// Package apparmor handles Ubuntu's AppArmor restriction of unprivileged
// user namespaces (kernel.apparmor_restrict_unprivileged_userns=1, the
// default from Ubuntu 23.10 on) for scrim run's namespace view: it writes
// the profile that lets one scrim binary create user namespaces, and works
// out whether the restriction is why the view fails on this host.
//
// Profile paths are Linux paths and use slash semantics (package path)
// whatever the build's OS; only the files under Host.Root are host paths.
//
// The profile follows Ubuntu's own exceptions for such programs (ch-run,
// linux-sandbox): flags=(unconfined) with the userns rule, attached by the
// binary's path. scrim run creates the namespace itself, in the clone that
// starts its helper, and the helper is the same binary executed again, so
// the profile of the scrim binary covers both.
package apparmor

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// Paths on the host; Host.Root prefixes them in tests.
const (
	// Dir holds the profiles apparmor.service loads at boot.
	Dir = "/etc/apparmor.d"
	// RestrictSysctl is the restriction's switch; it exists only on
	// kernels that have it.
	RestrictSysctl = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
	// profilePrefix starts the name and file name of scrim's profiles.
	profilePrefix = "scrim-"
	// marker starts the comment that names the binary a profile is for.
	marker = "# scrim binary: "
)

// Name is the profile name for the scrim binary at path: scrim- and the
// first 12 hex digits of the path's SHA-256, one profile per path.
func Name(bin string) string {
	s := sha256.Sum256([]byte(bin))
	return profilePrefix + hex.EncodeToString(s[:6])
}

// File is where the profile for path lives.
func File(bin string) string { return path.Join(Dir, Name(bin)) }

// CheckPath refuses a path the profile cannot name literally: relative,
// or with AppArmor's glob, variable or quoting characters, or control
// characters.
func CheckPath(bin string) error {
	if !path.IsAbs(bin) || path.Clean(bin) != bin {
		return fmt.Errorf("apparmor: %q is not a clean absolute path", bin)
	}
	for _, r := range bin {
		if r < 0x20 || r == 0x7f || strings.ContainsRune(`*?[]{}^"\#`, r) {
			return fmt.Errorf("apparmor: the path %q has %q, which an AppArmor profile cannot name literally; move the scrim binary to a plain path such as /usr/local/bin/scrim", bin, r)
		}
	}
	return nil
}

// Profile is the profile that lets the scrim binary at path create user
// namespaces and confines nothing else.
func Profile(bin string) ([]byte, error) {
	if err := CheckPath(bin); err != nil {
		return nil, err
	}
	name := Name(bin)
	var b bytes.Buffer
	fmt.Fprintf(&b, `# AppArmor profile written by scrim install. kernel.apparmor_restrict_unprivileged_userns=1
# denies unprivileged user namespaces to programs without a profile that allows them; scrim run needs
# one for its filesystem view (docs/run.md, "Namespace view"). Like Ubuntu's own profiles of this
# kind it allows everything, for this one path only. Remove it with scrim uninstall.
%s%s

abi <abi/4.0>,
include <tunables/global>

profile %s "%s" flags=(unconfined) {
  userns,

  # Site-specific additions and overrides. See local/README for details.
  include if exists <local/%s>
}
`, marker, bin, name, bin, name)
	return b.Bytes(), nil
}

// profilePath reads the binary path a scrim profile names.
func profilePath(content []byte) (string, bool) {
	sc := bufio.NewScanner(bytes.NewReader(content))
	for sc.Scan() {
		if p, ok := strings.CutPrefix(sc.Text(), marker); ok && p != "" {
			return p, true
		}
	}
	return "", false
}

// Installed is a scrim profile found in Dir.
type Installed struct {
	// File is the profile file; Path the binary it is for.
	File, Path string
}

// Host reads the AppArmor state of this machine.
type Host struct {
	// Root prefixes the paths; empty is the real root.
	Root string
	// Label reads the AppArmor label of this process; nil reads
	// /proc/self/attr.
	Label func() string
}

func (h Host) path(p string) string {
	if h.Root == "" {
		return p
	}
	return filepath.Join(h.Root, p)
}

// Restricts reports whether the kernel has the restriction (known) and
// whether it is on.
func (h Host) Restricts() (on, known bool) {
	b, err := os.ReadFile(h.path(RestrictSysctl))
	if err != nil {
		return false, false
	}
	return strings.TrimSpace(string(b)) == "1", true
}

// Profiles lists scrim's profiles in Dir.
func (h Host) Profiles() []Installed {
	files, _ := filepath.Glob(filepath.Join(h.path(Dir), profilePrefix+"*"))
	sort.Strings(files)
	var out []Installed
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- scrim's own profile files
		if err != nil {
			continue
		}
		if p, ok := profilePath(b); ok {
			out = append(out, Installed{File: path.Join(Dir, filepath.Base(f)), Path: p})
		}
	}
	return out
}

// label is this process's AppArmor label without its mode: "unconfined",
// or a profile name. Empty when AppArmor is not in use.
func (h Host) label() string {
	if h.Label != nil {
		return h.Label()
	}
	for _, p := range []string{"/proc/self/attr/apparmor/current", "/proc/self/attr/current"} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		s := strings.TrimSpace(strings.TrimRight(string(b), "\x00"))
		if i := strings.LastIndex(s, " ("); i > 0 && strings.HasSuffix(s, ")") {
			s = s[:i]
		}
		return s
	}
	return ""
}

// Diagnosis is why AppArmor stops the namespace view, and the one-time fix.
type Diagnosis struct {
	Cause, Fix string
}

// ErrNotAppArmor is returned by Diagnose when the restriction is not what
// stops the namespace view.
var ErrNotAppArmor = errors.New("the AppArmor user namespace restriction is not the cause")

// Diagnose works out whether the AppArmor restriction is why the scrim
// binary at exe, running as this process, could not create its user
// namespace: the restriction is on and no profile that allows it applies.
// Call it only after a permission failure.
func (h Host) Diagnose(exe string) (Diagnosis, error) {
	on, _ := h.Restricts()
	if !on {
		return Diagnosis{}, ErrNotAppArmor
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	const restricted = "AppArmor restricts unprivileged user namespaces (kernel.apparmor_restrict_unprivileged_userns=1)"
	blunt := "; the blunt alternative turns the restriction off for every program: sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0"
	install := "sudo " + shellQuote(exe) + " install --apparmor (a profile that allows user namespaces for this binary only)"
	label := h.label()
	switch {
	case label == Name(exe):
		// scrim's own profile is in force and allows userns: something
		// else failed.
		return Diagnosis{}, ErrNotAppArmor
	case label != "" && label != "unconfined":
		return Diagnosis{
			Cause: restricted + ", and scrim runs under the AppArmor profile " + label + ", which does not allow them",
			Fix:   "add a userns, rule to the profile " + label + " and reload it with apparmor_parser -r, or run scrim outside that profile",
		}, nil
	}
	var others []string
	for _, p := range h.Profiles() {
		if p.Path == exe {
			return Diagnosis{
				Cause: restricted + ", and scrim's profile for " + exe + " (" + p.File + ") is not loaded",
				Fix:   "sudo apparmor_parser -r " + p.File + blunt,
			}, nil
		}
		others = append(others, p.Path)
	}
	cause := restricted + ", and no AppArmor profile allows them for " + exe
	if len(others) > 0 {
		cause += "; scrim's profiles cover " + strings.Join(others, ", ") + " (a moved binary needs its own)"
	}
	return Diagnosis{Cause: cause, Fix: install + blunt}, nil
}

// shellQuote quotes s for a POSIX shell when it needs it.
func shellQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-+=:") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
