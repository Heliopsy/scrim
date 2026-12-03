// SPDX-License-Identifier: AGPL-3.0-only

package install

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/heliopsy/scrim/internal/apparmor"
)

const (
	// ModeAppArmor writes and loads the AppArmor profile that lets the
	// running scrim binary create user namespaces where Ubuntu's AppArmor
	// policy restricts them (`scrim install --apparmor`).
	ModeAppArmor Mode = "apparmor"
	// AppArmorManifest is the manifest of ModeAppArmor.
	AppArmorManifest = "/etc/scrim/apparmor.json"
	// KindAppArmor is a profile loaded into the kernel with apparmor_parser
	// -r; reverted with apparmor_parser -R while its file is still there.
	KindAppArmor = "apparmor-profile"
	// apparmorLoaded lists the loaded profiles.
	apparmorLoaded = "/sys/kernel/security/apparmor/profiles"
)

// installAppArmor is `scrim install --apparmor`: the profile for the
// running binary's path.
func (in *Installer) installAppArmor(ctx context.Context) error {
	if in.Executable == "" {
		return errors.New("install: the running scrim binary is unknown")
	}
	bin, err := filepath.EvalSymlinks(in.Executable)
	if err != nil {
		return fmt.Errorf("install: %w", err)
	}
	if _, known := (apparmor.Host{Root: in.Root}).Restricts(); !known {
		return fmt.Errorf("install: this kernel has no AppArmor restriction of user namespaces (%s is missing), so scrim needs no profile here", apparmor.RestrictSysctl)
	}
	if why := in.noAppArmorTools(); why != "" {
		return fmt.Errorf("install: %s: install the apparmor package first", why)
	}
	if err := in.ensureDir(filepath.Dir(in.mpath), 0o755); err != nil {
		return err
	}
	if err := in.appArmorProfile(ctx, bin); err != nil {
		return err
	}
	if who := in.writableBy(bin); who != "" {
		in.printf("  note: %s, so whoever can replace the binary there can create user namespaces with a program of their own.\n"+
			"  A root-owned copy keeps the exception to scrim: sudo install -m 0755 %s /usr/local/bin/scrim, then\n"+
			"  sudo /usr/local/bin/scrim install --apparmor, and run that one.\n", who, bin)
	}
	return nil
}

// appArmorProfile writes the profile for the scrim binary at bin and loads
// it. On a kernel without the restriction it does nothing: the profile's
// userns rule needs AppArmor 4, which such hosts may not have.
func (in *Installer) appArmorProfile(ctx context.Context, bin string) error {
	if _, known := (apparmor.Host{Root: in.Root}).Restricts(); !known {
		in.printf("  this kernel does not restrict user namespaces with AppArmor; no profile for %s\n", bin)
		return nil
	}
	if why := in.noAppArmorTools(); why != "" {
		in.printf("  AppArmor restricts user namespaces here, but %s; no profile for %s (install the apparmor package, then run scrim install --apparmor)\n", why, bin)
		return nil
	}
	content, err := apparmor.Profile(bin)
	if err != nil {
		return fmt.Errorf("install: %w", err)
	}
	file := in.path(apparmor.File(bin))
	fe := Entry{Kind: KindFile, Target: file, SHA256: sum(content)}
	if !in.recorded(fe) && exists(file) {
		if cur, err := fileSum(file); err == nil && cur == fe.SHA256 {
			in.printf("  %s already lets %s create user namespaces (written by another scrim install); kept as is\n", file, bin)
			return nil
		}
	}
	changed, err := in.file(fileSpec{path: file, content: content, mode: 0o644,
		what: "AppArmor profile: " + bin + " may create user namespaces, for scrim run's filesystem view"})
	if err != nil {
		return err
	}
	le := Entry{Kind: KindAppArmor, Target: file}
	if !changed && in.recorded(le) && in.appArmorLoaded(apparmor.Name(bin)) {
		return nil
	}
	return in.change("load it into the kernel (apparmor_parser -r "+file+")", le, func() error {
		return in.run(ctx, "apparmor_parser", "-r", file)
	})
}

// noAppArmorTools says what of AppArmor's userspace is missing: the profile
// directory or apparmor_parser. Empty when both are there.
func (in *Installer) noAppArmorTools() string {
	if !exists(in.path(apparmor.Dir)) {
		return apparmor.Dir + " does not exist"
	}
	if _, err := in.Runner.LookPath("apparmor_parser"); err != nil {
		return "apparmor_parser is not installed"
	}
	return ""
}

// appArmorLoaded reports whether the kernel has the profile name loaded.
func (in *Installer) appArmorLoaded(name string) bool {
	f, err := os.Open(in.path(apparmorLoaded))
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if n, _, _ := strings.Cut(sc.Text(), " ("); n == name {
			return true
		}
	}
	return false
}

// revertAppArmor unloads a profile while its file is still there.
func (in *Installer) revertAppArmor(ctx context.Context, e Entry) result {
	manual := "apparmor_parser -R " + e.Target
	if !in.appArmorLoaded(filepath.Base(e.Target)) {
		return ok()
	}
	if !exists(e.Target) {
		return fail(fmt.Errorf("%s is gone, so the loaded profile cannot be named", e.Target), "reboot, or write the profile back and run "+manual)
	}
	return resultOf(in.run(ctx, "apparmor_parser", "-R", e.Target), manual)
}

// writableBy says who other than root can replace the binary at bin: the
// owner of the file or of a directory on its path, or anyone in a group or
// everyone when one is writable to them. Empty when only root can.
func (in *Installer) writableBy(bin string) string {
	for p := bin; ; p = filepath.Dir(p) {
		fi, err := os.Stat(p)
		if err == nil {
			if uid, ok := ownerUID(fi); ok && uid != 0 {
				return fmt.Sprintf("%s is owned by uid %d", p, uid)
			}
			if fi.Mode().Perm()&0o022 != 0 && fi.Mode()&os.ModeSticky == 0 {
				return fmt.Sprintf("%s is writable by its group or everyone (mode %04o)", p, fi.Mode().Perm())
			}
		}
		if filepath.Dir(p) == p {
			return ""
		}
	}
}
