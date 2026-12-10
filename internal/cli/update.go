// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"

	"github.com/spf13/cobra"

	"github.com/heliopsy/scrim/internal/install"
	"github.com/heliopsy/scrim/internal/selfupdate"
	"github.com/heliopsy/scrim/internal/version"
)

// Injection points for tests: where releases come from, and what the
// toolchain recorded about this binary.
var (
	updateClient    = func() selfupdate.Client { return selfupdate.Client{} }
	updateBuildInfo = debug.ReadBuildInfo
)

// Update replaces this binary with a signed release (specs/deployment
// "Self-update from a signed release").
func (Commands) Update(e *Env) *cobra.Command {
	var check bool
	var want string
	c := &cobra.Command{
		Use:   "update [--check] [--version vX.Y.Z]",
		Short: "Replace this binary with the newest signed release, or a named one",
		Long: "Downloads the release archive for this platform with checksums.txt and its Sigstore bundle, verifies the " +
			"keyless cosign signature over checksums.txt (issued to the release workflow of Heliopsy/scrim through " +
			"GitHub Actions' OIDC issuer, checked against the Sigstore public-good trust root fetched through TUF), " +
			"checks the archive's sha256 against it, and writes the new binary beside this one and renames it over " +
			"it. Any failure stops it before anything is written.\n\n" +
			"Refused before downloading: a directory this user cannot write, a binary installed with go install, and a " +
			"binary under a package manager's prefix (nix store, Homebrew Cellar, snap, flatpak, /usr/bin); the " +
			"refusal names the command to use instead.\n\n" +
			"Afterwards a user service of `scrim install --user` that runs this binary is restarted (systemctl --user " +
			"try-restart); for the system service the command prints what to run as root, and for a Quadlet container " +
			"the install command that moves it to this release's image. Running `scrim run` sessions and a `scrim " +
			"proxy` started by hand keep the old version until they are restarted.\n\n" +
			"See docs/install.md.",
		Example: "  scrim update\n  scrim update --check\n  scrim update --version v2.1.0",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runUpdate(cmd, e, check, want)
		},
	}
	c.Flags().BoolVar(&check, "check", false, "only report whether a newer release exists; write nothing")
	c.Flags().StringVar(&want, "version", "", "install this release instead of the newest, older ones included (vX.Y.Z)")
	return c
}

func runUpdate(cmd *cobra.Command, e *Env, check bool, want string) error {
	out := cmd.OutOrStdout()
	ctx := cmd.Context()
	client := updateClient()

	exe, err := installExecutable()
	if err != nil {
		return fmt.Errorf("update: finding this binary: %w", err)
	}
	// The file itself: a symbolic link on PATH stays a link to the new
	// binary.
	target := exe
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		target = r
	}

	// The release first: --check answers for any binary, including one this
	// command would not replace.
	var tag string
	if want != "" {
		if tag, err = selfupdate.NormalizeTag(want); err != nil {
			return fmt.Errorf("update: --version: %w", err)
		}
	} else if tag, err = client.Latest(ctx); err != nil {
		return fmt.Errorf("update: looking up the newest release: %w", err)
	}
	current := version.Version
	newer := selfupdate.Newer(current, tag)
	if check {
		switch {
		case newer:
			_, err = fmt.Fprintf(out, "scrim %s is available; this is %s. Install it with: scrim update\n", strings.TrimPrefix(tag, "v"), current)
		case want != "":
			_, err = fmt.Fprintf(out, "scrim %s is published; this is %s\n", strings.TrimPrefix(tag, "v"), current)
		default:
			_, err = fmt.Fprintf(out, "scrim %s is the newest release\n", current)
		}
		return err
	}
	if want == "" && !newer {
		_, err = fmt.Fprintf(out, "scrim %s is already the newest release\n", current)
		return err
	}

	if err := refuseUnlessOurs(target); err != nil {
		return err
	}
	if err := selfupdate.Writable(target); err != nil {
		return fmt.Errorf("update: %w; run it as the user who owns the binary, or reinstall it as in docs/install.md", err)
	}

	_, _ = fmt.Fprintf(out, "downloading scrim %s for this platform and verifying its signature\n", strings.TrimPrefix(tag, "v"))
	binary, err := client.Fetch(ctx, tag)
	if err != nil {
		return fmt.Errorf("update: %w", err)
	}
	oldSum, err := sumFile(target)
	if err != nil {
		return fmt.Errorf("update: %w", err)
	}
	if err := selfupdate.Replace(target, binary); err != nil {
		return fmt.Errorf("update: %w", err)
	}
	s := sha256.Sum256(binary)
	newSum := hex.EncodeToString(s[:])
	_, _ = fmt.Fprintf(out, "updated %s: scrim %s -> %s (signature and checksum verified)\n", target, current, strings.TrimPrefix(tag, "v"))
	if installGOOS == "windows" {
		_, _ = fmt.Fprintf(out, "the previous binary is at %s.old; delete it once no scrim from it is running\n", target)
	}
	if installGOOS == "linux" {
		afterUpdate(cmd, e, out, target, oldSum, newSum, tag)
	}
	_, err = fmt.Fprintln(out, "Running `scrim run` sessions and any `scrim proxy` started by hand keep the old version until they are restarted.")
	return err
}

// refuseUnlessOurs stops `scrim update` overwriting a binary another tool
// owns, naming the command that upgrades it.
func refuseUnlessOurs(target string) error {
	modVer, rev := "", ""
	if info, ok := updateBuildInfo(); ok {
		modVer = info.Main.Version
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" {
				rev = s.Value
			}
		}
	}
	switch selfupdate.Detect(target, modVer, rev) {
	case selfupdate.MethodGoInstall:
		return fmt.Errorf("update: this scrim was installed with go install, which owns it; upgrade it with: go install %s@latest", selfupdate.GoModule)
	case selfupdate.MethodManaged:
		return fmt.Errorf("update: %s belongs to a package manager (%s); upgrade it with that package manager", target, packageManager(target))
	}
	return nil
}

// packageManager names the tool that owns a managed path, as an upgrade
// command where there is one.
func packageManager(p string) string {
	s := filepath.ToSlash(p)
	switch {
	case strings.HasPrefix(s, "/nix/store/"):
		return "nix: nix profile upgrade, or your NixOS or home-manager configuration"
	case strings.Contains(s, "/Cellar/"):
		return "Homebrew: brew upgrade scrim"
	case strings.HasPrefix(s, "/snap/"):
		return "snap: sudo snap refresh scrim"
	case strings.Contains(s, "flatpak/"):
		return "flatpak: flatpak update"
	}
	return "your distribution's package manager"
}

// afterUpdate brings the services `scrim install` set up onto the new
// binary, or says how. Nothing here fails the update: the binary is already
// replaced.
func afterUpdate(cmd *cobra.Command, e *Env, out io.Writer, target, oldSum, newSum, tag string) {
	root := installEUID() == 0
	home := ""
	if !root {
		home = e.getenv("HOME")
	}
	services, err := install.InstalledServices(installRoot, home)
	if err != nil {
		_, _ = fmt.Fprintf(out, "could not check for an installed scrim service: %v\n", err)
		return
	}
	sudo := "sudo "
	if root {
		sudo = ""
	}
	for _, s := range services {
		switch {
		case s.Mode == install.ModeQuadlet:
			flags := "--quadlet"
			scope := "user"
			if s.System {
				flags, scope = "--quadlet --system", "system"
			}
			p := ""
			if s.System {
				p = sudo
			}
			_, _ = fmt.Fprintf(out, "The %s Quadlet container runs the image %s, which this update does not change. "+
				"Move it to the image of %s with: %s%s install %s (with --image if you chose one)\n", scope, s.Image, tag, p, target, flags)
		case !sameFile(s.Binary, target):
			flag, p := "--user", ""
			if s.System {
				flag, p = "--system", sudo
			}
			_, _ = fmt.Fprintf(out, "The %s service runs %s, which this update did not replace. Upgrade it with: %s%s install %s\n",
				scopeName(s.System), s.Binary, p, target, flag)
		case s.System && !root:
			_, _ = fmt.Fprintf(out, "The system service runs this binary. Restart it to use %s: sudo systemctl try-restart %s\n", tag, install.UnitName)
		default:
			restartService(cmd, e, out, s, oldSum, newSum)
		}
	}
}

func restartService(cmd *cobra.Command, e *Env, out io.Writer, s install.Service, oldSum, newSum string) {
	manifest := filepath.Join(installRoot, install.SystemManifest)
	recorded := s.Binary
	if !s.System {
		cfg, err := e.Config()
		if err == nil {
			var dir string
			if dir, err = cfg.StateDir(); err == nil {
				manifest = filepath.Join(dir, install.ManifestName)
			}
		}
		if err != nil {
			_, _ = fmt.Fprintf(out, "could not find the install manifest: %v\n", err)
		}
	}
	// The manifest records the binary install wrote by its hash; without
	// this `scrim uninstall` would keep the new binary as changed since.
	if _, err := install.NoteBinaryReplaced(manifest, recorded, oldSum, newSum); err != nil {
		_, _ = fmt.Fprintf(out, "could not record the new binary in %s: %v\n", manifest, err)
	}
	args := []string{"try-restart", install.UnitName}
	if !s.System {
		args = append([]string{"--user"}, args...)
	}
	shown := "systemctl " + strings.Join(args, " ")
	if res, err := installRunner.Run(cmd.Context(), "systemctl", args...); err != nil {
		msg := strings.TrimSpace(string(res))
		if msg != "" {
			msg = ": " + msg
		}
		_, _ = fmt.Fprintf(out, "Restarting the %s service failed (%v%s). Restart it with: %s\n", scopeName(s.System), err, msg, shown)
		return
	}
	_, _ = fmt.Fprintf(out, "restarted the %s service %s if it was running (%s)\n", scopeName(s.System), install.UnitName, shown)
}

func scopeName(system bool) string {
	if system {
		return "system"
	}
	return "user"
}

// sameFile reports whether a and b name one file, links resolved.
func sameFile(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	ra, err := filepath.EvalSymlinks(a)
	if err != nil {
		ra = a
	}
	rb, err := filepath.EvalSymlinks(b)
	if err != nil {
		rb = b
	}
	if ra == rb {
		return true
	}
	fa, errA := os.Stat(ra)
	fb, errB := os.Stat(rb)
	return errA == nil && errB == nil && os.SameFile(fa, fb)
}

func sumFile(p string) (string, error) {
	f, err := os.Open(p) // #nosec G304 -- the running binary
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", errors.Join(fmt.Errorf("reading %s", p), err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
