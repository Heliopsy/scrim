// SPDX-License-Identifier: AGPL-3.0-only

package apparmor

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestProfile(t *testing.T) {
	const bin = "/home/bob/.local/bin/scrim"
	b, err := Profile(bin)
	if err != nil {
		t.Fatal(err)
	}
	p := string(b)
	name := Name(bin)
	for _, want := range []string{
		"abi <abi/4.0>,\n",
		"include <tunables/global>\n",
		"profile " + name + ` "/home/bob/.local/bin/scrim" flags=(unconfined) {` + "\n",
		"\n  userns,\n",
		"include if exists <local/" + name + ">\n",
	} {
		if !strings.Contains(p, want) {
			t.Errorf("profile lacks %q:\n%s", want, p)
		}
	}
	if got, ok := profilePath(b); !ok || got != bin {
		t.Errorf("profilePath = %q, %v; want %q", got, ok, bin)
	}
	if !strings.HasPrefix(name, "scrim-") || len(name) != len("scrim-")+12 {
		t.Errorf("Name = %q", name)
	}
	if Name(bin) != name || Name("/usr/local/bin/scrim") == name {
		t.Error("Name is not one stable name per path")
	}
	if File(bin) != "/etc/apparmor.d/"+name {
		t.Errorf("File = %q", File(bin))
	}
}

func TestProfilePathWithSpace(t *testing.T) {
	b, err := Profile("/opt/my tools/scrim")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"/opt/my tools/scrim" flags=(unconfined)`) {
		t.Errorf("path not quoted:\n%s", b)
	}
}

func TestCheckPathRefuses(t *testing.T) {
	for _, p := range []string{"scrim", "./scrim", "/opt/../bin/scrim", "/opt/s*rim", "/opt/{a,b}/scrim", `/opt/a"b`,
		"/opt/a\\b", "/opt/a\nb", "/opt/[x]/scrim", "/opt/#/scrim", "/opt/a^b"} {
		if _, err := Profile(p); err == nil {
			t.Errorf("Profile(%q) accepted", p)
		}
	}
	for _, p := range []string{"/usr/local/bin/scrim", "/home/user@corp/bin/scrim", "/opt/scrim-2.0/scrim_x+y"} {
		if err := CheckPath(p); err != nil {
			t.Errorf("CheckPath(%q): %v", p, err)
		}
	}
}

// host is a fake root with the restriction set to on and the scrim
// profiles for paths in /etc/apparmor.d.
func host(t *testing.T, restrict, label string, paths ...string) Host {
	t.Helper()
	root := t.TempDir()
	if restrict != "" {
		write(t, filepath.Join(root, RestrictSysctl), restrict+"\n")
	}
	for _, p := range paths {
		b, err := Profile(p)
		if err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(root, File(p)), string(b))
	}
	// Not a scrim profile: ignored.
	write(t, filepath.Join(root, Dir, "scrim-notes"), "# a file of the administrator's\n")
	return Host{Root: root, Label: func() string { return label }}
}

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDiagnose(t *testing.T) {
	const bin = "/home/bob/.local/bin/scrim"
	const sysctl = "sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0"
	cases := map[string]struct {
		h          Host
		exe        string
		cause, fix []string
		not        bool
	}{
		"no profile": {
			h: host(t, "1", "unconfined"), exe: bin,
			cause: []string{"kernel.apparmor_restrict_unprivileged_userns=1", "no AppArmor profile allows them for " + bin},
			fix:   []string{"sudo " + bin + " install --apparmor", sysctl},
		},
		"moved binary": {
			h: host(t, "1", "unconfined", "/usr/local/bin/scrim"), exe: bin,
			cause: []string{"no AppArmor profile allows them for " + bin, "scrim's profiles cover /usr/local/bin/scrim"},
			fix:   []string{"sudo " + bin + " install --apparmor"},
		},
		"written, not loaded": {
			h: host(t, "1", "unconfined", bin), exe: bin,
			cause: []string{"scrim's profile for " + bin + " (" + File(bin) + ") is not loaded"},
			fix:   []string{"sudo apparmor_parser -r " + File(bin), sysctl},
		},
		"another profile": {
			h: host(t, "1", "snap.foo.bar"), exe: bin,
			cause: []string{"runs under the AppArmor profile snap.foo.bar, which does not allow them"},
			fix:   []string{"add a userns, rule to the profile snap.foo.bar"},
		},
		"path that needs quoting": {
			h: host(t, "1", "unconfined"), exe: "/opt/my tools/scrim",
			fix: []string{"sudo '/opt/my tools/scrim' install --apparmor"},
		},
		"restriction off":       {h: host(t, "0", "unconfined"), exe: bin, not: true},
		"no restriction knob":   {h: host(t, "", "unconfined"), exe: bin, not: true},
		"scrim's profile works": {h: host(t, "1", Name(bin), bin), exe: bin, not: true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			d, err := c.h.Diagnose(c.exe)
			if c.not {
				if !errors.Is(err, ErrNotAppArmor) {
					t.Fatalf("Diagnose = %+v, %v; want ErrNotAppArmor", d, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range c.cause {
				if !strings.Contains(d.Cause, w) {
					t.Errorf("cause lacks %q: %s", w, d.Cause)
				}
			}
			for _, w := range c.fix {
				if !strings.Contains(d.Fix, w) {
					t.Errorf("fix lacks %q: %s", w, d.Fix)
				}
			}
			// The sysctl is the alternative, never the fix to run first.
			if strings.HasPrefix(d.Fix, "sudo sysctl") {
				t.Errorf("fix leads with the sysctl: %s", d.Fix)
			}
		})
	}
}

func TestDiagnoseResolvesSymlinks(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the binary's own path is a Linux path only on Linux")
	}
	dir := t.TempDir()
	real := filepath.Join(dir, "real-scrim")
	write(t, real, "")
	link := filepath.Join(dir, "scrim")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	d, err := host(t, "1", "unconfined").Diagnose(link)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(d.Fix, real+" install --apparmor") {
		t.Errorf("fix names the link, not the binary AppArmor matches: %s", d.Fix)
	}
}

func TestRestricts(t *testing.T) {
	if on, known := host(t, "1", "").Restricts(); !on || !known {
		t.Errorf("Restricts = %v, %v", on, known)
	}
	if on, known := host(t, "0", "").Restricts(); on || !known {
		t.Errorf("Restricts = %v, %v", on, known)
	}
	if _, known := host(t, "", "").Restricts(); known {
		t.Error("Restricts known without the knob")
	}
}
