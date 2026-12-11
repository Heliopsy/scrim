// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/heliopsy/scrim/internal/fsview"
)

func TestShowSystemSSHConfig(t *testing.T) {
	etc := t.TempDir()
	main := filepath.Join(etc, "ssh_config")
	inc := filepath.Join(etc, "ssh_config.d")
	if err := os.WriteFile(main, []byte("Include ssh_config.d/*.conf\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(inc, 0o755); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(etc, "real.conf")
	if err := os.WriteFile(real, []byte("Host x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A link, as systemd's 20-systemd-ssh-proxy.conf is.
	if err := os.Symlink(real, filepath.Join(inc, "20-proxy.conf")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(inc, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := systemSSHConfig
	systemSSHConfig = []string{main, inc, filepath.Join(etc, "missing")}
	t.Cleanup(func() { systemSSHConfig = old })

	dir := filepath.Join(t.TempDir(), "copies")
	v := &fsview.Plan{Mode: fsview.ModeNamespace}
	n, err := showSystemSSHConfig(v, dir)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 || len(v.Entries) != 2 {
		t.Fatalf("covered %d files, entries %+v; want the main file and the linked include", n, v.Entries)
	}
	for _, e := range v.Entries {
		if !e.ReadOnly || e.Origin != fsview.SSHConfigOrigin || e.Hidden() {
			t.Errorf("entry %+v: want a read-only copy", e)
		}
		want, _ := os.ReadFile(e.Target)
		got, err := os.ReadFile(e.Source)
		if err != nil || string(got) != string(want) {
			t.Errorf("%s: copy %q, want %q (%v)", e.Target, got, want, err)
		}
		if filepath.Dir(e.Source) != dir {
			t.Errorf("%s: copy %s outside %s", e.Target, e.Source, dir)
		}
	}

	// Other views have no user namespace to work around.
	for _, mode := range []string{fsview.ModeHome, fsview.ModeOff, fsview.ModeSeatbelt} {
		v := &fsview.Plan{Mode: mode}
		if n, err := showSystemSSHConfig(v, t.TempDir()); n != 0 || err != nil || len(v.Entries) != 0 {
			t.Errorf("mode %s: covered %d (%v)", mode, n, err)
		}
	}
}
