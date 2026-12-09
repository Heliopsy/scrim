// SPDX-License-Identifier: AGPL-3.0-only

package install

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInstalledServices(t *testing.T) {
	root, home := t.TempDir(), t.TempDir()
	write := func(p, s string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, SystemUnitPath), SystemUnit(SystemBinary))
	write(filepath.Join(home, ".config/containers/systemd/scrim.container"), QuadletRootless("ghcr.io/heliopsy/scrim:1.2.3", ""))
	// A unit of the same name that scrim install did not write.
	write(filepath.Join(home, ".config/systemd/user", UnitName), "[Service]\nExecStart=/opt/scrim proxy\n")

	got, err := InstalledServices(root, home)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("found %+v, want the system unit and the rootless Quadlet", got)
	}
	if got[0].Mode != ModeSystem || !got[0].System || got[0].Binary != filepath.Join(root, SystemBinary) {
		t.Errorf("system service %+v", got[0])
	}
	if got[1].Mode != ModeQuadlet || got[1].System || got[1].Image != "ghcr.io/heliopsy/scrim:1.2.3" {
		t.Errorf("quadlet %+v", got[1])
	}
	if none, err := InstalledServices(t.TempDir(), ""); err != nil || len(none) != 0 {
		t.Errorf("empty root: %+v, %v", none, err)
	}
}

func TestNoteBinaryReplaced(t *testing.T) {
	p := filepath.Join(t.TempDir(), "install.json")
	if changed, err := NoteBinaryReplaced(p, "/bin/x", "a", "b"); changed || err != nil {
		t.Fatalf("no manifest: %v, %v", changed, err)
	}
	mf := Manifest{Version: 1, Mode: ModeUser, Entries: []Entry{{Kind: KindFile, Target: "/home/u/.local/bin/scrim", SHA256: "old", At: time.Now()}}}
	if err := writeManifest(p, mf); err != nil {
		t.Fatal(err)
	}
	// A binary changed by hand since install is not adopted.
	if changed, err := NoteBinaryReplaced(p, "/home/u/.local/bin/scrim", "edited", "new"); changed || err != nil {
		t.Fatalf("mismatched old sum: %v, %v", changed, err)
	}
	if changed, err := NoteBinaryReplaced(p, "/home/u/.local/bin/scrim", "old", "new"); !changed || err != nil {
		t.Fatalf("matching old sum: %v, %v", changed, err)
	}
	got, _, err := ReadManifest(p)
	if err != nil || got.Entries[0].SHA256 != "new" {
		t.Fatalf("manifest %+v, %v", got, err)
	}
}
