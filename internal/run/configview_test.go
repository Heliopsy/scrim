// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/heliopsy/scrim/internal/fsview"
)

func TestShowReadOnlyOwn(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "config.yaml")
	key := filepath.Join(dir, "key.txt")
	for _, f := range []string{conf, key} {
		if err := os.WriteFile(f, []byte("content of "+filepath.Base(f)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	v := &fsview.Plan{Mode: fsview.ModeNamespace, Entries: []fsview.Entry{
		{Target: conf, Own: true, ReadOnly: true, Origin: "config file"},
		{Target: key, Own: true, Origin: "stores.x.age-identity"},
	}}
	n, err := showReadOnlyOwn(v, filepath.Join(dir, "view"))
	if err != nil || n != 1 {
		t.Fatalf("showReadOnlyOwn = %d, %v; want 1, nil", n, err)
	}
	c, k := v.Entries[0], v.Entries[1]
	if c.Hidden() || !c.ReadOnly {
		t.Fatalf("config entry %+v: want a read-only copy", c)
	}
	if got, _ := os.ReadFile(c.Source); string(got) != "content of config.yaml" {
		t.Errorf("copy holds %q", got)
	}
	if !k.Hidden() {
		t.Errorf("key entry %+v: want hidden", k)
	}

	v = &fsview.Plan{Mode: fsview.ModeHome, Entries: []fsview.Entry{{Target: conf, Own: true, ReadOnly: true}}}
	if n, _ := showReadOnlyOwn(v, filepath.Join(dir, "view2")); n != 0 || !v.Entries[0].Hidden() {
		t.Errorf("home mirror: want the file left hidden")
	}
}
