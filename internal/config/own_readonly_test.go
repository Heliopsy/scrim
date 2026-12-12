// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"os"
	"path/filepath"
	"testing"
)

// TestOwnPathsConfigFileReadOnly: a config file that holds only references
// is shown read-only to sessions; one with a literal secret stays hidden.
func TestOwnPathsConfigFileReadOnly(t *testing.T) {
	r := NewRegistry()
	MustRegisterIn(r, Spec[SecretRef]{Key: "notify.token", Description: "A test token."})
	for _, c := range []struct {
		name, value string
		readOnly    bool
	}{
		{"reference", "env:SCRIM_TEST_TOKEN", true},
		{"literal", "test-only-literal-0f3a", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			f := filepath.Join(dir, "config.yaml")
			body := "apiVersion: scrim.dev/v1\nkind: Config\nnotify:\n  token: " + c.value + "\n"
			if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Build(Options{Registry: r, ConfigPaths: []string{f}, SystemDir: dir, Environ: []string{"SCRIM_TEST_TOKEN=x"}})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, p := range cfg.OwnPaths() {
				if p.Path == f {
					found = true
					if p.ReadOnly != c.readOnly {
						t.Errorf("ReadOnly = %v, want %v", p.ReadOnly, c.readOnly)
					}
				}
			}
			if !found {
				t.Errorf("%s is not among the own paths", f)
			}
		})
	}
}
