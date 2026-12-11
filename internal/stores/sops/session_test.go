// SPDX-License-Identifier: AGPL-3.0-only

package sops

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"filippo.io/age"

	"github.com/heliopsy/scrim/internal/config"
)

// TestSessionFiles checks what `scrim run` sessions are kept from for a sops
// store configured the way an operator does: by default the age key and the
// root's files that are not encrypted, with session-files: hidden the root.
func TestSessionFiles(t *testing.T) {
	id := identity(t)
	dir, root := t.TempDir(), t.TempDir()
	keyFile := filepath.Join(dir, "test-only-age-key.txt")
	if err := os.WriteFile(keyFile, []byte("# test-only throwaway key\n"+id.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	doc, _ := nested(t)
	put(t, root, "prod/app.yaml", encryptFile(t, FormatYAML, doc, encOptions{recipients: []*age.X25519Recipient{id.Recipient()}}))
	put(t, root, "notes.yaml", []byte("plain: not encrypted\n"))
	put(t, root, "prod/fake.yaml", []byte("sops:\n  mac: not-real\n"))
	put(t, root, ".sops.yaml", []byte("creation_rules:\n  - age: "+id.Recipient().String()+"\n"))

	own := func(extra string) []string {
		t.Helper()
		cfgFile := filepath.Join(dir, "scrim.yaml")
		body := "apiVersion: scrim.dev/v1\nkind: Config\nstores:\n  team:\n    kind: sops\n" +
			"    root: " + root + "\n    age-identity: file:" + keyFile + "\n" + extra
		if err := os.WriteFile(cfgFile, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Build(config.Options{ConfigPaths: []string{cfgFile}, SystemDir: dir})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, p := range cfg.OwnPaths() {
			out = append(out, p.Path)
		}
		return out
	}

	got := own("")
	for _, p := range []string{keyFile, filepath.Join(root, "notes.yaml"), filepath.Join(root, "prod", "fake.yaml")} {
		if !slices.Contains(got, p) {
			t.Errorf("default: %s is not hidden; hidden: %v", p, got)
		}
	}
	for _, p := range []string{root, filepath.Join(root, "prod", "app.yaml"), filepath.Join(root, ".sops.yaml")} {
		if slices.Contains(got, p) {
			t.Errorf("default: %s is hidden; hidden: %v", p, got)
		}
	}

	got = own("    session-files: hidden\n")
	if !slices.Contains(got, root) || !slices.Contains(got, keyFile) {
		t.Errorf("session-files hidden: want the root and the key hidden, got %v", got)
	}
}
