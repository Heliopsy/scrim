// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/config"
)

// TestGuardCacheSettingReachesTheSnapshot: redaction.guard-cache is on by default and its off
// value reaches the data plane as guard_cache_off.
func TestGuardCacheSettingReachesTheSnapshot(t *testing.T) {
	for _, c := range []struct {
		body string
		off  bool
	}{
		{"", false},
		{"redaction:\n  guard-cache: true\n", false},
		{"redaction:\n  guard-cache: false\n", true},
	} {
		s, err := detectorSnapshot(t, c.body).Build(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if got := s.GetRedaction().GetGuardCacheOff(); got != c.off {
			t.Errorf("%q: guard_cache_off = %v, want %v", c.body, got, c.off)
		}
	}
}

// TestGuardMaxRepairsReachesTheSnapshot: redaction.guard.max-repairs is 64 by default, reaches
// the data plane as guard_max_repairs, and is refused outside 1 to MaxGuardMaxRepairs.
func TestGuardMaxRepairsReachesTheSnapshot(t *testing.T) {
	for _, c := range []struct {
		body string
		want uint32
	}{
		{"", DefaultGuardMaxRepairs},
		{"redaction:\n  guard:\n    max-repairs: 200\n", 200},
		{"redaction:\n  guard:\n    max-repairs: 4096\n", MaxGuardMaxRepairs},
	} {
		s, err := detectorSnapshot(t, c.body).Build(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if got := s.GetRedaction().GetGuardMaxRepairs(); got != c.want {
			t.Errorf("%q: guard_max_repairs = %d, want %d", c.body, got, c.want)
		}
	}
	for _, bad := range []string{"0", "-1", "4097"} {
		p := filepath.Join(t.TempDir(), "config.yaml")
		body := "apiVersion: " + config.APIVersion + "\nkind: Config\nredaction:\n  guard:\n    max-repairs: " + bad + "\n"
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := config.Build(config.Options{Registry: config.Default, ConfigPaths: []string{p}, Environ: []string{}})
		if err == nil || !strings.Contains(err.Error(), "redaction.guard.max-repairs") {
			t.Errorf("max-repairs %s: err = %v, want a refusal naming the setting", bad, err)
		}
	}
	// The environment variable derived from the key works too.
	c, err := config.Build(config.Options{Registry: config.Default, Environ: []string{"SCRIM_REDACTION_GUARD_MAX_REPAIRS=128"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := GuardMaxRepairs.Get(c); got != 128 {
		t.Errorf("from the environment: %d, want 128", got)
	}
}
