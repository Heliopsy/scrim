// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/heliopsy/scrim/internal/config"
	pb "github.com/heliopsy/scrim/internal/dataplane/dataplanev1"
)

// TestGuardOnLimitReachesTheSnapshot: redaction.guard.on-limit is repair by
// default, reaches the data plane as guard_on_limit, and weakens nothing.
func TestGuardOnLimitReachesTheSnapshot(t *testing.T) {
	for _, c := range []struct {
		body string
		want pb.GuardOnLimit
	}{
		{"", pb.GuardOnLimit_GUARD_ON_LIMIT_REPAIR},
		{"redaction:\n  guard:\n    on-limit: repair\n", pb.GuardOnLimit_GUARD_ON_LIMIT_REPAIR},
		{"redaction:\n  guard:\n    on-limit: refuse\n", pb.GuardOnLimit_GUARD_ON_LIMIT_REFUSE},
	} {
		s, err := detectorSnapshot(t, c.body).Build(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if got := s.GetRedaction().GetGuardOnLimit(); got != c.want {
			t.Errorf("%q: guard_on_limit = %v, want %v", c.body, got, c.want)
		}
		if w := buildConfig(t, c.body).Weakened(); len(w) > 0 {
			t.Errorf("%q: weakened = %v", c.body, w)
		}
	}
}

func TestGuardOnLimitRejectsUnknownValues(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	body := "apiVersion: " + config.APIVersion + "\nkind: Config\nredaction:\n  guard:\n    on-limit: drop\n"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Build(config.Options{Registry: config.Default, ConfigPaths: []string{p}, Environ: []string{}}); err == nil {
		t.Fatal("on-limit: drop accepted")
	}
}
