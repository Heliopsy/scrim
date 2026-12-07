// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/fsview"
)

func TestApprovalReach(t *testing.T) {
	for _, tc := range []struct {
		view, network string
		reach         bool
	}{
		{fsview.ModeNamespace, NetworkProxyOnly, false},
		{fsview.ModeNamespace, NetworkOpen, true},
		{fsview.ModeHome, NetworkProxyOnly, true},
		{fsview.ModeOff, NetworkProxyOnly, true},
		{fsview.ModeOff, NetworkOpen, true},
		{"", "", true},
	} {
		got := ApprovalReach(tc.view, tc.network)
		if (got != "") != tc.reach {
			t.Errorf("ApprovalReach(%q, %q) = %q, want reach %v", tc.view, tc.network, got, tc.reach)
		}
	}
}

// TestRunWarnsApprovalReach: scrim run warns, naming both fixes, when the
// policy can ask, the daemon runs as this user (its admin socket is
// reachable) and the session leaves processes outside it in reach; not
// without approval rules, and not for the system service.
func TestRunWarnsApprovalReach(t *testing.T) {
	h := newHarness(t, true)
	env := baseEnv(t)
	for _, tc := range []struct {
		name      string
		approvals bool
		admin     bool
		warn      bool
	}{
		{"approval rules, user daemon", true, true, true},
		{"no approval rules", false, true, false},
		{"system service", true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ep := h.ep
			if tc.admin {
				ep.AdminSocket = filepath.Join(t.TempDir(), "admin.sock")
			}
			plan, err := PrintEnv(context.Background(), Options{Command: []string{"claude"}, Environ: env,
				Daemon: Fixed{Instance: &Static{EP: ep}}, ApprovalRules: tc.approvals})
			if err != nil {
				t.Fatal(err)
			}
			var got string
			for _, w := range plan.Warnings {
				if strings.HasPrefix(w, "approvals: ") {
					got = w
				}
			}
			if (got != "") != tc.warn {
				t.Fatalf("approvals warning %q, want %v (warnings %q)", got, tc.warn, plan.Warnings)
			}
			if tc.warn && (!strings.Contains(got, "get approvals decided there") || !strings.Contains(got, ApprovalReachFix)) {
				t.Errorf("warning %q lacks the limit or the fixes", got)
			}
		})
	}
}
