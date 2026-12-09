// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"strings"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/localapi"
)

func TestApprovalPrompt(t *testing.T) {
	egress := approvalPrompt(localapi.PendingApproval{ID: "a1", Action: "egress", Ref: "project://app/.env#PGPASSWORD",
		Host: "paste.example", Rule: "default", Always: true, ExpiresAt: time.Now().Add(time.Minute)})
	for _, want := range []string{"paste.example carries the value of project://app/.env#PGPASSWORD",
		"scrim approve a1", "scrim approve --always a1", "scrim deny a1"} {
		if !strings.Contains(egress, want) {
			t.Errorf("missing %q in\n%s", want, egress)
		}
	}
	raw := approvalPrompt(localapi.PendingApproval{ID: "a2", Action: "egress.raw", Ref: "connection://git.example:22",
		Host: "git.example", Rule: "default", Always: true})
	for _, want := range []string{"a connection scrim cannot read to git.example:22", "scrim approve --always a2"} {
		if !strings.Contains(raw, want) {
			t.Errorf("missing %q in\n%s", want, raw)
		}
	}
	inject := approvalPrompt(localapi.PendingApproval{ID: "a3", Action: "inject", Ref: "bao://kv/x", Host: "api.example"})
	if strings.Contains(inject, "--always") || !strings.Contains(inject, "inject bao://kv/x toward api.example") {
		t.Errorf("inject: %s", inject)
	}
}
