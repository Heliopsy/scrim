// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"testing"

	"github.com/heliopsy/scrim/internal/audit"
	pb "github.com/heliopsy/scrim/internal/dataplane/dataplanev1"
)

// A guard refusal keeps why it was refused and the references involved, so
// `scrim audit log` shows what the 422 said.
func TestAuditEntryGuardRefusalKeepsReasonAndRefs(t *testing.T) {
	const ref = "project://eltpostgres/docker-compose.yml#POSTGRES_PASSWORD"
	e := auditEntry(&pb.Event{
		Kind:   pb.EventKind_EVENT_KIND_GUARD_REFUSAL,
		Effect: pb.Effect_EFFECT_DENY,
		Target: "anthropic",
		Ref:    ref,
		Reason: "guard_refused",
		Attrs: map[string]string{
			"source": "llm", "code": "guard_refused", "refs": ref,
			"why": "too_many_repairs", "detail": "too many places needed repair (70, limit 64)",
			"repairs": "70", "repair_limit": "64",
		},
	})
	if e.Action != "dataplane.guard_refusal" || e.Outcome != audit.OutcomeRefused || e.Reason != "guard_refused" {
		t.Fatalf("action %q outcome %q reason %q", e.Action, e.Outcome, e.Reason)
	}
	if e.Ref.String() != ref {
		t.Fatalf("ref %q, want %q", e.Ref.String(), ref)
	}
	for k, want := range map[string]string{
		"why": "too_many_repairs", "detail": "too many places needed repair (70, limit 64)",
		"repairs": "70", "repair_limit": "64", "refs": ref,
	} {
		if got := e.Attrs[k]; got != want {
			t.Errorf("attr %s = %q, want %q", k, got, want)
		}
	}
}
