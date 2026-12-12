// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/audit"
	pb "github.com/heliopsy/scrim/internal/dataplane/dataplanev1"
	"github.com/heliopsy/scrim/internal/notify"
	"github.com/heliopsy/scrim/internal/obs"
	"github.com/heliopsy/scrim/internal/status"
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

func degradedEvent(agent string, needed uint32, withheld string) *pb.Event {
	attrs := map[string]string{"limit": "64", "withheld": withheld, "refs": "project://app/.env#A,project://app/.env#B",
		"detail": "the guard repaired 70 places, more than the limit of 64"}
	return &pb.Event{Kind: pb.EventKind_EVENT_KIND_GUARD_DEGRADED, Provider: "anthropic", AgentId: agent, RequestId: "r1",
		Ref: "project://app/.env#A", Count: needed, Attrs: attrs}
}

// A degraded request was sent: audited as dataplane.guard_degraded with
// outcome ok, its limit and counts kept.
func TestAuditEntryGuardDegraded(t *testing.T) {
	e := auditEntry(degradedEvent("claude", 70, "2"))
	if e.Action != "dataplane.guard_degraded" || e.Outcome != audit.OutcomeOK {
		t.Fatalf("action %q outcome %q", e.Action, e.Outcome)
	}
	for k, want := range map[string]string{"limit": "64", "withheld": "2", "count": "70", "provider": "anthropic"} {
		if got := e.Attrs[k]; got != want {
			t.Errorf("attr %s = %q, want %q", k, got, want)
		}
	}
}

// A degraded request raises one notice per agent per 10 minutes, saying how
// many repairs it needed and how many values were withheld, and counts in
// scrim_guard_degraded_total.
func TestGuardDegradedNoticeRateLimited(t *testing.T) {
	rec := &notify.Recorder{NotifierName: "desktop"}
	m := obs.NewMetrics()
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	s := &eventSink{inst: obs.NewInstruments(m, nil), log: slog.New(slog.DiscardHandler), notice: rec,
		now: func() time.Time { return now }}
	s.record(&pb.EventBatch{Events: []*pb.Event{degradedEvent("claude", 70, "2"), degradedEvent("claude", 80, "0")}})
	s.record(&pb.EventBatch{Events: []*pb.Event{degradedEvent("codex", 65, "0")}})
	now = now.Add(9 * time.Minute)
	s.record(&pb.EventBatch{Events: []*pb.Event{degradedEvent("claude", 90, "0")}})
	now = now.Add(2 * time.Minute)
	s.record(&pb.EventBatch{Events: []*pb.Event{degradedEvent("claude", 100, "0")}})
	s.wait()

	got := rec.Notices()
	if len(got) != 3 {
		t.Fatalf("notices = %+v, want 3 (claude, codex, claude after 10m)", got)
	}
	// Notices are sent concurrently: their order is not fixed.
	bodies := make([]string, len(got))
	for i, n := range got {
		bodies[i] = n.Body
	}
	slices.Sort(bodies)
	want := []string{
		"scrim sent a request from claude with 100 repairs (limit 64). " +
			"The conversation keeps working; run `scrim status` for details.",
		"scrim sent a request from claude with 70 repairs (limit 64), 2 values withheld. " +
			"The conversation keeps working; run `scrim status` for details.",
		"scrim sent a request from codex with 65 repairs (limit 64). " +
			"The conversation keeps working; run `scrim status` for details.",
	}
	if !slices.Equal(bodies, want) {
		t.Errorf("bodies %q\nwant %q", bodies, want)
	}
	for _, n := range got {
		if strings.Contains(n.Title+n.Body, "project://") {
			t.Errorf("notice names references: %+v", n)
		}
	}

	rr := httptest.NewRecorder()
	m.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if body := rr.Body.String(); !strings.Contains(body, `scrim_guard_degraded_total{agent="claude",provider="anthropic"} 4`) {
		t.Errorf("metrics lack the degraded counter:\n%s", body)
	}
}

// scrim status looks for degraded requests under the action the event sink
// audits them as.
func TestGuardDegradedActionMatchesStatus(t *testing.T) {
	if got := eventAction(pb.EventKind_EVENT_KIND_GUARD_DEGRADED); got != status.ActionGuardDegraded {
		t.Fatalf("audited as %q, status reads %q", got, status.ActionGuardDegraded)
	}
}
