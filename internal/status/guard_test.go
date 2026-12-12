// SPDX-License-Identifier: AGPL-3.0-only

package status

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/audit"
	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/state"
	"github.com/heliopsy/scrim/internal/state/sqlite"
)

// AuditGuard reads the degraded requests of the last 24 hours from the
// audit log: how many, and the latest one's agent, repairs and limit.
func TestAuditGuardReadsTheLastDay(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.db")
	st, err := sqlite.Open(ctx, path, sqlite.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	// scrim status opens the file read-only while the daemon writes it.
	ro, err := sqlite.OpenReadOnly(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ro.Close() })
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	g := AuditGuard{Store: ro, Now: func() time.Time { return now }}
	if got := g.GuardDegraded(ctx); got != nil {
		t.Fatalf("empty audit log: %+v", got)
	}

	entry := func(at time.Time, action, agent, count, withheld string) audit.Entry {
		return audit.Entry{Time: at, Action: action, Actor: "dataplane", Agent: policy.Agent{ID: agent}, Outcome: audit.OutcomeOK,
			Attrs: map[string]string{"count": count, "limit": "64", "withheld": withheld, "provider": "anthropic"}}
	}
	entries := []audit.Entry{
		entry(now.Add(-30*time.Hour), ActionGuardDegraded, "old", "500", "0"),
		entry(now.Add(-3*time.Hour), ActionGuardDegraded, "codex", "65", "0"),
		entry(now.Add(-time.Hour), "dataplane.guard_repair", "claude", "1", ""),
		entry(now.Add(-10*time.Minute), ActionGuardDegraded, "claude", "70", "2"),
	}
	if err := st.Update(ctx, func(tx state.Tx) error {
		for i := range entries {
			if err := tx.AppendAudit(ctx, &entries[i]); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	got := g.GuardDegraded(ctx)
	want := &GuardDegraded{Count: 2, Last: now.Add(-10 * time.Minute), LastAgent: "claude", LastRepairs: 70, Limit: 64, LastWithheld: 2}
	if got == nil || *got != *want {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
}

// Degraded requests mark the guard degraded in status and warn in doctor,
// with the fix.
func TestGuardDegradedIsReported(t *testing.T) {
	r := Collect(context.Background(), Sources{Guard: fakeGuard{Count: 3, Last: refreshed, LastAgent: "claude", LastRepairs: 70, Limit: 64}})
	var found bool
	for _, c := range r.Degraded {
		if c.Name == "guard" {
			found = true
			if !strings.Contains(c.Reason, "3 requests in the last 24h") || !strings.Contains(c.Reason, "redaction.guard.max-repairs") {
				t.Errorf("reason %q", c.Reason)
			}
		}
	}
	if !found {
		t.Fatalf("degraded = %+v", r.Degraded)
	}
	d := Diagnose(context.Background(), time.Second, ReportChecks(r)...)
	for _, f := range d.Findings {
		if f.Check == "guard" {
			if f.Outcome != Warn || !strings.Contains(f.Fix, "scrim audit log --action dataplane.guard_repair") {
				t.Errorf("finding %+v", f)
			}
			return
		}
	}
	t.Fatalf("no guard finding: %+v", d.Findings)
}
