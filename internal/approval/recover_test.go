// SPDX-License-Identifier: AGPL-3.0-only

package approval

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/state"
	"github.com/heliopsy/scrim/internal/state/sqlite"
)

// TestRecoverExpiresLeftoverApprovalsOnSQLite covers "Pending approvals do
// not outlive a single-process restart": on the SQLite backend an approval
// still pending from before this process started is expired and audited,
// one created since stays pending, and the leftover can no longer be
// answered.
func TestRecoverExpiresLeftoverApprovalsOnSQLite(t *testing.T) {
	f := newFixture(t, func(o *Options) {
		st, err := sqlite.Open(t.Context(), filepath.Join(t.TempDir(), "state.db"), sqlite.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Migrate(t.Context()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		o.State = st
		o.BreakGlass = nil
	})
	f.st = f.opts.State
	old := f.create(t)
	f.clk.Add(time.Second)
	started := f.clk.Now()
	f.clk.Add(time.Second)
	fresh := f.create(t)

	n, err := f.svc.Recover(f.ctx, started)
	if err != nil || n != 1 {
		t.Fatalf("Recover = %d, %v; want 1 expired", n, err)
	}
	got, err := f.svc.Get(f.ctx, old.ID, "")
	if err != nil || got.Status != state.ApprovalExpired || got.DecidedBy != "scrim" {
		t.Fatalf("leftover approval = %+v, %v; want expired by scrim", got, err)
	}
	if got, _ := f.svc.Get(f.ctx, fresh.ID, ""); got.Status != state.ApprovalPending {
		t.Fatalf("approval created after start = %s, want pending", got.Status)
	}
	err = f.st.View(f.ctx, func(tx state.Tx) error {
		es, err := tx.QueryAudit(f.ctx, state.AuditQuery{Action: ActionExpired})
		if err != nil {
			return err
		}
		if len(es) != 1 || es[0].Subject != old.ID || es[0].Attrs["cause"] != "restart" {
			t.Errorf("expiry audit = %+v, want one %s entry for %s with cause=restart", es, ActionExpired, old.ID)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Decide(f.ctx, old.ID, Decision{Approve: true, By: "alice", Via: "terminal"}); !errors.Is(err, ErrSettled) {
		t.Fatalf("leftover approval answered after restart: %v", err)
	}
}
