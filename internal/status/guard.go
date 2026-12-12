// SPDX-License-Identifier: AGPL-3.0-only

package status

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/heliopsy/scrim/internal/state"
)

// ActionGuardDegraded is the audit action of a request the guard sent
// although it needed more repairs than redaction.guard.max-repairs, or with
// values withheld.
const ActionGuardDegraded = "dataplane.guard_degraded"

// GuardDegradedWindow is how far back status looks for degraded requests.
const GuardDegradedWindow = 24 * time.Hour

// guardDegradedScan bounds how many audit entries status reads; Count is a
// lower bound when More is set.
const guardDegradedScan = 1000

// GuardDegraded summarises the requests the guard sent degraded within
// GuardDegradedWindow: how many, and the latest one. Names and counts only.
type GuardDegraded struct {
	Count int  `json:"count"`
	More  bool `json:"more,omitempty"`
	// Last is when the latest one was sent, LastAgent by which agent,
	// LastRepairs how many places it needed repaired against Limit, and
	// LastWithheld how many values were withheld whole.
	Last         time.Time `json:"last"`
	LastAgent    string    `json:"last_agent,omitempty"`
	LastRepairs  int       `json:"last_repairs"`
	Limit        int       `json:"limit,omitempty"`
	LastWithheld int       `json:"last_withheld,omitempty"`
}

// GuardDegradedSource reports degraded requests; nil when there were none.
type GuardDegradedSource interface {
	GuardDegraded(ctx context.Context) *GuardDegraded
}

// AuditGuard reads degraded requests from the audit log in the state backend.
type AuditGuard struct {
	Store state.Store
	// Now is the clock; nil is time.Now.
	Now func() time.Time
}

// GuardDegraded implements [GuardDegradedSource]. An audit log it cannot read
// reports nothing: the state section says why.
func (g AuditGuard) GuardDegraded(ctx context.Context) *GuardDegraded {
	if g.Store == nil {
		return nil
	}
	now := time.Now
	if g.Now != nil {
		now = g.Now
	}
	var out *GuardDegraded
	err := g.Store.View(ctx, func(tx state.Tx) error {
		es, err := tx.QueryAudit(ctx, state.AuditQuery{Action: ActionGuardDegraded, Since: now().Add(-GuardDegradedWindow),
			Newest: true, Limit: guardDegradedScan})
		if err != nil || len(es) == 0 {
			return err
		}
		last := es[0]
		out = &GuardDegraded{Count: len(es), More: len(es) == guardDegradedScan, Last: last.Time.UTC(), LastAgent: last.Agent.ID,
			LastRepairs: atoi(last.Attrs["count"]), Limit: atoi(last.Attrs["limit"]), LastWithheld: atoi(last.Attrs["withheld"])}
		return nil
	})
	if err != nil {
		return nil
	}
	return out
}

func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

// guardFix is what to do about degraded requests.
const guardFix = "the guard repaired more places than redaction.guard.max-repairs; requests were sent redacted. " +
	"If this keeps happening, check which values the redactor misses (scrim audit log --action dataplane.guard_repair --since 24h " +
	"lists the references the guard had to repair) or raise redaction.guard.max-repairs"

// summary is one line about g.
func (g *GuardDegraded) summary() string {
	n := strconv.Itoa(g.Count)
	if g.More {
		n += "+"
	}
	noun, were := "requests", "were"
	if g.Count == 1 && !g.More {
		noun, were = "request", "was"
	}
	last := fmt.Sprintf("last %s from %s with %d repairs", when(g.Last), orDefault(g.LastAgent, "an unidentified agent"), g.LastRepairs)
	if g.Limit > 0 {
		last += fmt.Sprintf(" (limit %d)", g.Limit)
	}
	if g.LastWithheld > 0 {
		last += fmt.Sprintf(", %d values withheld", g.LastWithheld)
	}
	return fmt.Sprintf("%s %s in the last 24h needed more repairs than redaction.guard.max-repairs or had values withheld, "+
		"and %s sent redacted (%s)", n, noun, were, last)
}
