// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/heliopsy/scrim/internal/localapi"
)

// promptApprovals prints each approval the session's requests wait on, once,
// with the commands that decide it, until ctx ends (specs/policy-approvals
// "Session terminal prompt"). It is the prompt that needs no notifier: the
// user sees it in the terminal scrim run was started from. A daemon too old
// to list them, or a failed call, prints nothing.
func (p *Prepared) promptApprovals(ctx context.Context, every time.Duration) {
	seen := map[string]bool{}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		as, err := p.client.SessionApprovals(ctx)
		if err == nil {
			for _, a := range as {
				if seen[a.ID] {
					continue
				}
				seen[a.ID] = true
				p.opts.say("%s", approvalPrompt(a))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// approvalPrompt is the text for one pending approval: what waits, and how
// to answer.
func approvalPrompt(a localapi.PendingApproval) string {
	var what string
	switch a.Action {
	case "egress":
		what = fmt.Sprintf("a request to %s carries the value of %s", a.Host, a.Ref)
	case "egress.raw":
		what = "a connection scrim cannot read to " + strings.TrimPrefix(a.Ref, "connection://")
	default:
		what = a.Action
		if a.Ref != "" {
			what += " " + a.Ref
		}
		if a.Host != "" {
			what += " toward " + a.Host
		}
		if a.Tool != "" {
			what += " " + a.Tool
		}
	}
	left := max(time.Until(a.ExpiresAt).Round(time.Second), 0)
	var b strings.Builder
	fmt.Fprintf(&b, "approval %s: %s (rule %s, %s left)\n", a.ID, what, a.Rule, left)
	if a.Always {
		fmt.Fprintf(&b, "  allow once:   scrim approve %s\n  allow always: scrim approve --always %s\n", a.ID, a.ID)
	} else {
		fmt.Fprintf(&b, "  allow: scrim approve %s\n", a.ID)
	}
	fmt.Fprintf(&b, "  deny:  scrim deny %s", a.ID)
	return b.String()
}
