// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/heliopsy/scrim/internal/localapi"
)

// notifierDesktop is the desktop notifier's name in a minted session's
// approval notifiers.
const notifierDesktop = "desktop"

// approvalNotice is the line scrim run prints before the agent starts about
// where the session's approvals show (specs/policy-approvals "Session
// approvals while the agent owns the terminal"). notifiers are the daemon's
// notifiers that show approvals outside a terminal; nil when the daemon does
// not say. A desktop notification is the prompt, so with one there is
// nothing to say. Without one the line says how to answer from another
// terminal: nothing is written into the agent's terminal while it runs.
func approvalNotice(notifiers []string) string {
	if slices.Contains(notifiers, notifierDesktop) {
		return ""
	}
	line := "approvals: no desktop notifications, and nothing is printed here while the agent runs; "
	if len(notifiers) > 0 {
		line += "they go to " + strings.Join(notifiers, ", ") + ", or "
	}
	return line + "answer them from another terminal with scrim approvals list, then scrim approve <id> or scrim deny <id>"
}

// approvalLog records the approvals the session's requests waited on while
// the agent ran, for the summary printed after it exits. It never writes to
// the terminal itself.
type approvalLog struct {
	mu   sync.Mutex
	seen map[string]bool
	all  []localapi.PendingApproval
}

// add records as, keeping the first sighting of each approval.
func (l *approvalLog) add(as []localapi.PendingApproval) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen == nil {
		l.seen = map[string]bool{}
	}
	for _, a := range as {
		if l.seen[a.ID] {
			continue
		}
		l.seen[a.ID] = true
		l.all = append(l.all, a)
	}
}

// list returns the recorded approvals in the order they were first seen.
func (l *approvalLog) list() []localapi.PendingApproval {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.all)
}

// watchApprovals records each approval the session's requests wait on until
// ctx ends. A daemon too old to list them, or a failed call, records
// nothing.
func (p *Prepared) watchApprovals(ctx context.Context, every time.Duration, l *approvalLog) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if as, err := p.client.SessionApprovals(ctx); err == nil {
			l.add(as)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// approvalSummary is what scrim run prints after the agent exits about the
// approvals asked while it ran: a header and one line each, or nothing when
// none was asked.
func approvalSummary(as []localapi.PendingApproval) []string {
	if len(as) == 0 {
		return nil
	}
	head := fmt.Sprintf("%d approvals were asked while the agent ran:", len(as))
	if len(as) == 1 {
		head = "1 approval was asked while the agent ran:"
	}
	out := []string{head}
	for _, a := range as {
		out = append(out, fmt.Sprintf("  %s: %s (rule %s)", a.ID, approvalWhat(a), a.Rule))
	}
	return out
}

// approvalWhat says what an approval was asked for.
func approvalWhat(a localapi.PendingApproval) string {
	switch a.Action {
	case "egress":
		return fmt.Sprintf("a request to %s carries the value of %s", a.Host, a.Ref)
	case "egress.raw":
		return "a connection scrim cannot read to " + strings.TrimPrefix(a.Ref, "connection://")
	}
	what := a.Action
	if a.Ref != "" {
		what += " " + a.Ref
	}
	if a.Host != "" {
		what += " toward " + a.Host
	}
	if a.Tool != "" {
		what += " " + a.Tool
	}
	return what
}

// askSummary is what scrim run prints after the agent exits about the
// secret_ask_human requests still open: each value asked for with its
// one-time entry link, or nothing when none is open. While the agent runs
// the links go only to the daemon's notifiers (desktop, ntfy, its log).
func askSummary(as []localapi.PendingAsk) []string {
	if len(as) == 0 {
		return nil
	}
	head := fmt.Sprintf("%d values the agent asked you for are still waiting:", len(as))
	if len(as) == 1 {
		head = "1 value the agent asked you for is still waiting:"
	}
	out := []string{head}
	for _, a := range as {
		out = append(out, fmt.Sprintf("  %s (%s): enter it at %s (one-time link, expires %s)",
			a.Ref, a.Prompt, a.URL, a.ExpiresAt.Local().Format(time.Kitchen)))
	}
	return out
}

// openAsks returns the session's open entry links, or nothing when the
// daemon cannot say (too old, or gone).
func (p *Prepared) openAsks(ctx context.Context) []localapi.PendingAsk {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	as, err := p.client.SessionAsks(ctx)
	if err != nil {
		return nil
	}
	return as
}
