// SPDX-License-Identifier: AGPL-3.0-only

package approval

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/heliopsy/scrim/internal/notify"
	"github.com/heliopsy/scrim/internal/ratelimit"
	"github.com/heliopsy/scrim/internal/state"
)

// AbandonedBy is DecidedBy of an approval that expired because every
// request waiting on it went away before a decision (specs/policy-approvals
// "An approval nobody waits on is abandoned").
const AbandonedBy = "scrim:abandoned"

// limitNoticeEvery bounds how often one agent's refused approval requests
// are announced while they keep being refused.
const limitNoticeEvery = 10 * time.Minute

// Held is one waiting request's place on a pending approval. Requests that
// would ask the same question (same agent and session, action, reference,
// destination and rule) share one approval and one notification
// (specs/policy-approvals "Identical requests share one approval"). Release
// it when the request stops waiting, whatever the outcome.
type Held struct {
	// Approval is the approval the request waits on.
	Approval *state.Approval
	// Joined is true when the request joined an approval another request
	// had already asked.
	Joined bool

	s    *Service
	e    *holdEntry
	once sync.Once
}

// holdEntry is a pending approval and how many requests wait on it.
type holdEntry struct {
	id      string
	waiters int
}

// Wait is [Service.Wait] for the held approval.
func (h *Held) Wait(ctx context.Context) (state.Approval, error) {
	return h.s.Wait(ctx, h.Approval.ID)
}

// Release says the request stopped waiting. When it was the last request
// waiting on a still pending approval, the approval is abandoned: marked
// expired by [AbandonedBy], so that approving it later cannot look as if it
// released anything, and its notifications are withdrawn. Calling it again
// does nothing.
func (h *Held) Release() {
	h.once.Do(func() {
		s := h.s
		s.mu.Lock()
		h.e.waiters--
		last := h.e.waiters == 0
		if last {
			for k, e := range s.holds {
				if e == h.e {
					delete(s.holds, k)
				}
			}
		}
		s.mu.Unlock()
		if last {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := s.abandon(ctx, h.e.id); err != nil {
				s.o.Log.Warn("abandoning an approval nobody waits on failed", "approval", h.e.id, "err", err)
			}
		}
	})
}

// holdKey is what makes two requests ask the same question.
func holdKey(r Request) string {
	p := r.Policy
	return strings.Join([]string{p.Agent.ID, p.Agent.Session, string(p.Agent.Kind), string(p.Action), p.Ref.String(),
		p.GrantRef.String(), p.Host, p.Method, p.Tool, p.Command, r.Decision.Rule}, "\x00")
}

// coalesces reports whether requests like r share approvals: egress only,
// where "allow once" is about the value or connection and its destination.
// Tool calls and secret uses carry inputs a shared approval would hide.
func coalesces(r Request) bool { return r.Policy.Action.IsEgress() }

// Hold creates the approval for r or, for an egress request, joins the
// pending approval an identical request already waits on. Joining checks
// no rate limit and sends no notification. The caller waits with
// [Held.Wait] and must call [Held.Release].
func (s *Service) Hold(ctx context.Context, r Request) (*Held, error) {
	if !coalesces(r) {
		a, err := s.Create(ctx, r)
		if err != nil {
			return nil, err
		}
		e := &holdEntry{id: a.ID, waiters: 1}
		return &Held{Approval: a, s: s, e: e}, nil
	}
	key := holdKey(r)
	// Creating under the lock keeps two identical requests from asking
	// twice; Create returns once the approval is stored.
	s.holdMu.Lock()
	defer s.holdMu.Unlock()
	s.mu.Lock()
	e := s.holds[key]
	if e != nil {
		e.waiters++
	}
	s.mu.Unlock()
	if e != nil {
		a, err := s.get(ctx, e.id)
		if err == nil && a.Status == state.ApprovalPending && s.o.Now().Before(a.ExpiresAt) {
			return &Held{Approval: a, Joined: true, s: s, e: e}, nil
		}
		// Not joining. This request was counted as a waiter, so it leaves
		// like one: when the others already left, the approval is
		// abandoned (Release); while others wait it stays shared.
		leave := &Held{s: s, e: e}
		if ctx.Err() != nil {
			leave.Release()
			return nil, ctx.Err()
		}
		// Settled or unreadable under us: unshare it and ask again.
		s.mu.Lock()
		if s.holds[key] == e {
			delete(s.holds, key)
		}
		s.mu.Unlock()
		leave.Release()
	}
	a, err := s.Create(ctx, r)
	if err != nil {
		return nil, err
	}
	e = &holdEntry{id: a.ID, waiters: 1}
	s.mu.Lock()
	s.holds[key] = e
	s.mu.Unlock()
	return &Held{Approval: a, s: s, e: e}, nil
}

// abandon marks a pending approval nobody waits on as expired by
// [AbandonedBy]. An approval that is no longer pending is left alone.
func (s *Service) abandon(ctx context.Context, id string) error {
	now := s.o.Now()
	var a *state.Approval
	err := state.Apply(ctx, s.o.State, func(tx state.Tx) (state.Change, error) {
		var err error
		a, err = tx.GetApproval(ctx, id)
		if err != nil {
			return state.Change{}, err
		}
		if a.Status != state.ApprovalPending {
			return state.Change{}, errNoop
		}
		if err := tx.DecideApproval(ctx, id, state.ApprovalExpired, AbandonedBy, now); err != nil {
			return state.Change{}, err
		}
		a.Status, a.DecidedAt, a.DecidedBy = state.ApprovalExpired, now, AbandonedBy
		e := s.entry(a, ActionAbandoned, "scrim", now, "", nil)
		e.Reason = "every request waiting on it went away before a decision"
		return state.Change{Audit: e, Events: []state.Event{{Kind: EventDecided, Subject: id, Time: now}}}, nil
	})
	if errors.Is(err, errNoop) || errors.Is(err, state.ErrConflict) || errors.Is(err, state.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("approval: abandon: %w", err)
	}
	s.observe(a, "abandoned")
	s.settledHere(id)
	return nil
}

// settledHere wakes the waiters of an approval that just left pending and
// withdraws its notifications.
func (s *Service) settledHere(id string) {
	s.wake(id)
	s.withdraw(id)
}

// withdraw tells every notifier that can take a request back that approval
// id no longer needs a decision. It never blocks.
func (s *Service) withdraw(id string) {
	for _, n := range s.o.Notifiers {
		if w, ok := n.(notify.Withdrawer); ok {
			w.Withdraw(id)
		}
	}
}

// limited announces, at most once per agent every limitNoticeEvery, that
// the agent's approval requests are being refused by the rate limit:
// otherwise they are denied with nothing shown to the human.
func (s *Service) limited(r Request, cause *ratelimit.LimitedError) {
	agent := r.Policy.Agent
	now := s.o.Now()
	s.mu.Lock()
	last, seen := s.limitNoticed[agent.ID]
	if seen && now.Sub(last) < limitNoticeEvery {
		s.mu.Unlock()
		return
	}
	s.limitNoticed[agent.ID] = now
	s.mu.Unlock()
	n := notify.Notice{
		Agent: agent,
		Title: "scrim: approval requests of " + agent.ID + " are being refused",
		Body: fmt.Sprintf("%s asked for more approvals than ratelimit.approvals allows (%s). "+
			"New requests that need an approval are refused without asking until the limit allows more. "+
			"Answer Always on an approval to stop it asking again, or raise ratelimit.approvals.burst and ratelimit.approvals.rate.",
			agent.ID, cause.Error()),
	}
	s.o.Log.Warn("approval requests refused by the rate limit; the human was told once", "agent", agent.ID, "err", cause)
	for _, nt := range s.o.Notifiers {
		no, ok := nt.(notify.Noticer)
		if !ok {
			continue
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := no.Notice(ctx, n); err != nil {
				s.o.Log.Warn("rate limit notice failed", "notifier", nt.Name(), "err", err)
			}
		}()
	}
}
