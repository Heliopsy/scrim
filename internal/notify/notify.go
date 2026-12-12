// SPDX-License-Identifier: AGPL-3.0-only

// Package notify is the contract for approval notifiers (specs/
// policy-approvals "Notifiers"). The implementations are in the
// subpackages: ntfy, webhook, terminal and out-of-process plugins.
//
// A notifier only delivers. Decisions come back through scrim's own
// single-use signed links or `scrim approve`, never through the notifier's
// return value, so a notifier failure can never approve anything.
package notify

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/heliopsy/scrim/internal/policy"
)

// Request is what a notifier shows a human. It holds no value and no
// unredacted request body.
type Request struct {
	ApprovalID string
	Agent      policy.Agent
	// Summary is the policy request: action, reference, destination, tool.
	Summary   policy.Request
	Rule      string
	Reason    string
	ExpiresAt time.Time
	// ApproveURL and DenyURL are single-use signed decision links; empty
	// when the decision page is not reachable from the notifier.
	ApproveURL string
	DenyURL    string
}

// Notifier delivers approval requests.
type Notifier interface {
	// Name is the instance name from configuration.
	Name() string
	// Notify delivers r. It must return promptly; retries are the
	// notifier's own business within ctx.
	Notify(ctx context.Context, r Request) error
}

// Withdrawer is a notifier that can take back an approval request it
// showed. The approval service calls Withdraw once the approval is settled
// (by any channel), expires or is abandoned, so that nothing keeps offering
// buttons for it. It must not block and must ignore approvals it never
// showed.
type Withdrawer interface {
	Withdraw(approvalID string)
}

// Notice is a message to the human that asks for no decision, for example
// that an agent's approval requests are being refused. It holds no value.
type Notice struct {
	Agent policy.Agent
	Title string
	Body  string
}

// Noticer is a notifier that can show a [Notice].
type Noticer interface {
	Notice(ctx context.Context, n Notice) error
}

// ErrNoNoticer is returned by [Multi.Notice] when none of its notifiers shows
// notices.
var ErrNoNoticer = errors.New("notify: no notifier shows notices")

// Ask is a request for a human to enter a value on scrim's entry page
// (secret_ask_human). URL is the one-time entry link: a credential for that
// one entry, so it goes only to notifiers that show it to the human, never to
// the agent, a log or an audit entry.
type Ask struct {
	ID        string
	Agent     string
	Ref       string
	Prompt    string
	URL       string
	ExpiresAt time.Time
}

// Asker is a notifier that shows the human an [Ask] with its entry link.
type Asker interface {
	Ask(ctx context.Context, a Ask) error
}

// Multi delivers to every notifier and succeeds if at least one did, so one
// broken channel does not strand an approval. All failures are returned
// joined when none succeeded.
type Multi []Notifier

// Name implements [Notifier].
func (Multi) Name() string { return "multi" }

// Notify implements [Notifier].
func (m Multi) Notify(ctx context.Context, r Request) error {
	if len(m) == 0 {
		return errors.New("notify: no notifier configured")
	}
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)
	for _, n := range m {
		wg.Go(func() {
			if err := n.Notify(ctx, r); err != nil {
				mu.Lock()
				errs = append(errs, fmt.Errorf("notifier %s: %w", n.Name(), err))
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if len(errs) == len(m) {
		return errors.Join(errs...)
	}
	return nil
}

// Notice delivers n to every notifier that implements [Noticer] and succeeds
// if at least one did.
func (m Multi) Notice(ctx context.Context, n Notice) error {
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
		sent int
	)
	for _, x := range m {
		nc, ok := x.(Noticer)
		if !ok {
			continue
		}
		sent++
		wg.Go(func() {
			if err := nc.Notice(ctx, n); err != nil {
				mu.Lock()
				errs = append(errs, fmt.Errorf("notifier %s: %w", x.Name(), err))
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if sent == 0 {
		return ErrNoNoticer
	}
	if len(errs) == sent {
		return errors.Join(errs...)
	}
	return nil
}

// Recorder is a notifier that keeps what it was sent, for tests.
type Recorder struct {
	NotifierName string
	// Fail, if set, is returned by Notify after recording.
	Fail      error
	mu        sync.Mutex
	sent      []Request
	withdrawn []string
	notices   []Notice
	asks      []Ask
}

// Name implements [Notifier].
func (r *Recorder) Name() string {
	if r.NotifierName == "" {
		return "recorder"
	}
	return r.NotifierName
}

// Notify implements [Notifier].
func (r *Recorder) Notify(_ context.Context, req Request) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent = append(r.sent, req)
	return r.Fail
}

// Withdraw implements [Withdrawer].
func (r *Recorder) Withdraw(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.withdrawn = append(r.withdrawn, id)
}

// Withdrawn returns the approval IDs withdrawn, in order.
func (r *Recorder) Withdrawn() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.withdrawn...)
}

// Notice implements [Noticer].
func (r *Recorder) Notice(_ context.Context, n Notice) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.notices = append(r.notices, n)
	return nil
}

// Notices returns the notices shown, in order.
func (r *Recorder) Notices() []Notice {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Notice(nil), r.notices...)
}

// Ask implements [Asker].
func (r *Recorder) Ask(_ context.Context, a Ask) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.asks = append(r.asks, a)
	return r.Fail
}

// Asks returns the asks shown, in order.
func (r *Recorder) Asks() []Ask {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Ask(nil), r.asks...)
}

// Sent returns a copy of what was delivered.
func (r *Recorder) Sent() []Request {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Request(nil), r.sent...)
}
