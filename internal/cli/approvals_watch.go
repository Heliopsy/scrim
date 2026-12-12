// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/heliopsy/scrim/internal/approval"
	"github.com/heliopsy/scrim/internal/breakglass"
	"github.com/heliopsy/scrim/internal/policy"
)

// watchCommand is `scrim approvals watch`: it shows each new pending approval
// of the caller's own scrim run sessions and asks for the answer in its own
// terminal (specs/policy-approvals "Answering approvals from a terminal").
// It is the prompt for sessions without desktop buttons: over ssh, without
// a notification server, or with run.network open.
func watchCommand(e *Env) *cobra.Command {
	var (
		all      bool
		noPrompt bool
		interval time.Duration
	)
	c := &cobra.Command{
		Use:   "watch",
		Short: "Show new pending approvals as they come and answer them here",
		Long: "Shows each new pending approval of your own scrim run sessions and asks for the answer: " +
			"y allows it once, a allows it always (egress only), n denies it, s or an empty line skips it. " +
			"Run it in a terminal of its own, not the agent's. With --no-prompt, or when its input ends, " +
			"it only prints the approvals and the commands that decide them. It runs until interrupted.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cl, err := adminClient(cmd.Context(), e)
			if err != nil {
				return err
			}
			w := &watcher{cl: cl, out: &outWriter{w: e.Stdout}, all: all}
			if !noPrompt && e.Stdin != nil {
				w.in = bufio.NewReader(e.Stdin)
			}
			return w.run(cmd.Context(), interval)
		},
	}
	c.Flags().BoolVar(&all, "all", false, "every pending approval, not only those of your own scrim run sessions")
	c.Flags().BoolVar(&noPrompt, "no-prompt", false, "print the approvals without asking for answers")
	c.Flags().DurationVar(&interval, "interval", time.Second, "how often to look for new approvals")
	return c
}

type watcher struct {
	cl   *approval.Client
	out  *outWriter
	in   *bufio.Reader
	all  bool
	seen map[string]bool
}

func (w *watcher) pending(ctx context.Context) ([]approval.ApprovalView, error) {
	if w.all {
		return w.cl.ListApprovals(ctx, "pending", "")
	}
	return w.cl.OwnPending(ctx)
}

func (w *watcher) run(ctx context.Context, every time.Duration) error {
	w.seen = map[string]bool{}
	w.out.f("watching for approvals; Ctrl-C to stop\n")
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		as, err := w.pending(ctx)
		if err != nil && ctx.Err() == nil {
			return err
		}
		for _, a := range as {
			if w.seen[a.ID] {
				continue
			}
			w.seen[a.ID] = true
			if err := w.one(ctx, a); err != nil {
				return err
			}
		}
		if w.out.err != nil {
			return w.out.err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// one shows approval a and, when it prompts, decides it with the answer.
func (w *watcher) one(ctx context.Context, a approval.ApprovalView) error {
	egress := a.Action == string(policy.ActionEgress) || a.Action == string(policy.ActionEgressRaw)
	left := max(time.Until(a.ExpiresAt).Round(time.Second), 0)
	w.out.f("approval %s: %s, %s left\n", a.ID, describe(a), left)
	if w.in == nil {
		w.out.f("  scrim approve %s\n", a.ID)
		if egress {
			w.out.f("  scrim approve --always %s\n", a.ID)
		}
		w.out.f("  scrim deny %s\n", a.ID)
		return nil
	}
	for {
		if egress {
			w.out.f("  allow [y]once, [a]lways, [n] deny, [s]kip? ")
		} else {
			w.out.f("  [y] allow, [n] deny, [s]kip? ")
		}
		line, err := w.in.ReadString('\n')
		if err != nil && line == "" {
			if errors.Is(err, io.EOF) {
				w.out.f("\ninput ended; only printing approvals from now on\n")
				w.in = nil
				return nil
			}
			return err
		}
		var body approval.DecideBody
		approve := false
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "y", "yes":
			approve = true
		case "a", "always":
			if !egress {
				w.out.f("  always applies to egress approvals only\n")
				continue
			}
			approve, body.Always = true, true
		case "n", "no":
		case "", "s", "skip":
			return nil
		default:
			continue
		}
		res, err := w.cl.DecideWith(ctx, a.ID, approve, body, 0)
		var apiErr *approval.APIError
		switch {
		case err == nil:
			w.out.f("  %s %s\n", res.Approval.ID, res.Approval.Status)
			if res.GrantID != "" && body.Always {
				w.out.f("  grant %s, without expiry (revoke it with scrim grants revoke %s)\n", res.GrantID, res.GrantID)
			}
			return nil
		case errors.Is(err, approval.ErrSettled), errors.Is(err, approval.ErrExpired):
			w.out.f("  approval %s is no longer pending: %v\n", a.ID, err)
			return nil
		case errors.As(err, &apiErr) && apiErr.Status == http.StatusBadRequest:
			// Always that can leave no grant: the approval is still
			// pending, so ask again.
			w.out.f("  %v\n", err)
			continue
		case errors.Is(err, breakglass.ErrActive):
			w.out.f("  break-glass deny-all is active; nothing can be approved\n")
			return nil
		default:
			return fmt.Errorf("deciding approval %s: %w", a.ID, err)
		}
	}
}
