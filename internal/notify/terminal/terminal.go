// SPDX-License-Identifier: AGPL-3.0-only

// Package terminal is the notifier for approvals decided at a terminal: it
// writes one line per approval to the control plane's log stream, naming the
// commands that decide it. `scrim approvals list` shows the same pending
// approvals from any shell.
package terminal

import (
	"context"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/notify"
)

// Enabled turns the terminal notifier on.
var Enabled = config.Register(config.Spec[bool]{
	Key:     "notify.terminal.enabled",
	Default: true,
	Description: "Print each approval request with its scrim approve and scrim deny commands to the control plane's log stream: " +
		"its terminal under scrim proxy, the run-daemon.log file of a daemon scrim run starts, never the terminal of an agent scrim run started.",
})

// Notifier writes approval lines to W.
type Notifier struct {
	mu sync.Mutex
	W  io.Writer
}

// Name implements notify.Notifier.
func (*Notifier) Name() string { return "terminal" }

// Notify implements notify.Notifier.
func (n *Notifier) Notify(_ context.Context, r notify.Request) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	left := time.Until(r.ExpiresAt).Round(time.Second)
	always := ""
	if r.Summary.Action.IsEgress() {
		always = fmt.Sprintf("  scrim approve --always %s\n", r.ApprovalID)
	}
	_, err := fmt.Fprintf(n.W, "scrim: approval %s pending (%s, rule %s, expires in %s)\n  scrim approve %s\n%s  scrim deny %s\n",
		r.ApprovalID, notify.Title(r), r.Rule, left, r.ApprovalID, always, r.ApprovalID)
	return err
}

// Notice implements notify.Noticer: one line.
func (n *Notifier) Notice(_ context.Context, no notify.Notice) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	_, err := fmt.Fprintf(n.W, "%s: %s\n", no.Title, no.Body)
	return err
}
