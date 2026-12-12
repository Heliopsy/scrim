// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"bytes"
	"fmt"
	"io"
	"sync"
)

// holdLimit bounds what a TerminalHold keeps while the agent runs; more is
// counted and dropped.
const holdLimit = 256 << 10

// TerminalHold is scrim run's own output stream: its notices, warnings and
// log lines. While the agent runs it owns the terminal, often with a
// full-screen interface that any line written under it corrupts, so the
// hold keeps everything written meanwhile and writes it out once the agent
// has exited (specs/policy-approvals "Session approvals while the agent owns
// the terminal"). Outside that window it writes straight through. The
// agent's own streams never pass through it.
type TerminalHold struct {
	mu      sync.Mutex
	w       io.Writer
	held    bool
	buf     bytes.Buffer
	dropped int
}

// NewTerminalHold returns a hold that writes to w.
func NewTerminalHold(w io.Writer) *TerminalHold {
	if w == nil {
		w = io.Discard
	}
	return &TerminalHold{w: w}
}

// Write implements io.Writer. While held, p is kept; it never fails then.
func (h *TerminalHold) Write(p []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.held {
		return h.w.Write(p)
	}
	n := len(p)
	if room := max(holdLimit-h.buf.Len(), 0); n > room {
		h.dropped += n - room
		p = p[:room]
	}
	h.buf.Write(p)
	return n, nil
}

// hold starts keeping writes.
func (h *TerminalHold) hold() {
	h.mu.Lock()
	h.held = true
	h.mu.Unlock()
}

// release writes out what was kept and writes straight through again.
func (h *TerminalHold) release() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.held {
		return
	}
	h.held = false
	_, _ = h.buf.WriteTo(h.w)
	if h.dropped > 0 {
		_, _ = fmt.Fprintf(h.w, "scrim run: %d more bytes of messages written while the agent ran were dropped\n", h.dropped)
		h.dropped = 0
	}
}
