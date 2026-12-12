// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/audit"
	"github.com/heliopsy/scrim/internal/state"
	"github.com/heliopsy/scrim/internal/testing/fakeprovider"
)

// TestGuardLimitSendsRepairedEndToEnd is the reported case on the real data plane at the
// default limit: a tool result that writes the value 69 times in a form only the guard reads
// (reversed, as `rev .env` prints it), so the guard needs 69 repairs, more than its limit of 64.
// The request used to be refused ("too many places needed repair (69, limit 64)") and so did
// every later turn of the conversation. Now it is sent repaired: the provider gets valid JSON
// with no form of the value and no scrim header, the next turn resends the first as the same
// bytes (prompt cache hit) and is not degraded again under the same snapshot, a resend gets the
// same bytes, and the audit log has a dataplane.guard_degraded entry with the count and the limit.
func TestGuardLimitSendsRepairedEndToEnd(t *testing.T) {
	bin := realDataPlane(t)
	fake := fakeprovider.New(fakeprovider.Options{})
	up := httptest.NewServer(fake)
	defer up.Close()

	token := seed(t, "tok-")
	h := newHarness(t, token)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	d := h.startReal(t, ctx, bin, up.URL)

	r := []byte(token)
	slices.Reverse(r)
	hidden := string(r)
	var page strings.Builder
	for i := range 69 {
		page.WriteString("Page ")
		page.WriteString(strings.Repeat(" ", i%3))
		page.WriteString("Applicant:   " + hidden + "      Ref: 0000\n")
	}
	toolResult := map[string]any{"role": "user", "content": []any{map[string]any{
		"type": "tool_result", "tool_use_id": "toolu_1", "content": page.String(),
	}}}
	turn := func(messages ...any) string {
		b, err := json.Marshal(map[string]any{"model": "claude-sonnet-4-5", "max_tokens": 64, "messages": messages})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	// The first turn, the next turn (which resends the first), and the next turn again.
	next := turn(toolResult,
		map[string]any{"role": "assistant", "content": "Read the pages."},
		map[string]any{"role": "user", "content": "go on"})
	for i, body := range []string{turn(toolResult), next, next} {
		if code := sendMessages(t, ctx, d, body); code != http.StatusOK {
			t.Fatalf("request %d: status %d\n%s", i, code, h.logs.String())
		}
	}
	ex := fake.Exchanges()
	if len(ex) != 3 {
		t.Fatalf("provider saw %d requests", len(ex))
	}
	for i, e := range ex {
		lower := strings.ToLower(string(e.Body))
		if strings.Contains(lower, strings.ToLower(token)) || strings.Contains(lower, strings.ToLower(hidden)) {
			t.Fatalf("request %d: the provider received the value", i)
		}
		if !json.Valid(e.Body) {
			t.Fatalf("request %d: invalid JSON reached the provider", i)
		}
		for k := range e.Header {
			if strings.HasPrefix(strings.ToLower(k), "x-scrim") {
				t.Fatalf("request %d: scrim header %s reached the provider", i, k)
			}
		}
	}
	if !bytes.Equal(ex[1].Body, ex[2].Body) {
		t.Fatal("a resend reached the provider as different bytes")
	}
	// The first turn's messages reach the provider as the same bytes in the next turn, so its
	// prompt cache keeps working.
	if ex[0].PromptBytes == 0 || ex[1].CachedBytes < ex[0].PromptBytes {
		t.Fatalf("the next turn missed the provider's prompt cache: %d cached, first turn %d bytes", ex[1].CachedBytes, ex[0].PromptBytes)
	}
	if strings.Contains(h.logs.String(), token) {
		t.Fatal("the value reached the log")
	}
	// One entry per snapshot: a new snapshot (the store refreshed while the test ran) starts
	// with no memory of the parts it repaired, and counts the first turn once more.
	eventually(t, "the degraded audit entry", func() bool {
		var found bool
		_ = d.App().State.View(ctx, func(tx state.Tx) error {
			es, err := tx.QueryAudit(ctx, state.AuditQuery{Action: "dataplane.guard_degraded"})
			snaps := map[string]bool{}
			found = err == nil && len(es) >= 1
			for _, e := range es {
				found = found && e.Outcome == audit.OutcomeOK && e.Attrs["count"] == "69" &&
					e.Attrs["limit"] == "64" && !snaps[e.Attrs["snapshot"]]
				snaps[e.Attrs["snapshot"]] = true
			}
			return nil
		})
		return found
	})
}
