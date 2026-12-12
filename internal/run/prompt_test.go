// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/localapi"
)

func TestApprovalWhat(t *testing.T) {
	for _, c := range []struct {
		a    localapi.PendingApproval
		want string
	}{
		{localapi.PendingApproval{Action: "egress", Ref: "project://app/.env#PGPASSWORD", Host: "paste.example"},
			"a request to paste.example carries the value of project://app/.env#PGPASSWORD"},
		{localapi.PendingApproval{Action: "egress.raw", Ref: "connection://git.example:22", Host: "git.example"},
			"a connection scrim cannot read to git.example:22"},
		{localapi.PendingApproval{Action: "inject", Ref: "bao://kv/x", Host: "api.example"}, "inject bao://kv/x toward api.example"},
	} {
		if got := approvalWhat(c.a); got != c.want {
			t.Errorf("%s: %q, want %q", c.a.Action, got, c.want)
		}
	}
}

// TestApprovalNotice: with a desktop notifier nothing is said, the
// notification being the prompt; without one the line before the agent
// starts says how to answer from another terminal, and names the other
// notifiers when there are some.
func TestApprovalNotice(t *testing.T) {
	if got := approvalNotice([]string{"ntfy", "desktop"}); got != "" {
		t.Errorf("desktop: %q, want nothing", got)
	}
	for _, n := range [][]string{nil, {}} {
		got := approvalNotice(n)
		for _, want := range []string{"no desktop notifications", "another terminal", "scrim approvals list", "scrim approve <id>", "nothing is printed here"} {
			if !strings.Contains(got, want) {
				t.Errorf("%v: missing %q in %q", n, want, got)
			}
		}
	}
	if got := approvalNotice([]string{"ntfy", "webhook"}); !strings.Contains(got, "they go to ntfy, webhook, or answer") || !strings.Contains(got, "scrim approve <id>") {
		t.Errorf("other notifiers: %q", got)
	}
}

func TestApprovalSummary(t *testing.T) {
	if got := approvalSummary(nil); got != nil {
		t.Errorf("none asked: %q", got)
	}
	var l approvalLog
	a := localapi.PendingApproval{ID: "a1", Action: "egress.raw", Ref: "connection://git.example:2222", Rule: "default"}
	l.add([]localapi.PendingApproval{a})
	l.add([]localapi.PendingApproval{a, {ID: "a2", Action: "egress", Ref: "env://X", Host: "h.example", Rule: "r"}})
	got := approvalSummary(l.list())
	if len(got) != 3 || !strings.HasPrefix(got[0], "2 approvals were asked") ||
		got[1] != "  a1: a connection scrim cannot read to git.example:2222 (rule default)" || !strings.Contains(got[2], "a2:") {
		t.Errorf("summary:\n%s", strings.Join(got, "\n"))
	}
	if one := approvalSummary(l.list()[:1]); !strings.HasPrefix(one[0], "1 approval was asked") {
		t.Errorf("one: %q", one[0])
	}
}

func TestAskSummary(t *testing.T) {
	if got := askSummary(nil); got != nil {
		t.Fatalf("no asks: %q", got)
	}
	exp := time.Date(2026, 12, 12, 15, 4, 0, 0, time.Local)
	got := askSummary([]localapi.PendingAsk{{ID: "ask_1", Agent: "claude", Ref: "bao://kv/agents/x", Prompt: "token for CI",
		URL: "http://127.0.0.1:1/entry/t", ExpiresAt: exp}})
	want := []string{
		"1 value the agent asked you for is still waiting:",
		"  bao://kv/agents/x (token for CI): enter it at http://127.0.0.1:1/entry/t (one-time link, expires 3:04PM)",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got %q", got)
	}
}

func TestTerminalHold(t *testing.T) {
	var out bytes.Buffer
	h := NewTerminalHold(&out)
	_, _ = h.Write([]byte("before\n"))
	h.hold()
	if n, err := h.Write([]byte("during\n")); n != 7 || err != nil {
		t.Fatalf("held write: %d, %v", n, err)
	}
	if out.String() != "before\n" {
		t.Fatalf("written while held: %q", out.String())
	}
	big := bytes.Repeat([]byte("x"), holdLimit)
	if n, err := h.Write(big); n != len(big) || err != nil {
		t.Fatalf("over the limit: %d, %v", n, err)
	}
	h.release()
	if !strings.HasPrefix(out.String(), "before\nduring\n") || !strings.Contains(out.String(), "7 more bytes of messages written while the agent ran were dropped") {
		t.Errorf("after release: %q...", out.String()[:40])
	}
	out.Reset()
	_, _ = h.Write([]byte("after\n"))
	h.release()
	if out.String() != "after\n" {
		t.Errorf("released hold: %q", out.String())
	}
}

// TestRunWritesNothingWhileTheAgentRuns: an approval raised while the
// agent runs reaches the agent's terminal neither as a prompt nor as any
// other line of scrim run's; without a desktop notifier the line before the
// start says how to answer, and the summary after the exit names it.
func TestRunWritesNothingWhileTheAgentRuns(t *testing.T) {
	for _, c := range []struct {
		name      string
		notifiers []string
		told      bool
	}{
		{"desktop", []string{"desktop"}, false},
		{"no desktop", []string{}, true},
		{"older daemon", nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, false)
			h.api.API.ApprovalNotifiers = c.notifiers
			pending := localapi.PendingApproval{ID: "apr-held-1", Action: "egress.raw", Ref: "connection://git.example:2222",
				Host: "git.example", Rule: "default", Always: true, ExpiresAt: time.Now().Add(time.Minute)}
			h.api.API.SessionApprovals = func(context.Context, string) ([]localapi.PendingApproval, error) {
				return []localapi.PendingApproval{pending}, nil
			}
			// An entry link still open when the agent exits is shown after
			// the exit, whatever else showed it.
			h.api.API.SessionAsks = func(context.Context, string) ([]localapi.PendingAsk, error) {
				return []localapi.PendingAsk{{ID: "ask_1", Ref: "bao://kv/agents/x", Prompt: "token for CI",
					URL: "http://127.0.0.1:1/entry/link-token", ExpiresAt: time.Now().Add(time.Minute)}}, nil
			}
			// One stream for the agent and scrim run, as on a terminal.
			var term syncBuf
			err := Run(context.Background(), Options{
				Command: []string{selfAgent(t)}, Environ: baseEnv(t, envAgent+"=terminal"),
				Daemon: h.daemon(), Stdout: &term, Stderr: &term, RuntimeDir: t.TempDir(),
			})
			if err != nil {
				t.Fatalf("run: %v\n%s", err, term.String())
			}
			s := term.String()
			start, end := strings.Index(s, "AGENT-START\n"), strings.Index(s, "AGENT-END\n")
			if start < 0 || end < start {
				t.Fatalf("agent markers missing:\n%s", s)
			}
			before, during, after := s[:start], s[start+len("AGENT-START\n"):end], s[end+len("AGENT-END\n"):]
			if during != "" {
				t.Errorf("written into the agent's terminal while it ran: %q", during)
			}
			if got := strings.Contains(before, "no desktop notifications"); got != c.told {
				t.Errorf("notice before the start: %v, want %v\n%s", got, c.told, before)
			}
			if got := strings.Contains(after, "apr-held-1: a connection scrim cannot read to git.example:2222"); got != c.told {
				t.Errorf("summary after the exit: %v, want %v\n%s", got, c.told, after)
			}
			if !strings.Contains(after, "bao://kv/agents/x") || !strings.Contains(after, "http://127.0.0.1:1/entry/link-token") {
				t.Errorf("open entry link not shown after the exit:\n%s", after)
			}
		})
	}
}
