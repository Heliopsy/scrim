// SPDX-License-Identifier: AGPL-3.0-only

package app_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/app"
	"github.com/heliopsy/scrim/internal/gate"
	"github.com/heliopsy/scrim/internal/notify"
	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/stores"
)

func load(t *testing.T, env ...string) *app.App {
	t.Helper()
	var logs bytes.Buffer
	a, err := app.New(context.Background(), isolated(t, env...), &logs)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a
}

func TestRulesFileAndDenyAllWired(t *testing.T) {
	p := filepath.Join(t.TempDir(), "policy.yaml")
	rules := "rules:\n  - name: reads\n    decision: allow\n    when: op == \"store.read\"\n"
	if err := os.WriteFile(p, []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	req := policy.Request{Agent: policy.Agent{ID: "a", Kind: policy.IdentitySession}, Action: policy.ActionRead,
		Ref: stores.MustParseRef("bao://kv/x")}
	a := load(t, "SCRIM_POLICY_RULES_FILE="+p)
	if v := a.PolicyParts.Gate.Check(context.Background(), req, gate.Options{}); !v.Allowed() || v.Rule != "reads" {
		t.Fatalf("%+v", v)
	}
	a = load(t, "SCRIM_POLICY_RULES_FILE="+p, "SCRIM_POLICY_DENY_ALL=true")
	if v := a.PolicyParts.Gate.Check(context.Background(), req, gate.Options{}); v.Allowed() {
		t.Fatalf("deny-all from config ignored: %+v", v)
	}
	if d, _ := a.Policy.Decide(context.Background(), req); d.Effect != policy.Deny {
		t.Fatalf("engine under deny-all: %+v", d)
	}
}

func TestBadRulesFileFailsStartup(t *testing.T) {
	p := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(p, []byte("rules:\n  - name: x\n    decision: allow\n    when: op ==\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := app.New(context.Background(), isolated(t, "SCRIM_POLICY_RULES_FILE="+p), &bytes.Buffer{}); err == nil {
		t.Fatal("invalid rules accepted at start-up")
	}
}

// TestTerminalNotifierWritesToTheLog: the terminal notifier writes where
// the logs go, so a daemon `scrim run` hosts keeps its approval lines in its
// log file and out of the agent's terminal, and it is not counted among the
// notifiers that show approvals outside a terminal.
func TestTerminalNotifierWritesToTheLog(t *testing.T) {
	var logs bytes.Buffer
	a, err := app.New(context.Background(), isolated(t, "SCRIM_NOTIFY_DESKTOP_ENABLED=off"), &logs)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	if got := a.PolicyParts.OutsideNotifiers(); got == nil || len(got) != 0 {
		t.Errorf("outside notifiers: %#v, want none", got)
	}
	if err := a.Notifier.Notify(context.Background(), notify.Request{ApprovalID: "apr-log-1", ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "scrim: approval apr-log-1 pending") {
		t.Errorf("terminal notifier line not in the log stream:\n%s", logs.String())
	}
}

// TestAskersAreTheLinkNotifiers: entry links go to ntfy (and desktop), not
// to the terminal notifier, which writes to the log stream on its own.
func TestAskersAreTheLinkNotifiers(t *testing.T) {
	a, err := app.New(context.Background(), isolated(t, "SCRIM_NOTIFY_DESKTOP_ENABLED=off",
		"SCRIM_NOTIFY_NTFY_URL=http://127.0.0.1:9/", "SCRIM_NOTIFY_NTFY_TOPIC=scrim-test"), &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	got := a.PolicyParts.Askers()
	if len(got) != 1 {
		t.Fatalf("askers: %#v", got)
	}
	if n, ok := got[0].(notify.Notifier); !ok || n.Name() != "ntfy" {
		t.Fatalf("asker %#v", got[0])
	}
}
