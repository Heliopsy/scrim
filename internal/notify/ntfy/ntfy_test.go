// SPDX-License-Identifier: AGPL-3.0-only

package ntfy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/notify"
	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/secret"
	"github.com/heliopsy/scrim/internal/stores"
)

func request(links bool) notify.Request {
	r := notify.Request{
		ApprovalID: "a1b2",
		Agent:      policy.Agent{ID: "claude-laptop", Kind: policy.IdentitySession},
		Summary: policy.Request{Action: policy.ActionInject, Ref: stores.MustParseRef("bao://kv/agents/github"),
			Host: "api.github.com", Method: "POST", Path: "/repos/a/b/issues?access_token=⟦scrim:github:00ff⟧"},
		Rule: "github-write", Reason: "writes need a human", ExpiresAt: time.Date(2026, 11, 20, 12, 2, 0, 0, time.UTC),
	}
	if links {
		r.ApproveURL = "https://scrim.example/v1/approvals/a1b2/decide?t=approve-token"
		r.DenyURL = "https://scrim.example/v1/approvals/a1b2/decide?t=deny-token"
	}
	return r
}

func TestPublishWithButtons(t *testing.T) {
	var got Message
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &got); err != nil {
			t.Error(err)
		}
		_, _ = io.WriteString(w, `{"id":"x"}`)
	}))
	defer srv.Close()
	n, err := New(Options{URL: srv.URL, Topic: "scrim-approvals", Token: secret.FromString("tk_test")})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Notify(context.Background(), request(true)); err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer tk_test" {
		t.Fatalf("auth %q", auth)
	}
	if got.Topic != "scrim-approvals" || !strings.Contains(got.Title, "claude-laptop") || len(got.Actions) != 3 {
		t.Fatalf("message %+v", got)
	}
	a := got.Actions[0]
	if a.Action != "http" || a.Label != "Approve" || a.Method != "POST" || !strings.HasSuffix(a.URL, "t=approve-token") {
		t.Fatalf("approve action %+v", a)
	}
	if got.Actions[1].Label != "Deny" || !strings.HasSuffix(got.Actions[1].URL, "t=deny-token") {
		t.Fatalf("deny action %+v", got.Actions[1])
	}
	for _, want := range []string{"Agent: claude-laptop", "Secret: bao://kv/agents/github", "Destination: POST api.github.com/repos/a/b/issues", "Rule: github-write"} {
		if !strings.Contains(got.Message, want) {
			t.Errorf("message lacks %q:\n%s", want, got.Message)
		}
	}
	if strings.Contains(got.Message, "access_token") {
		t.Error("query string in notification")
	}
}

func TestNoButtonsWithoutPublicURL(t *testing.T) {
	n, _ := New(Options{URL: "https://ntfy.example", Topic: "t"})
	r := request(false)
	r.ApproveURL, r.DenyURL = "/v1/approvals/a1b2/decide?t=x", "/v1/approvals/a1b2/decide?t=y"
	m := n.Build(r)
	if len(m.Actions) != 0 || !strings.Contains(m.Message, "scrim approve a1b2") {
		t.Fatalf("%+v", m)
	}
}

func TestPublishFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(403) }))
	defer srv.Close()
	n, _ := New(Options{URL: srv.URL, Topic: "t"})
	if err := n.Notify(context.Background(), request(true)); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err %v", err)
	}
	srv.Close()
	if err := n.Notify(context.Background(), request(true)); err == nil {
		t.Fatal("unreachable server: no error")
	}
}

func TestValidation(t *testing.T) {
	for _, o := range []Options{{URL: "ntfy.sh", Topic: "t"}, {URL: "https://ntfy.sh", Topic: ""}, {URL: "https://ntfy.sh", Topic: "a/b"}} {
		if _, err := New(o); err == nil {
			t.Errorf("%+v accepted", o)
		}
	}
}

func TestNotice(t *testing.T) {
	var got Message
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &got); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	n, err := New(Options{URL: srv.URL, Topic: "scrim-approvals"})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Notice(context.Background(), notify.Notice{Title: "scrim: guard degraded", Body: "sent with 70 repairs"}); err != nil {
		t.Fatal(err)
	}
	if got.Topic != "scrim-approvals" || got.Title != "scrim: guard degraded" || got.Message != "sent with 70 repairs" ||
		len(got.Actions) != 0 || got.Priority != 3 {
		t.Fatalf("message %+v", got)
	}
}

// TestAskCarriesTheEntryLink: an entry link is the message's click target
// and an Open button.
func TestAskCarriesTheEntryLink(t *testing.T) {
	var got Message
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &got); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	n, err := New(Options{URL: srv.URL, Topic: "scrim-approvals"})
	if err != nil {
		t.Fatal(err)
	}
	link := "http://127.0.0.1:9792/e/entry-token"
	if err := n.Ask(context.Background(), notify.Ask{ID: "ask_1", Agent: "claude-laptop", Ref: "bao://kv/agents/github",
		Prompt: "GitHub token for CI", URL: link, ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if got.Click != link || len(got.Actions) != 1 || got.Actions[0].Action != "view" || got.Actions[0].URL != link {
		t.Fatalf("message %+v", got)
	}
	for _, want := range []string{"claude-laptop", "bao://kv/agents/github", "GitHub token for CI"} {
		if !strings.Contains(got.Title+got.Message, want) {
			t.Errorf("message lacks %q: %+v", want, got)
		}
	}
}
