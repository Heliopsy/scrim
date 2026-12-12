// SPDX-License-Identifier: AGPL-3.0-only

package localapi

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/secret"
)

func TestValuesFramingRoundTrip(t *testing.T) {
	in := []NamedValue{{Name: ".env#A_TOKEN", Value: secret.FromString("value-one-123"), Hosts: []string{"api.a.test"}, Via: "provider"},
		{Name: "config/app.yaml#password", Value: secret.FromString("value\x00two\n")}}
	body, err := EncodeValues(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := DecodeValues(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 || out[0].Name != in[0].Name || !out[1].Value.Equal(in[1].Value) ||
		strings.Join(out[0].Hosts, ",") != "api.a.test" || out[0].Via != "provider" || len(out[1].Hosts) != 0 {
		t.Fatalf("round trip lost values or hints: %d", len(out))
	}
	// The older framing, without hints, still decodes.
	old, err := encodeValues(in, false)
	if err != nil {
		t.Fatal(err)
	}
	if o, err := decodeValues(old, false); err != nil || len(o) != 2 || len(o[0].Hosts) != 0 {
		t.Fatalf("old framing: %v", err)
	}
	for _, bad := range [][]byte{{0xff}, {3, 'a'}, {1, 'a', 0}, {1, 'a', 9, 'x'}} {
		if _, err := DecodeValues(bad); err == nil {
			t.Errorf("DecodeValues(%v) accepted a malformed body", bad)
		}
	}
}

func TestSessionValuesRoute(t *testing.T) {
	var mu sync.Mutex
	got := map[string]map[string]string{}
	hints := map[string][]string{}
	var ended []string
	h := startWith(t, func(s *Server) {
		s.SessionValues = func(_ context.Context, sid string, vs []NamedValue) ([]RegisteredValue, error) {
			mu.Lock()
			defer mu.Unlock()
			m := map[string]string{}
			var out []RegisteredValue
			for _, v := range vs {
				_ = v.Value.Expose(func(b []byte) error { m[v.Name] = string(b); return nil })
				v.Value.Wipe()
				hints[v.Name] = append([]string{v.Via}, v.Hosts...)
				out = append(out, RegisteredValue{Name: v.Name, Placeholder: "\u27e6scrim:x:01ab\u27e7", Hosts: v.Hosts, Via: v.Via})
			}
			got[sid] = m
			return out, nil
		}
		s.SessionEnded = func(id string) { mu.Lock(); ended = append(ended, id); mu.Unlock() }
	})
	val := "proj-" + strings.Repeat("9f", 12)
	vals := []NamedValue{{Name: ".env#API_TOKEN", Value: secret.FromString(val), Hosts: []string{"api.example.test"}, Via: "a URL"}}

	// Only a session registers values.
	if _, err := h.peer.RegisterValues(bg, vals); codeOf(t, err) != agenttools.CodeInvalid {
		t.Fatalf("peer registration: %v", err)
	}
	m, err := h.peer.Mint(bg, MintInput{Name: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(h.socket, m.Token)
	defer c.Close()
	out, err := c.RegisterValues(bg, vals)
	if err != nil || out.Registered != 1 || len(out.Values) != 1 || out.Values[0].Placeholder == "" ||
		strings.Join(out.Values[0].Hosts, ",") != "api.example.test" {
		t.Fatalf("register: %v %+v", err, out)
	}
	mu.Lock()
	if strings.Join(hints[".env#API_TOKEN"], ",") != "a URL,api.example.test" {
		t.Errorf("the server got hints %v", hints[".env#API_TOKEN"])
	}
	mu.Unlock()
	mu.Lock()
	if got[m.Session.ID][".env#API_TOKEN"] != val {
		t.Errorf("the server did not receive the value for session %s", m.Session.ID)
	}
	mu.Unlock()
	if vals[0].Value.Wiped() {
		t.Error("RegisterValues wiped the caller's value")
	}
	raw, _ := json.Marshal(h.audit.All())
	if strings.Contains(string(raw), val) {
		t.Error("the audit log holds a registered value")
	}
	if !strings.Contains(string(raw), ToolSessionValues) {
		t.Error("the registration is not audited")
	}
	if err := c.EndSession(bg); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ended) != 1 || ended[0] != m.Session.ID {
		t.Errorf("SessionEnded got %v, want the ended session", ended)
	}
}

func TestSessionApprovalsRoute(t *testing.T) {
	h := startWith(t, func(s *Server) {
		s.SessionApprovals = func(_ context.Context, sid string) ([]PendingApproval, error) {
			return []PendingApproval{{ID: "ap-" + sid, Action: "egress", Host: "paste.example", Always: true}}, nil
		}
	})
	if _, err := h.peer.SessionApprovals(bg); codeOf(t, err) != agenttools.CodeForbidden {
		t.Fatalf("peer: %v", err)
	}
	m, err := h.peer.Mint(bg, MintInput{Name: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(h.socket, m.Token)
	defer c.Close()
	got, err := c.SessionApprovals(bg)
	if err != nil || len(got) != 1 || got[0].ID != "ap-"+m.Session.ID || !got[0].Always {
		t.Fatalf("session: %v %+v", err, got)
	}
}

func TestSessionAsksRoute(t *testing.T) {
	exp := time.Now().Add(time.Minute).UTC().Truncate(time.Second)
	h := startWith(t, func(s *Server) {
		s.SessionAsks = func(_ context.Context, sid string) ([]PendingAsk, error) {
			return []PendingAsk{{ID: "ask_" + sid, Ref: "bao://kv/x", Prompt: "token", URL: "http://127.0.0.1:1/entry/t", ExpiresAt: exp}}, nil
		}
	})
	if _, err := h.peer.SessionAsks(bg); codeOf(t, err) != agenttools.CodeForbidden {
		t.Fatalf("peer: %v", err)
	}
	m, err := h.peer.Mint(bg, MintInput{Name: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(h.socket, m.Token)
	defer c.Close()
	got, err := c.SessionAsks(bg)
	if err != nil || len(got) != 1 || got[0].ID != "ask_"+m.Session.ID || got[0].URL != "http://127.0.0.1:1/entry/t" || !got[0].ExpiresAt.Equal(exp) {
		t.Fatalf("session: %v %+v", err, got)
	}
}
