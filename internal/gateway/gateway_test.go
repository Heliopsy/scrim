// SPDX-License-Identifier: AGPL-3.0-only

package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/identity"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/ratelimit"
	"github.com/heliopsy/scrim/internal/secret"
)

func gen(t *testing.T, prefix string) string {
	t.Helper()
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

// fakeRedactor replaces one value with a placeholder, as the data plane
// would, and wipes what it is given.
type fakeRedactor struct {
	value, placeholder string
	err                error
	delay              time.Duration
	mu                 sync.Mutex
	calls              int
}

func (f *fakeRedactor) redact(ctx context.Context, text []byte) (localapi.Redacted, error) {
	defer secret.WipeBytes(text)
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return localapi.Redacted{}, ctx.Err()
		}
	}
	if f.err != nil {
		return localapi.Redacted{}, f.err
	}
	n := strings.Count(string(text), f.value)
	out := strings.ReplaceAll(string(text), f.value, f.placeholder)
	r := localapi.Redacted{Text: []byte(out), Replacements: n}
	if n > 0 {
		r.Refs = []string{"testenv://GW_TOKEN"}
	}
	return r, nil
}

type memAudit struct {
	mu      sync.Mutex
	entries []agenttools.AuditEntry
}

func (m *memAudit) Record(_ context.Context, e agenttools.AuditEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries = append(m.entries, e)
	return nil
}

func (m *memAudit) all() []agenttools.AuditEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]agenttools.AuditEntry(nil), m.entries...)
}

type fixture struct {
	srv    *Server
	ts     *httptest.Server
	red    *fakeRedactor
	audit  *memAudit
	logs   *bytes.Buffer
	value  string
	token  string
	holder string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{value: gen(t, "sk-gw-"), token: gen(t, "gwtok-"), audit: &memAudit{}, logs: &bytes.Buffer{}}
	f.holder = "⟦scrim:gw-token:0123abcd⟧"
	f.red = &fakeRedactor{value: f.value, placeholder: f.holder}
	tok := secret.FromString(f.token)
	f.srv = &Server{
		Redact: f.red.redact,
		Callers: func() []Caller {
			return []Caller{{Name: "other", Token: secret.FromString(gen(t, "x"))}, {Name: "litellm", Token: tok}}
		},
		Auditor: f.audit,
		Log:     slog.New(slog.NewTextHandler(f.logs, nil)),
	}
	f.ts = httptest.NewServer(f.srv.Handler())
	t.Cleanup(f.ts.Close)
	return f
}

func (f *fixture) post(t *testing.T, path string, hdr map[string]string, body any) (int, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, f.ts.URL+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(b), f.value) {
		t.Fatalf("the answer holds the value: %s", b)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("answer %d is not JSON: %s", resp.StatusCode, b)
	}
	return resp.StatusCode, out
}

func (f *fixture) bearer() map[string]string {
	return map[string]string{"Authorization": "Bearer " + f.token}
}

// checkNoValue fails when the value reached the audit log or the log.
func (f *fixture) checkNoValue(t *testing.T) {
	t.Helper()
	raw, _ := json.Marshal(f.audit.all())
	if strings.Contains(string(raw), f.value) || strings.Contains(string(raw), f.token) {
		t.Fatal("the audit log holds a value or a token")
	}
	if strings.Contains(f.logs.String(), f.value) || strings.Contains(f.logs.String(), f.token) {
		t.Fatal("the log holds a value or a token")
	}
}

func TestLiteLLMRedactsTextsToolCallsAndMessages(t *testing.T) {
	f := newFixture(t)
	body := map[string]any{
		"input_type": "request",
		"texts":      []string{"deploy with " + f.value, "nothing here", ""},
		"tool_calls": []any{map[string]any{"id": "call_1", "type": "function",
			"function": map[string]any{"name": "bash", "arguments": `{"cmd":"curl -H 'x: ` + f.value + `'"}`}}},
		"structured_messages": []any{map[string]any{"role": "user", "content": "deploy with " + f.value}},
		"request_data":        map[string]any{"user_api_key_hash": "abc"},
		"litellm_call_id":     "call-1",
	}
	code, out := f.post(t, PathLiteLLM, map[string]string{"x-api-key": f.token}, body)
	if code != http.StatusOK || out["action"] != "GUARDRAIL_INTERVENED" {
		t.Fatalf("%d %v", code, out)
	}
	texts, _ := out["texts"].([]any)
	if len(texts) != 3 || texts[0] != "deploy with "+f.holder || texts[1] != "nothing here" || texts[2] != "" {
		t.Fatalf("texts = %v", texts)
	}
	tc, _ := json.Marshal(out["tool_calls"])
	if !strings.Contains(string(tc), f.holder) || !strings.Contains(string(tc), `"id":"call_1"`) {
		t.Fatalf("tool_calls = %s", tc)
	}
	sm, _ := json.Marshal(out["structured_messages"])
	if !strings.Contains(string(sm), f.holder) {
		t.Fatalf("structured_messages = %s", sm)
	}
	if _, ok := out["tools"]; ok {
		t.Fatal("tools returned though none were sent")
	}
	es := f.audit.all()
	if len(es) != 1 || es[0].Tool != ToolRedact || es[0].Outcome != agenttools.OutcomeOK || es[0].Agent != "litellm" ||
		es[0].Source != string(identity.SourceGateway) || es[0].Principal != "gateway:litellm" ||
		es[0].Ref != "testenv://GW_TOKEN" || es[0].Detail != "litellm: 3 values replaced" {
		t.Fatalf("audit = %+v", es)
	}
	f.checkNoValue(t)
}

func TestLiteLLMNoneWhenNothingMatches(t *testing.T) {
	f := newFixture(t)
	code, out := f.post(t, PathLiteLLM, f.bearer(), map[string]any{"input_type": "response", "texts": []string{"hello"}})
	if code != http.StatusOK || out["action"] != "NONE" || out["texts"] != nil {
		t.Fatalf("%d %v", code, out)
	}
	if len(f.audit.all()) != 0 {
		t.Fatal("a request with nothing replaced was audited")
	}
}

func TestPortkeyRewritesTheWholeBody(t *testing.T) {
	f := newFixture(t)
	reqJSON := map[string]any{"model": "gpt-test", "temperature": json.Number("0.25"), "max_tokens": 64,
		"messages": []any{map[string]any{"role": "user", "content": []any{map[string]any{"type": "text", "text": "key " + f.value + " <b>&"}}}}}
	body := map[string]any{"request": map[string]any{"json": reqJSON, "text": "key " + f.value, "isStreamingRequest": false},
		"response": map[string]any{"json": map[string]any{}, "text": ""}, "provider": "openai", "requestType": "chatComplete",
		"metadata": map[string]any{}, "eventType": "beforeRequestHook"}
	code, out := f.post(t, PathPortkey, f.bearer(), body)
	if code != http.StatusOK || out["verdict"] != true {
		t.Fatalf("%d %v", code, out)
	}
	got, _ := encodeJSON(out["transformedData"].(map[string]any)["request"].(map[string]any)["json"])
	if !strings.Contains(string(got), `"text":"key `+f.holder+` <b>&"`) || !strings.Contains(string(got), `"temperature":0.25`) ||
		!strings.Contains(string(got), `"model":"gpt-test"`) {
		t.Fatalf("request.json = %s", got)
	}

	// After the provider answered: the response body.
	body["eventType"] = "afterRequestHook"
	body["response"] = map[string]any{"json": map[string]any{"choices": []any{map[string]any{"message": map[string]any{
		"role": "assistant", "content": "use " + f.value}}}}}
	_, out = f.post(t, PathPortkey, f.bearer(), body)
	got, _ = json.Marshal(out["transformedData"].(map[string]any)["response"])
	if !strings.Contains(string(got), "use "+f.holder) {
		t.Fatalf("response = %s", got)
	}

	// Nothing found: a plain pass.
	_, out = f.post(t, PathPortkey, f.bearer(), map[string]any{"request": map[string]any{"json": map[string]any{"messages": []any{}}},
		"eventType": "beforeRequestHook"})
	if out["verdict"] != true || out["transformedData"] != nil {
		t.Fatalf("pass = %v", out)
	}
	f.checkNoValue(t)
}

func TestAgentgatewayMasksMessagesAndChoices(t *testing.T) {
	f := newFixture(t)
	code, out := f.post(t, PathAgentgatewayRequest, f.bearer(), map[string]any{"body": map[string]any{"messages": []any{
		map[string]any{"role": "system", "content": "be brief"},
		map[string]any{"role": "user", "content": "the key is " + f.value},
	}}})
	if code != http.StatusOK {
		t.Fatalf("%d %v", code, out)
	}
	want := `{"action":{"body":{"messages":[{"content":"be brief","role":"system"},{"content":"the key is ` + f.holder +
		`","role":"user"}]},"reason":"scrim replaced 1 secret values with placeholders"}}`
	if got, _ := encodeJSON(out); strings.TrimSpace(string(got)) != want {
		t.Fatalf("mask = %s", got)
	}
	_, out = f.post(t, PathAgentgatewayResponse, f.bearer(), map[string]any{"body": map[string]any{"choices": []any{
		map[string]any{"message": map[string]any{"role": "assistant", "content": "here: " + f.value}}}}})
	if got, _ := json.Marshal(out); !strings.Contains(string(got), `{"choices":[{"message":{"content":"here: `+f.holder) {
		t.Fatalf("response mask = %s", got)
	}
	// Pass is an empty action: extra fields would be an error to agentgateway.
	_, out = f.post(t, PathAgentgatewayRequest, f.bearer(), map[string]any{"body": map[string]any{"messages": []any{
		map[string]any{"role": "user", "content": "hello"}}}})
	if got, _ := json.Marshal(out); string(got) != `{"action":{}}` {
		t.Fatalf("pass = %s", got)
	}
	f.checkNoValue(t)
}

// Every failure after the caller is known answers with the protocol's
// block, never with the text.
func TestFailClosedEveryProtocol(t *testing.T) {
	cases := []struct {
		path  string
		body  map[string]any
		check func(map[string]any) bool
	}{
		{PathLiteLLM, map[string]any{"input_type": "request", "texts": []string{"x"}},
			func(o map[string]any) bool { return o["action"] == "BLOCKED" && o["blocked_reason"] == reasonFailed }},
		{PathPortkey, map[string]any{"request": map[string]any{"json": map[string]any{"messages": []any{map[string]any{"role": "user", "content": "x"}}}}, "eventType": "beforeRequestHook"},
			func(o map[string]any) bool { return o["verdict"] == false && o["transformedData"] == nil }},
		{PathAgentgatewayRequest, map[string]any{"body": map[string]any{"messages": []any{map[string]any{"role": "user", "content": "x"}}}},
			func(o map[string]any) bool {
				a, _ := o["action"].(map[string]any)
				return a["status_code"] == float64(503) && a["body"] == reasonFailed
			}},
		{PathAgentgatewayResponse, map[string]any{"body": map[string]any{"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": "x"}}}}},
			func(o map[string]any) bool {
				a, _ := o["action"].(map[string]any)
				return a["status_code"] == float64(503)
			}},
	}
	for _, c := range cases {
		t.Run(strings.TrimPrefix(c.path, "/"), func(t *testing.T) {
			f := newFixture(t)
			f.red.err = errors.New("dataplane: not running")
			code, out := f.post(t, c.path, f.bearer(), c.body)
			if code != http.StatusOK || !c.check(out) {
				t.Fatalf("%d %v", code, out)
			}
			es := f.audit.all()
			if len(es) != 1 || es[0].Outcome != agenttools.OutcomeError {
				t.Fatalf("audit = %+v", es)
			}
			// Malformed input blocks too.
			req, _ := http.NewRequest(http.MethodPost, f.ts.URL+c.path, strings.NewReader("{not json"))
			req.Header.Set("Authorization", "Bearer "+f.token)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			var o map[string]any
			_ = json.NewDecoder(resp.Body).Decode(&o)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK || !c.check(o) {
				t.Fatalf("malformed body: %d %v", resp.StatusCode, o)
			}
		})
	}
}

func TestAuthRefusals(t *testing.T) {
	f := newFixture(t)
	body := map[string]any{"input_type": "request", "texts": []string{f.value}}
	for name, hdr := range map[string]map[string]string{
		"missing":       nil,
		"wrong":         {"Authorization": "Bearer " + gen(t, "gwtok-")},
		"prefix":        {"Authorization": "Bearer " + f.token[:len(f.token)-1]},
		"longer":        {"x-api-key": f.token + "0"},
		"jwt-shaped":    {"Authorization": "Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"},
		"basic":         {"Authorization": "Basic " + f.token},
		"empty-api-key": {"x-api-key": " "},
	} {
		code, out := f.post(t, PathLiteLLM, hdr, body)
		if code != http.StatusUnauthorized || out["error"] == nil || out["texts"] != nil || out["action"] != "BLOCKED" {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	if f.red.calls != 0 {
		t.Fatal("a refused caller reached the redactor")
	}
	refused := 0
	for _, e := range f.audit.all() {
		if e.Tool == ToolGateway && e.Outcome == agenttools.OutcomeRefused {
			refused++
		}
	}
	if refused != 7 {
		t.Fatalf("%d refusals audited: %+v", refused, f.audit.all())
	}
	// Only the guardrail routes are served: a caller token opens nothing else.
	for _, p := range []string{"/v1/redact", "/v1/secrets", "/"} {
		req, _ := http.NewRequest(http.MethodPost, f.ts.URL+p, strings.NewReader("x"))
		req.Header.Set("Authorization", "Bearer "+f.token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: %d", p, resp.StatusCode)
		}
	}
	f.checkNoValue(t)
}

func TestKubernetesCaller(t *testing.T) {
	f := newFixture(t)
	const good = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJnb29kIn0.c2lnbmF0dXJl"
	f.srv.Kubernetes = func(_ context.Context, tok []byte) (identity.Identity, error) {
		if string(tok) == good {
			return identity.Identity{Agent: "gw/litellm", Source: identity.SourceKubernetes}, nil
		}
		return identity.Identity{}, &identity.RefusedError{Reason: "token not authenticated"}
	}
	code, out := f.post(t, PathLiteLLM, map[string]string{"Authorization": "Bearer " + good},
		map[string]any{"input_type": "request", "texts": []string{f.value}})
	if code != http.StatusOK || out["action"] != "GUARDRAIL_INTERVENED" {
		t.Fatalf("%d %v", code, out)
	}
	if es := f.audit.all(); len(es) != 1 || es[0].Principal != "k8s:gw/litellm" {
		t.Fatalf("audit = %+v", es)
	}
	code, _ = f.post(t, PathLiteLLM, map[string]string{"Authorization": "Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJiYWQifQ.c2ln"},
		map[string]any{"input_type": "request", "texts": []string{f.value}})
	if code != http.StatusUnauthorized {
		t.Fatalf("refused token: %d", code)
	}
}

func TestLimits(t *testing.T) {
	t.Run("body size", func(t *testing.T) {
		f := newFixture(t)
		f.srv.MaxBody = 1024
		code, out := f.post(t, PathLiteLLM, f.bearer(), map[string]any{"input_type": "request", "texts": []string{strings.Repeat("a", 2048)}})
		if code != http.StatusOK || out["action"] != "BLOCKED" || out["blocked_reason"] != reasonLarge || f.red.calls != 0 {
			t.Fatalf("%d %v", code, out)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		f := newFixture(t)
		f.srv.Timeout = 50 * time.Millisecond
		f.red.delay = 5 * time.Second
		start := time.Now()
		code, out := f.post(t, PathLiteLLM, f.bearer(), map[string]any{"input_type": "request", "texts": []string{"a", "b"}})
		if code != http.StatusOK || out["action"] != "BLOCKED" || time.Since(start) > 3*time.Second {
			t.Fatalf("%d %v after %s", code, out, time.Since(start))
		}
	})
	t.Run("rate", func(t *testing.T) {
		f := newFixture(t)
		f.srv.Limits = &ratelimit.Set{Limiter: ratelimit.NewLocal(nil),
			Limits: map[string]ratelimit.Limit{ratelimit.ClassGateway: {Rate: 1, Interval: time.Hour, Burst: 2}}}
		body := map[string]any{"input_type": "request", "texts": []string{"a"}}
		for i := range 2 {
			if _, out := f.post(t, PathLiteLLM, f.bearer(), body); out["action"] != "NONE" {
				t.Fatalf("request %d: %v", i, out)
			}
		}
		_, out := f.post(t, PathLiteLLM, f.bearer(), body)
		if out["action"] != "BLOCKED" || out["blocked_reason"] != reasonLimited {
			t.Fatalf("over the limit: %v", out)
		}
		es := f.audit.all()
		if len(es) != 1 || es[0].Tool != ToolGateway || es[0].Outcome != agenttools.OutcomeDenied {
			t.Fatalf("audit = %+v", es)
		}
	})
	t.Run("text above the redactor's limit", func(t *testing.T) {
		f := newFixture(t)
		f.srv.MaxBody = 8 << 20
		code, out := f.post(t, PathLiteLLM, f.bearer(), map[string]any{"input_type": "request", "texts": []string{strings.Repeat("a", localapi.MaxRedactSize+1)}})
		if code != http.StatusOK || out["action"] != "BLOCKED" {
			t.Fatalf("%d %v", code, out)
		}
	})
}

// Strings that repeat are redacted once.
func TestIdenticalStringsRedactedOnce(t *testing.T) {
	f := newFixture(t)
	msgs := make([]any, 50)
	for i := range msgs {
		msgs[i] = map[string]any{"role": "user", "content": "same " + f.value}
	}
	_, out := f.post(t, PathPortkey, f.bearer(), map[string]any{"request": map[string]any{"json": map[string]any{"messages": msgs}}})
	if out["verdict"] != true {
		t.Fatal(out)
	}
	// keys "messages", "role", "content", values "user" and the content.
	if f.red.calls != 5 {
		t.Fatalf("%d redactor calls", f.red.calls)
	}
}
