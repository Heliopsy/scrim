// SPDX-License-Identifier: AGPL-3.0-only

package mcpbroker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/secret"
	"github.com/heliopsy/scrim/internal/testing/fakemcp"
)

const placeholder = "⟦scrim:fake-token:01aabbccdd⟧"

func genToken(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "tok-" + hex.EncodeToString(b)
}

// verbatim replaces the value as it is, like the redactor without its
// decoding guard, so encoded forms reach the relay's own check.
type verbatim struct {
	value string
	fail  bool
	mu    sync.Mutex
	calls int
}

func (v *verbatim) redact(_ context.Context, text []byte) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.calls++
	defer secret.WipeBytes(text)
	if v.fail {
		return nil, errors.New("data plane unavailable")
	}
	return []byte(strings.ReplaceAll(string(text), v.value, placeholder)), nil
}

// relayRig is a Relay between a test client (the agent's bridge) and the
// fake MCP server in this process.
type relayRig struct {
	t     *testing.T
	agent net.Conn
	rd    *bufio.Reader
	red   *verbatim
	done  chan error
	mu    sync.Mutex
	calls []string
}

func newRelay(t *testing.T, token string, tools ToolPolicy, decide Decider) *relayRig {
	t.Helper()
	t.Setenv(fakemcp.EnvToken, token)
	agentSide, relaySide := net.Pipe()
	toServerR, toServerW := io.Pipe()
	fromServerR, fromServerW := io.Pipe()
	rig := &relayRig{t: t, agent: agentSide, rd: bufio.NewReader(agentSide), red: &verbatim{value: token}, done: make(chan error, 1)}
	// The server records each request it receives.
	tap := &tapReader{r: toServerR, rig: rig}
	go func() { _ = fakemcp.Serve(tap, fromServerW); _ = fromServerW.Close() }()
	r := &Relay{Server: "fake", Tools: tools, Decide: decide, Redact: rig.red.redact, Values: []secret.Value{secret.FromString(token)}}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = toServerR.Close()
			_ = fromServerW.Close()
			_ = relaySide.Close()
		})
	}
	go func() { rig.done <- r.Run(context.Background(), relaySide, toServerW, fromServerR, stop) }()
	t.Cleanup(func() {
		_ = agentSide.Close()
		select {
		case err := <-rig.done:
			t.Logf("relay: %v", err)
		case <-time.After(5 * time.Second):
			t.Error("the relay did not stop")
		}
	})
	return rig
}

type tapReader struct {
	r   io.Reader
	rig *relayRig
	buf bytes.Buffer
}

func (t *tapReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	t.rig.mu.Lock()
	t.buf.Write(p[:n])
	for {
		line, rerr := t.buf.ReadString('\n')
		if rerr != nil {
			t.buf.WriteString(line)
			break
		}
		t.rig.calls = append(t.rig.calls, line)
	}
	t.rig.mu.Unlock()
	return n, err
}

func (r *relayRig) serverSaw(sub string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.calls {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
}

func (r *relayRig) send(line string) {
	r.t.Helper()
	_ = r.agent.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(r.agent, line+"\n"); err != nil {
		r.t.Fatal(err)
	}
}

func (r *relayRig) recv() map[string]any {
	r.t.Helper()
	_ = r.agent.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := r.rd.ReadString('\n')
	if err != nil {
		r.t.Fatalf("reading from the relay: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		r.t.Fatalf("relay sent %q: %v", line, err)
	}
	return m
}

func (r *relayRig) call(id int, tool string) map[string]any {
	r.t.Helper()
	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{"name": tool}})
	r.send(string(raw))
	return r.recv()
}

func resultText(t *testing.T, m map[string]any) string {
	t.Helper()
	res, ok := m["result"].(map[string]any)
	if !ok {
		t.Fatalf("not a result: %v", m)
	}
	var out []string
	for _, c := range res["content"].([]any) {
		if s, ok := c.(map[string]any)["text"].(string); ok {
			out = append(out, s)
		}
	}
	return strings.Join(out, "\n")
}

var allowAll = ToolPolicy{Allow: []string{"*"}}

func TestRelayRedactsToolResults(t *testing.T) {
	tok := genToken(t)
	r := newRelay(t, tok, allowAll, nil)
	got := r.call(1, "whoami")
	text := resultText(t, got)
	if strings.Contains(text, tok) {
		t.Fatal("the token reached the agent")
	}
	if !strings.Contains(text, "token="+placeholder) {
		t.Fatalf("the result does not hold the placeholder: %q", text)
	}
}

func TestRelayWithholdsWhatTheRedactorMissed(t *testing.T) {
	tok := genToken(t)
	r := newRelay(t, tok, allowAll, nil)
	// The verbatim redactor misses the base64 inside the image; the image
	// part holding it is withheld, the clean one goes through.
	got := r.call(1, "token_image")
	content := got["result"].(map[string]any)["content"].([]any)
	if len(content) != 2 {
		t.Fatalf("content: %v", content)
	}
	first := content[0].(map[string]any)
	if first["type"] != "text" || !strings.Contains(first["text"].(string), "withheld") {
		t.Errorf("the image holding the token was not withheld: %v", first)
	}
	second := content[1].(map[string]any)
	if second["type"] != "image" || second["data"] != fakemcp.CleanPNG {
		t.Errorf("the clean image was changed: %v", second)
	}
	raw, _ := json.Marshal(got)
	if bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString([]byte(tok)))) {
		t.Fatal("the encoded token reached the agent")
	}
}

func TestRelayWithholdsWhenRedactionFails(t *testing.T) {
	tok := genToken(t)
	r := newRelay(t, tok, allowAll, nil)
	r.red.mu.Lock()
	r.red.fail = true
	r.red.mu.Unlock()
	got := r.call(7, "whoami")
	e, ok := got["error"].(map[string]any)
	if !ok || !strings.Contains(e["message"].(string), "could not redact") {
		t.Fatalf("want a withheld error, got %v", got)
	}
	if id, _ := got["id"].(float64); id != 7 {
		t.Errorf("the error answers id %v, want 7", got["id"])
	}
	raw, _ := json.Marshal(got)
	if bytes.Contains(raw, []byte(tok)) {
		t.Fatal("the token reached the agent")
	}
}

func TestRelayToolLists(t *testing.T) {
	tok := genToken(t)
	policy := ToolPolicy{Allow: []string{"*"}, Deny: []string{"secret_*"}}
	var asked []string
	var mu sync.Mutex
	decide := func(_ context.Context, tool string, v Verdict) error {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, tool)
		if tool == "env_names" {
			return errors.New("a rule denies it")
		}
		return nil
	}
	r := newRelay(t, tok, policy, decide)

	r.send(`{"jsonrpc":"2.0","id":"list-1","method":"tools/list"}`)
	got := r.recv()
	var names []string
	for _, tl := range got["result"].(map[string]any)["tools"].([]any) {
		names = append(names, tl.(map[string]any)["name"].(string))
	}
	if strings.Contains(strings.Join(names, ","), "secret_tool") || len(names) != len(fakemcp.Tools)-1 {
		t.Errorf("tools/list shows %v; secret_tool must be hidden", names)
	}

	got = r.call(2, "secret_tool")
	if text := resultText(t, got); !strings.Contains(text, "deny-tools") || got["result"].(map[string]any)["isError"] != true {
		t.Errorf("secret_tool was not refused by the deny list: %v", got)
	}
	got = r.call(3, "env_names")
	if text := resultText(t, got); !strings.Contains(text, "a rule denies it") {
		t.Errorf("env_names was not refused by the decider: %v", got)
	}
	if r.serverSaw(`"secret_tool"`) || r.serverSaw(`"env_names"`) {
		t.Error("a refused call reached the server")
	}
	if got := r.call(4, "whoami"); !strings.Contains(resultText(t, got), placeholder) {
		t.Errorf("an allowed call failed: %v", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(asked, ",") != "env_names,whoami" {
		t.Errorf("the decider saw %v, want env_names and whoami (deny-listed tools never reach it)", asked)
	}
}

func TestRelayNotListedTool(t *testing.T) {
	r := newRelay(t, genToken(t), ToolPolicy{Allow: []string{"whoami"}}, nil)
	if got := r.call(1, "env_names"); !strings.Contains(resultText(t, got), "allow-tools") {
		t.Errorf("a tool missing from allow-tools was not refused: %v", got)
	}
}

func TestRelayAskWaits(t *testing.T) {
	release := make(chan struct{})
	decide := func(_ context.Context, _ string, v Verdict) error {
		if v != Ask {
			return errors.New("want an ask")
		}
		<-release
		return nil
	}
	r := newRelay(t, genToken(t), ToolPolicy{Allow: []string{"*"}, Ask: []string{"whoami"}}, decide)
	r.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"whoami"}}`)
	// Other traffic keeps flowing while the approval waits.
	r.send(`{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	if got := r.recv(); got["id"].(float64) != 2 {
		t.Fatalf("ping was held behind the approval: %v", got)
	}
	close(release)
	if got := r.recv(); got["id"].(float64) != 1 || !strings.Contains(resultText(t, got), placeholder) {
		t.Fatalf("the approved call: %v", got)
	}
}

func TestRelayRefusesBatches(t *testing.T) {
	r := newRelay(t, genToken(t), allowAll, nil)
	r.send(`[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"whoami"}}]`)
	got := r.recv()
	if _, ok := got["error"]; !ok {
		t.Fatalf("a batch was not refused: %v", got)
	}
	if r.serverSaw("whoami") {
		t.Error("a call inside a batch reached the server")
	}
}
