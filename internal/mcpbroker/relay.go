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
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/heliopsy/scrim/internal/execbroker"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/secret"
)

// MaxMessage bounds one JSON-RPC message in either direction. A longer
// line ends the connection: it cannot be relayed whole, and a cut one could
// split a value past redaction.
const MaxMessage = 32 << 20

// Redactor runs text through the data plane's redactor and guard. It owns
// text and wipes it; an error means the text must not be relayed.
type Redactor func(ctx context.Context, text []byte) ([]byte, error)

// Decider decides one tools/call the tool lists allow (v is Allowed or
// Ask): nil lets it through, an error refuses it with a message the agent
// may read. It may wait for an approval.
type Decider func(ctx context.Context, tool string, v Verdict) error

// Relay carries newline-delimited JSON-RPC (the MCP stdio transport)
// between an agent's bridge and one MCP server process.
//
// From the agent to the server, tools/call requests go through the tool
// lists and the Decider; a refused call is answered by the relay with a
// tool error and never reaches the server. JSON-RPC batches are refused.
//
// From the server to the agent, every message goes through the redactor.
// Binary content (image and audio data, resource blobs) is taken out first
// and checked by the exec broker's own check for the values the server was
// started with: a part that holds one is replaced by a text part saying it
// was withheld, any other part goes through unchanged. The whole message
// is then checked again for those values. A message that cannot be
// redacted, or still holds a value, is withheld: a response becomes a
// JSON-RPC error, anything else is dropped. Tools the lists hide are taken
// out of tools/list results.
type Relay struct {
	Server string
	Tools  ToolPolicy
	Decide Decider
	Redact Redactor
	// Values are the secret values the server was started with, for the
	// relay's own check. The relay does not wipe them.
	Values []secret.Value
	Log    *slog.Logger

	agentMu  sync.Mutex
	agentW   io.Writer
	serverMu sync.Mutex
	serverW  io.WriteCloser
	listMu   sync.Mutex
	lists    map[string]bool
	pending  sync.WaitGroup
}

// Run relays between agent and the server's standard input and output
// until either side ends. stop is called once when one side has ended; it
// must make the other side's reads return (kill the server, close the
// agent's connection). Run returns after both sides and every pending
// decision are done.
func (r *Relay) Run(ctx context.Context, agent io.ReadWriter, toServer io.WriteCloser, fromServer io.Reader, stop func()) error {
	if r.Log == nil {
		r.Log = slog.New(slog.DiscardHandler)
	}
	r.agentW, r.serverW, r.lists = agent, toServer, map[string]bool{}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	agentDone := make(chan error, 1)
	serverDone := make(chan error, 1)
	go func() { agentDone <- r.fromAgent(ctx, agent) }()
	go func() { serverDone <- r.fromServer(ctx, fromServer) }()
	// The side that did not end first ends because it was stopped; its
	// error is logged only.
	after := func(c <-chan error) {
		if e := <-c; e != nil {
			r.Log.Debug("MCP relay side ended", "server", r.Server, "error", e)
		}
	}
	var err error
	select {
	case err = <-agentDone:
		// The agent closed its end: close the server's standard input and
		// give it a moment to exit on its own, as the MCP stdio transport
		// asks, before it is killed.
		r.serverMu.Lock()
		_ = r.serverW.Close()
		r.serverMu.Unlock()
		t := time.NewTimer(2 * time.Second)
		select {
		case e := <-serverDone:
			serverDone <- e
		case <-t.C:
			cancel()
			stop()
		}
		t.Stop()
		after(serverDone)
	case err = <-serverDone:
		cancel()
		stop()
		after(agentDone)
	case <-ctx.Done():
		stop()
		after(agentDone)
		after(serverDone)
		err = ctx.Err()
	}
	cancel()
	stop()
	r.pending.Wait()
	return err
}

func scanner(rd io.Reader) *bufio.Scanner {
	sc := bufio.NewScanner(rd)
	sc.Buffer(make([]byte, 0, 64<<10), MaxMessage)
	return sc
}

func (r *Relay) fromAgent(ctx context.Context, rd io.Reader) error {
	sc := scanner(rd)
	for sc.Scan() {
		if err := r.agentMessage(ctx, sc.Bytes()); err != nil {
			return err
		}
	}
	return sc.Err()
}

func (r *Relay) fromServer(ctx context.Context, rd io.Reader) error {
	sc := scanner(rd)
	for sc.Scan() {
		out, ok := r.serverMessage(ctx, sc.Bytes())
		if !ok {
			continue
		}
		if err := r.writeAgent(out); err != nil {
			return err
		}
	}
	return sc.Err()
}

// request is the part of an agent's message the relay reads.
type request struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params struct {
		Name string `json:"name"`
	} `json:"params"`
}

func (r *Relay) agentMessage(ctx context.Context, line []byte) error {
	t := bytes.TrimSpace(line)
	if len(t) == 0 {
		return nil
	}
	if t[0] == '[' {
		return r.writeAgentJSON(rpcError(json.RawMessage("null"), -32600, "scrim's MCP bridge does not relay JSON-RPC batches"))
	}
	var m request
	if err := json.Unmarshal(t, &m); err != nil {
		return r.writeAgentJSON(rpcError(json.RawMessage("null"), -32700, "not a JSON-RPC message"))
	}
	switch m.Method {
	case "tools/list":
		if k := idKey(m.ID); k != "" {
			r.listMu.Lock()
			r.lists[k] = true
			r.listMu.Unlock()
		}
	case "tools/call":
		if len(m.ID) == 0 {
			return nil
		}
		tool := m.Params.Name
		switch v := r.Tools.Check(tool); v {
		case NotListed:
			return r.refuse(m.ID, tool, "it is not in mcp.servers."+r.Server+".allow-tools")
		case Denied:
			return r.refuse(m.ID, tool, "mcp.servers."+r.Server+".deny-tools lists it")
		case Ask:
			// An approval may take minutes; the connection keeps flowing.
			line := bytes.Clone(t)
			r.pending.Go(func() {
				if err := r.decide(ctx, tool, v); err != nil {
					_ = r.refuse(m.ID, tool, err.Error())
					return
				}
				_ = r.writeServer(line)
			})
			return nil
		default:
			if err := r.decide(ctx, tool, v); err != nil {
				return r.refuse(m.ID, tool, err.Error())
			}
		}
	}
	return r.writeServer(t)
}

func (r *Relay) decide(ctx context.Context, tool string, v Verdict) error {
	if r.Decide == nil {
		return nil
	}
	return r.Decide(ctx, tool, v)
}

// refuse answers a tools/call for the server, as a tool error the model
// reads.
func (r *Relay) refuse(id json.RawMessage, tool, why string) error {
	r.Log.Info("MCP tool call refused", "server", r.Server, "tool", tool, "reason", why)
	return r.writeAgentJSON(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{
		"content": []any{map[string]any{"type": "text", "text": "scrim refused " + r.Server + "/" + tool + ": " + why}},
		"isError": true,
	}})
}

func rpcError(id json.RawMessage, code int, msg string) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": msg}}
}

func (r *Relay) writeServer(line []byte) error {
	r.serverMu.Lock()
	defer r.serverMu.Unlock()
	_, err := r.serverW.Write(append(bytes.Clone(line), '\n'))
	return err
}

func (r *Relay) writeAgent(b []byte) error {
	r.agentMu.Lock()
	defer r.agentMu.Unlock()
	_, err := r.agentW.Write(append(b, '\n'))
	return err
}

func (r *Relay) writeAgentJSON(v any) error {
	b, err := marshal(v)
	if err != nil {
		return err
	}
	return r.writeAgent(b)
}

// serverMessage returns the message as the agent may see it, or false when
// it is dropped.
func (r *Relay) serverMessage(ctx context.Context, line []byte) ([]byte, bool) {
	if len(bytes.TrimSpace(line)) == 0 {
		return nil, false
	}
	v, err := unmarshal(line)
	if err != nil {
		r.Log.Warn("dropped a message from an MCP server that is not JSON", "server", r.Server)
		return nil, false
	}
	r.filterLists(v)
	nonce := make([]byte, 8)
	_, _ = rand.Read(nonce)
	prefix := "scrim-binary-" + hex.EncodeToString(nonce) + "-"
	var parts []string
	walk(v, func(m map[string]any) {
		for _, key := range binaryKeys(m) {
			parts = append(parts, m[key].(string))
			m[key] = prefix + strconv.Itoa(len(parts)-1)
		}
	})
	text, err := marshal(v)
	if err != nil {
		return r.withhold(v, "it could not be encoded")
	}
	if len(text) > localapi.MaxRedactSize {
		return r.withhold(v, "its text is larger than scrim redacts")
	}
	red, err := r.Redact(ctx, text)
	if err != nil {
		r.Log.Warn("redacting a message from an MCP server failed; withholding it", "server", r.Server, "error", err)
		return r.withhold(v, "scrim could not redact it")
	}
	w, err := unmarshal(red)
	secret.WipeBytes(red)
	if err != nil {
		return r.withhold(v, "it was not JSON after redaction")
	}
	withheld := 0
	walk(w, func(m map[string]any) {
		for _, key := range []string{"data", "blob"} {
			s, ok := m[key].(string)
			if !ok || !strings.HasPrefix(s, prefix) {
				continue
			}
			i, err := strconv.Atoi(strings.TrimPrefix(s, prefix))
			if err != nil || i < 0 || i >= len(parts) {
				continue
			}
			if r.binaryLeaks(parts[i]) {
				withheld++
				withholdBinary(m, key)
				continue
			}
			m[key] = parts[i]
		}
	})
	if withheld > 0 {
		r.Log.Warn("withheld binary content from an MCP server: it held a secret the server was started with", "server", r.Server, "parts", withheld)
	}
	out, err := marshal(w)
	if err != nil {
		return r.withhold(v, "it could not be encoded")
	}
	if execbroker.Leaks(out, r.Values) {
		r.Log.Warn("a message from an MCP server still held a secret after redaction; withholding it", "server", r.Server)
		return r.withhold(v, "it still held a secret after redaction")
	}
	return out, true
}

// binaryKeys are the fields of m that hold base64 binary content: data of
// an image or audio part, blob of a resource.
func binaryKeys(m map[string]any) []string {
	var out []string
	if t, _ := m["type"].(string); t == "image" || t == "audio" {
		if _, ok := m["data"].(string); ok {
			out = append(out, "data")
		}
	}
	if _, ok := m["blob"].(string); ok {
		out = append(out, "blob")
	}
	return out
}

// binaryLeaks checks one base64 part, decoded and as it is, for the
// server's values.
func (r *Relay) binaryLeaks(b64 string) bool {
	if execbroker.Leaks([]byte(b64), r.Values) {
		return true
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if raw, err := enc.DecodeString(b64); err == nil {
			found := execbroker.Leaks(raw, r.Values)
			secret.WipeBytes(raw)
			return found
		}
	}
	return false
}

// withholdBinary replaces one binary part with a text saying why.
func withholdBinary(m map[string]any, key string) {
	const why = "it holds a secret value this MCP server was started with"
	if key == "blob" {
		delete(m, "blob")
		m["mimeType"] = "text/plain"
		m["text"] = "[scrim withheld this resource: " + why + "]"
		return
	}
	kind, _ := m["type"].(string)
	clear(m)
	m["type"] = "text"
	m["text"] = "[scrim withheld this " + kind + ": " + why + "]"
}

// withhold answers a response that cannot be relayed with a JSON-RPC
// error; any other message is dropped.
func (r *Relay) withhold(v any, why string) ([]byte, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		r.Log.Warn("dropped a message from an MCP server", "server", r.Server, "reason", why)
		return nil, false
	}
	_, isResult := m["result"]
	_, isError := m["error"]
	id, hasID := m["id"]
	if !hasID || (!isResult && !isError) {
		r.Log.Warn("dropped a message from an MCP server", "server", r.Server, "reason", why)
		return nil, false
	}
	b, err := marshal(map[string]any{"jsonrpc": "2.0", "id": id,
		"error": map[string]any{"code": -32603, "message": "scrim withheld this response from MCP server " + r.Server + ": " + why}})
	if err != nil {
		return nil, false
	}
	return b, true
}

// filterLists drops the tools the lists hide from a tools/list result.
func (r *Relay) filterLists(v any) {
	m, ok := v.(map[string]any)
	if !ok {
		return
	}
	if _, isRequest := m["method"]; isRequest {
		return
	}
	res, ok := m["result"].(map[string]any)
	if !ok {
		return
	}
	raw, _ := json.Marshal(m["id"])
	k := idKey(raw)
	r.listMu.Lock()
	listed := r.lists[k]
	delete(r.lists, k)
	r.listMu.Unlock()
	if !listed {
		return
	}
	tools, ok := res["tools"].([]any)
	if !ok {
		return
	}
	kept := tools[:0]
	for _, t := range tools {
		tm, _ := t.(map[string]any)
		name, _ := tm["name"].(string)
		if tm != nil && r.Tools.Visible(name) {
			kept = append(kept, t)
		}
	}
	res["tools"] = kept
}

// idKey is a JSON-RPC id in a canonical form, "" for none.
func idKey(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	v, err := unmarshal(raw)
	if err != nil || v == nil {
		return ""
	}
	b, err := marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

func unmarshal(b []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("trailing data")
	}
	return v, nil
}

func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// walk calls fn on every object in v, before descending into it.
func walk(v any, fn func(map[string]any)) {
	switch t := v.(type) {
	case map[string]any:
		fn(t)
		for _, c := range t {
			walk(c, fn)
		}
	case []any:
		for _, c := range t {
			walk(c, fn)
		}
	}
}
