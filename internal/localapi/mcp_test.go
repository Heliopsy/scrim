// SPDX-License-Identifier: AGPL-3.0-only

package localapi

import (
	"bufio"
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/identity"
	"github.com/heliopsy/scrim/internal/secret"
)

// echoBroker serves one configured server, "echo", which answers each line
// with "echo: <line>".
type echoBroker struct {
	mu      sync.Mutex
	who     identity.Identity
	display map[string]string
	token   bool
}

func (b *echoBroker) Session(_ context.Context, id identity.Identity, display map[string]string) ([]MCPServerInfo, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.who, b.display = id, display
	return []MCPServerInfo{{Name: "echo", Network: "direct", As: "scrim"}}, nil
}

func (b *echoBroker) Start(_ context.Context, id identity.Identity, name string, token secret.Value) (MCPConn, error) {
	b.mu.Lock()
	b.who, b.token = id, !token.IsZero()
	b.mu.Unlock()
	if name != "echo" {
		return nil, agenttools.Errorf(agenttools.CodeNotFound, "MCP server %q is not configured", name)
	}
	return echoConn{}, nil
}

type echoConn struct{}

func (echoConn) Serve(_ context.Context, agent io.ReadWriteCloser) error {
	defer func() { _ = agent.Close() }()
	sc := bufio.NewScanner(agent)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		if _, err := io.WriteString(agent, "echo: "+sc.Text()+"\n"); err != nil {
			return err
		}
	}
	return nil
}

func (echoConn) Close() {}

// TestMCPRoutes: the session route passes the caller and its display to the
// broker; the connect route upgrades to the server's stream after the
// broker started it, and answers a refusal as a plain error. The upgraded
// stream outlives the server's read timeout.
func TestMCPRoutes(t *testing.T) {
	h := start(t)
	if _, err := h.peer.MCPConnect(bg, "echo"); codeOf(t, err) != agenttools.CodeNotFound {
		t.Fatalf("no broker: %v", err)
	}
	b := &echoBroker{}
	h = startWith(t, func(s *Server) { s.MCP = b })
	servers, err := h.peer.MCPSession(bg, map[string]string{"DISPLAY": ":1"})
	if err != nil || len(servers) != 1 || servers[0].Name != "echo" {
		t.Fatalf("session: %v %v", servers, err)
	}
	b.mu.Lock()
	if b.who.Agent != "dev" || b.display["DISPLAY"] != ":1" {
		t.Errorf("the broker saw %+v with display %v", b.who, b.display)
	}
	b.mu.Unlock()

	if _, err := h.peer.MCPConnect(bg, "sh"); codeOf(t, err) != agenttools.CodeNotFound {
		t.Fatalf("an unconfigured server: %v", err)
	}
	conn, err := h.peer.MCPConnect(bg, "echo")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	rd := bufio.NewReader(conn)
	for _, msg := range []string{`{"id":1}`, strings.Repeat("x", 100<<10)} {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(conn, msg+"\n"); err != nil {
			t.Fatal(err)
		}
		line, err := rd.ReadString('\n')
		if err != nil || line != "echo: "+msg+"\n" {
			t.Fatalf("relayed %.40q, %v", line, err)
		}
	}
	// Half-closing ends the server's input; the stream then ends.
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if rest, err := io.ReadAll(rd); err != nil || len(rest) != 0 {
		t.Fatalf("after close: %q %v", rest, err)
	}
}
