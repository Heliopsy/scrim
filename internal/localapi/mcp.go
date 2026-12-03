// SPDX-License-Identifier: AGPL-3.0-only

package localapi

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/identity"
	"github.com/heliopsy/scrim/internal/runtimedir"
	"github.com/heliopsy/scrim/internal/secret"
)

// Brokered MCP servers (internal/mcpbroker): servers scrim starts outside a
// `scrim run` session and bridges into it.
//
//	PUT  /v1/sessions/self/mcp               the session's servers; scrim run passes its display variables once
//	POST /v1/mcp/servers/{name}/connect      upgrade to the server's JSON-RPC stream (`scrim mcp bridge`)

// MCPUpgrade is the protocol name of the connect route's upgrade.
const MCPUpgrade = "scrim-mcp"

// MCPBroker starts brokered MCP servers.
type MCPBroker interface {
	// Session lists the servers configured for the caller. For a session,
	// display holds the display variables of the scrim run that started it;
	// the first call that passes them wins, later ones cannot change them.
	Session(ctx context.Context, id identity.Identity, display map[string]string) ([]MCPServerInfo, error)
	// Start starts the server name for the caller. token is the session
	// token the caller presented (for a server whose traffic goes through
	// scrim's forward proxy as the session); Start copies what it keeps.
	Start(ctx context.Context, id identity.Identity, name string, token secret.Value) (MCPConn, error)
}

// MCPConn is a started server. Serve relays the agent's stream to it until
// either side ends, and stops the server.
type MCPConn interface {
	Serve(ctx context.Context, agent io.ReadWriteCloser) error
	Close()
}

// MCPServerInfo describes one brokered server. Nothing in it is secret.
type MCPServerInfo struct {
	Name    string `json:"name"`
	Network string `json:"network"`
	Display bool   `json:"display,omitempty"`
	// As is scrim or exec-user, User the account it resolves to.
	As   string `json:"as"`
	User string `json:"user,omitempty"`
	// SameUser says the server runs as the caller's own Unix user, who can
	// then read its environment from /proc.
	SameUser bool `json:"same_user,omitempty"`
	// Problem says why the server cannot start, when it cannot.
	Problem string `json:"problem,omitempty"`
}

// MCPSessionInput is the body of PUT /v1/sessions/self/mcp.
type MCPSessionInput struct {
	Display map[string]string `json:"display,omitempty"`
}

// MCPSessionOutput is its answer.
type MCPSessionOutput struct {
	Servers []MCPServerInfo `json:"servers"`
}

func (s *Server) mcpSession(w http.ResponseWriter, r *http.Request, id identity.Identity) {
	if s.MCP == nil {
		writeError(w, agenttools.Errorf(agenttools.CodeNotFound, "this scrim process brokers no MCP servers"))
		return
	}
	var in MCPSessionInput
	if decode(w, r, &in) {
		out, err := s.MCP.Session(r.Context(), id, in.Display)
		reply(w, MCPSessionOutput{Servers: out}, err)
	}
}

// mcpConnect starts the server, then switches the connection to the
// server's newline-delimited JSON-RPC stream and relays it until either
// side ends. Errors before the switch are ordinary JSON errors.
func (s *Server) mcpConnect(w http.ResponseWriter, r *http.Request, id identity.Identity) {
	if s.MCP == nil {
		writeError(w, agenttools.Errorf(agenttools.CodeNotFound, "this scrim process brokers no MCP servers"))
		return
	}
	if r.Header.Get("Upgrade") != MCPUpgrade {
		writeError(w, agenttools.Errorf(agenttools.CodeInvalid, "this route upgrades the connection to %s", MCPUpgrade))
		return
	}
	var tok secret.Value
	if b, err := bearer(r); err == nil && len(b) > 0 {
		tok = secret.New(b)
		secret.WipeBytes(b)
	}
	defer tok.Wipe()
	conn, err := s.MCP.Start(r.Context(), id, r.PathValue("name"), tok)
	if err != nil {
		writeError(w, err)
		return
	}
	defer conn.Close()
	nc, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		s.logger().Warn("taking over the connection for an MCP bridge failed", "error", err)
		return
	}
	_ = nc.SetDeadline(time.Time{})
	if _, err := rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: " + MCPUpgrade + "\r\nConnection: Upgrade\r\n" +
		HeaderAPIVersion + ": " + Version + "\r\n\r\n"); err != nil {
		_ = nc.Close()
		return
	}
	if err := rw.Flush(); err != nil {
		_ = nc.Close()
		return
	}
	// The request context ends with the handler; the relay runs inside it.
	_ = conn.Serve(r.Context(), &hijacked{Conn: nc, r: rw.Reader})
}

// hijacked reads what the server's reader already buffered before the
// connection itself.
type hijacked struct {
	net.Conn
	r *bufio.Reader
}

func (h *hijacked) Read(p []byte) (int, error) { return h.r.Read(p) }

// CloseWrite ends the stream in one direction, where the connection can.
func (h *hijacked) CloseWrite() error {
	if cw, ok := h.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// MCPSession lists the brokered MCP servers for this caller and, from scrim
// run, passes the session's display variables.
func (c *Client) MCPSession(ctx context.Context, display map[string]string) ([]MCPServerInfo, error) {
	var out MCPSessionOutput
	err := c.json(ctx, http.MethodPut, "/sessions/self/mcp", MCPSessionInput{Display: display}, &out)
	return out.Servers, err
}

// MCPConnect starts the brokered MCP server name and returns the stream to
// it: newline-delimited JSON-RPC in both directions.
func (c *Client) MCPConnect(ctx context.Context, name string) (net.Conn, error) {
	if err := runtimedir.CheckSocket(c.socket); err != nil {
		return nil, agenttools.Errorf(agenttools.CodeUnavailable, "cannot reach scrim at %s: %v", c.socket, err)
	}
	var d net.Dialer
	nc, err := d.DialContext(ctx, "unix", c.socket)
	if err != nil {
		return nil, agenttools.Errorf(agenttools.CodeUnavailable, "cannot reach scrim at %s; is the control plane running?", c.socket)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://scrim/"+Version+"/mcp/servers/"+url.PathEscape(name)+"/connect", nil)
	if err != nil {
		_ = nc.Close()
		return nil, agenttools.Errorf(agenttools.CodeInternal, "building the request failed")
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", MCPUpgrade)
	if !c.token.IsZero() {
		_ = c.token.Expose(func(t []byte) error {
			req.Header.Set("Authorization", "Bearer "+string(t))
			return nil
		})
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = nc.SetDeadline(dl)
	}
	if err := req.Write(nc); err != nil {
		_ = nc.Close()
		return nil, agenttools.Errorf(agenttools.CodeUnavailable, "sending the request to scrim failed")
	}
	br := bufio.NewReader(nc)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = nc.Close()
		return nil, agenttools.Errorf(agenttools.CodeUnavailable, "reading the response from scrim failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		defer func() { _ = nc.Close() }()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		var eb ErrorBody
		if json.Unmarshal(raw, &eb) != nil || eb.Error.Code == "" {
			return nil, agenttools.Errorf(agenttools.CodeInternal, "scrim answered %d", resp.StatusCode)
		}
		e := eb.Error
		return nil, &e
	}
	_ = nc.SetDeadline(time.Time{})
	return &hijacked{Conn: nc, r: br}, nil
}
