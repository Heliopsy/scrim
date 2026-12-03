// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/fsview"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/mcpbroker"
	"github.com/heliopsy/scrim/internal/secret"
)

// mcpServer is one MCP server a preset registers: scrim's own, or a
// brokered one through its bridge.
type mcpServer struct {
	name     string
	args     []string
	brokered bool
}

// mcpServers are the servers to register, scrim's own first.
func (b *builder) mcpServers() []mcpServer {
	out := []mcpServer{{name: "scrim", args: []string{"mcp"}}}
	for _, n := range b.in.Brokered {
		out = append(out, mcpServer{name: n, args: []string{"mcp", "bridge", n}, brokered: true})
	}
	return out
}

// brokered asks the daemon for the brokered MCP servers (mcp.servers) and
// passes it the display variables of this scrim run, which servers with
// display: true get. A server that cannot start is not registered. Each
// one registered is reported; sameUser names those that run as the agent's
// own user.
func (p *Prepared) brokered(ctx context.Context, socket string) (names, notes, sameUser []string) {
	o := p.opts
	c := p.client
	if c == nil {
		c = localapi.NewClient(socket, secret.Value{})
		defer c.Close()
	}
	env := envMap(o.environ())
	display := map[string]string{}
	for _, k := range mcpbroker.DisplayVars {
		if v, ok := env[k]; ok {
			display[k] = v
		}
	}
	servers, err := c.MCPSession(ctx, display)
	if agenttools.CodeOf(err) == agenttools.CodeNotFound {
		return nil, nil, nil
	}
	if err != nil {
		return nil, []string{"brokered MCP servers are not registered: asking scrim for them failed: " + agenttools.Public(err).Message}, nil
	}
	project := projectMCPNames(o.Dir)
	for _, s := range servers {
		if s.Problem != "" {
			notes = append(notes, "brokered MCP server "+s.Name+" is not registered: "+s.Problem)
			continue
		}
		names = append(names, s.Name)
		note := "MCP server " + s.Name + " runs outside the session as " + s.User + " (network " + s.Network
		if s.Display {
			note += ", with the display"
		}
		note += "), bridged by scrim mcp bridge " + s.Name
		if project[s.Name] {
			note += "; it replaces the " + s.Name + " entry of .mcp.json for this session"
		}
		notes = append(notes, note)
		if s.SameUser {
			sameUser = append(sameUser, s.Name)
		}
	}
	return names, notes, sameUser
}

// warnSameUser warns about servers that run as the agent's own user when
// the agent shares their user namespace: it can then read their
// environment, secrets included, from /proc/<pid>/environ. Inside the
// namespace view or the proxy-only network the agent is in a user namespace
// of its own, and the kernel refuses that read (ptrace access across user
// namespaces needs CAP_SYS_PTRACE in the server's).
func (p *Prepared) warnSameUser(sameUser []string) {
	v := p.Plan.FSView
	if p.Plan.Network.ProxyOnly() || (v.Active() && v.Mode == fsview.ModeNamespace) {
		return
	}
	for _, n := range sameUser {
		p.Plan.Warnings = append(p.Plan.Warnings, "MCP server "+n+" runs as your own user and the session shares its user namespace "+
			"(no namespace view): processes in the session can read its environment, secrets included, from /proc/<pid>/environ; "+
			"use run.fs-view: namespace, or as: exec-user with exec.user (docs/limitations.md)")
	}
}

// projectMCPNames are the server names in the project's .mcp.json.
func projectMCPNames(dir string) map[string]bool {
	if dir == "" {
		dir, _ = os.Getwd()
	}
	raw, err := os.ReadFile(filepath.Join(dir, ".mcp.json")) // #nosec G304 -- the project's own MCP configuration, read for a notice
	if err != nil {
		return nil
	}
	var f struct {
		Servers map[string]json.RawMessage `json:"mcpServers"`
	}
	if json.Unmarshal(raw, &f) != nil {
		return nil
	}
	out := map[string]bool{}
	for k := range f.Servers {
		out[k] = true
	}
	return out
}
