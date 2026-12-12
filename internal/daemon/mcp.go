// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/heliopsy/scrim/internal/agentapi"
	"github.com/heliopsy/scrim/internal/app"
	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/gate"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/mcpbroker"
	"github.com/heliopsy/scrim/internal/obs"
	"github.com/heliopsy/scrim/internal/secret"
	"github.com/heliopsy/scrim/internal/stores"
	"github.com/heliopsy/scrim/internal/stores/refresh"
)

// Every store secret a brokered MCP server is configured with is a redact
// target of its store: loaded and refreshed with it.
func init() { app.AddRedactRefs(mcpbroker.StoreRefs) }

// wireMCP serves brokered MCP servers on the agent API: started by the
// broker outside the session, their output redacted by the data plane, the
// same as the exec broker's.
func (d *Daemon) wireMCP(g *gate.Gate) error {
	b, err := mcpbroker.New(mcpbroker.Deps{
		Config: d.app.Config.Current,
		Resolve: func(ctx context.Context, ref config.SecretRef) (secret.Value, error) {
			if ref.Kind() == config.RefStore {
				return d.resolveStoreRef(ctx, ref)
			}
			return d.app.Config.Current().ResolveRef(ctx, ref)
		},
		Register: d.mcpValues.set,
		Gate:     g,
		Redact: func(ctx context.Context, text []byte) ([]byte, error) {
			r, err := d.redact(ctx, text)
			return r.Text, err
		},
		Auditor:   agentapi.Audit{State: d.app.State},
		Endpoints: d.agentEndpoints,
		Logger:    obs.WithComponent(d.app.Log, "mcp"),
	})
	if err != nil {
		return err
	}
	d.mcp = b
	d.cleanup = append(d.cleanup, b.Close)
	d.runtime.SetMCP(profileMCP{base: b, profiles: d.profiles})
	return nil
}

// mcpValueStore is the store name the values of brokered MCP servers carry
// in the snapshot, and MCPScheme the scheme of their references
// (mcp://<server>#<variable>). Neither is a configured store.
const (
	mcpValueStore = "scrim-mcp"
	MCPScheme     = "mcp"
)

// mcpValues holds the secret values each session's brokered MCP servers
// were started with, so the redactor knows them while the servers run.
// Store values are in the set already through their store; the copies here
// keep the set right for env:, file: and cred: references and while a
// store's own copy is refreshed. They are wiped when replaced, when the
// server or session ends and on close.
type mcpValues struct {
	mu    sync.Mutex
	byKey map[string][]projectValue
	apply func(ctx context.Context) error
}

func newMCPValues(apply func(ctx context.Context) error) *mcpValues {
	return &mcpValues{byKey: map[string][]projectValue{}, apply: apply}
}

// Store implements ValueSource.
func (m *mcpValues) Store() string { return mcpValueStore }

// EachValue implements ValueSource.
func (m *mcpValues) EachValue(fn func(refresh.Source, secret.Value)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	keys := make([]string, 0, len(m.byKey))
	for k := range m.byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range m.byKey[k] {
			fn(refresh.Source{Ref: v.ref}, v.v)
		}
	}
}

// set replaces one session's server's values (taking ownership of them)
// and applies the snapshot before it returns.
func (m *mcpValues) set(ctx context.Context, session, server string, values []localapi.NamedValue) error {
	key := session + "/" + server
	vs := make([]projectValue, 0, len(values))
	for _, v := range values {
		vs = append(vs, projectValue{ref: stores.Ref{Scheme: MCPScheme, Path: server, Field: v.Name}, v: v.Value})
	}
	m.mu.Lock()
	for _, old := range m.byKey[key] {
		old.v.Wipe()
	}
	if len(vs) == 0 {
		delete(m.byKey, key)
	} else {
		m.byKey[key] = vs
	}
	m.mu.Unlock()
	if m.apply == nil {
		return nil
	}
	actx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return m.apply(actx)
}

// end drops a session's values and reports whether it had any.
func (m *mcpValues) end(session string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	found := false
	for k, vs := range m.byKey {
		if len(k) > len(session) && k[:len(session)+1] == session+"/" {
			for _, v := range vs {
				v.v.Wipe()
			}
			delete(m.byKey, k)
			found = true
		}
	}
	return found
}

func (m *mcpValues) close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, vs := range m.byKey {
		for _, v := range vs {
			v.v.Wipe()
		}
		delete(m.byKey, k)
	}
}
