// SPDX-License-Identifier: AGPL-3.0-only

package mcpbroker

import (
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/policy"
)

// CollectionKey is the configuration collection of brokered MCP servers.
const CollectionKey = "mcp.servers"

// Servers is the collection of brokered MCP servers.
var Servers = config.RegisterCollection(config.CollectionSpec{
	Key: CollectionKey,
	Description: "MCP servers scrim starts outside the agent's session and bridges into the agent's MCP configuration under `scrim run` " +
		"(`scrim mcp bridge <name>`): `command` (absolute path, or a name looked up in exec.path; required), `args` (list), " +
		"`env` (map), where an item or value is a plain string or `{secret: <reference>}` (store, env:, file: or cred: reference, " +
		"resolved by scrim when the server starts), `network` (scrim: through scrim's forward proxy, the default; direct: the host's " +
		"network without scrim's proxy), `display` (pass DISPLAY, WAYLAND_DISPLAY, XAUTHORITY and XDG_RUNTIME_DIR from the session's " +
		"scrim run), `as` (scrim: scrim's own user, the default; exec-user: exec.user), `allow-tools`, `deny-tools` and `ask-tools` " +
		"(globs over the server's tool names; default allow all, deny none, ask none). The name scrim is reserved.",
	RequiredFields: []string{"command"},
	// A command given as a path may use ~ and ${NAME}; a bare name has
	// neither and stays a name looked up in exec.path.
	PathFields: []string{"command"},
	Validate: func(inst config.Instance) error {
		_, err := serverOf(inst)
		return err
	},
})

// Network modes of a server.
const (
	NetworkScrim  = "scrim"
	NetworkDirect = "direct"
)

// Run-as modes of a server.
const (
	AsScrim    = "scrim"
	AsExecUser = "exec-user"
)

// ReservedName is the MCP server name scrim run registers for scrim's own
// tools; no brokered server may take it.
const ReservedName = "scrim"

// Value is one argument or environment value: plain text, or a secret
// reference scrim resolves when the server starts.
type Value struct {
	Text string
	Ref  config.SecretRef
}

// Secret reports whether the value is a reference.
func (v Value) Secret() bool { return v.Ref != "" }

// display is what --print-env style output and audit show: the text, or
// the reference.
func (v Value) display() string {
	if v.Secret() {
		return "{secret: " + v.Ref.Display() + "}"
	}
	return v.Text
}

// EnvVar is one configured environment variable.
type EnvVar struct {
	Name  string
	Value Value
}

// Server is one configured MCP server.
type Server struct {
	Name    string
	Command string
	Args    []Value
	Env     []EnvVar
	Network string
	Display bool
	As      string
	Tools   ToolPolicy
}

// Refs are the secret references the server is started with, in order.
func (s *Server) Refs() []config.SecretRef {
	var out []config.SecretRef
	for _, a := range s.Args {
		if a.Secret() {
			out = append(out, a.Ref)
		}
	}
	for _, e := range s.Env {
		if e.Value.Secret() {
			out = append(out, e.Value.Ref)
		}
	}
	return out
}

// rendered is the command line with references in place of values, for
// policy (tool.command) and audit.
func (s *Server) rendered() string {
	parts := []string{s.Command}
	for _, a := range s.Args {
		parts = append(parts, a.display())
	}
	return strings.Join(parts, " ")
}

// ServersFrom reads every configured server, by name.
func ServersFrom(cfg *config.Config) (map[string]*Server, error) {
	out := map[string]*Server{}
	for _, inst := range Servers.Get(cfg) {
		s, err := serverOf(inst)
		if err != nil {
			return nil, err
		}
		out[s.Name] = s
	}
	return out, nil
}

// StoreRefs lists the store references of every configured server, so each
// is a redact target of its store: loaded with the store, refreshed with
// it and in the redaction set before the server starts.
func StoreRefs(cfg *config.Config) []string {
	servers, err := ServersFrom(cfg)
	if err != nil {
		return nil
	}
	var out []string
	for _, s := range servers {
		for _, r := range s.Refs() {
			if r.Kind() == config.RefStore {
				out = append(out, string(r))
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

var fields = []string{"command", "args", "env", "network", "display", "as", "allow-tools", "deny-tools", "ask-tools"}

func serverOf(inst config.Instance) (*Server, error) {
	where := func(f string) string { return inst.Key(CollectionKey, f) }
	if inst.Name == ReservedName {
		return nil, fmt.Errorf("%s.%s: the name %s is reserved for scrim's own MCP server", CollectionKey, inst.Name, ReservedName)
	}
	for k := range inst.Fields {
		if !slices.Contains(fields, k) {
			return nil, fmt.Errorf("%s.%s: unknown field %s", CollectionKey, inst.Name, k)
		}
	}
	s := &Server{Name: inst.Name, Command: inst.String("command"), Network: NetworkScrim, As: AsScrim,
		Tools: ToolPolicy{Allow: []string{"*"}}}
	switch {
	case s.Command == "":
		return nil, fmt.Errorf("%s: must be an absolute path or a program name", where("command"))
	case strings.ContainsAny(s.Command, `/\`):
		// A Unix path passes on Windows too, as for exec.path: the broker
		// refuses to start servers there, but the configuration loads.
		native := filepath.IsAbs(s.Command) && filepath.Clean(s.Command) == s.Command
		unix := path.IsAbs(s.Command) && path.Clean(s.Command) == s.Command
		if !native && !unix {
			return nil, fmt.Errorf("%s: a path must be absolute and clean", where("command"))
		}
	}
	if raw, ok := inst.Field("args"); ok {
		items, ok := raw.([]any)
		if !ok {
			return nil, fmt.Errorf("%s: must be a list", where("args"))
		}
		for i, it := range items {
			v, err := valueOf(it)
			if err != nil {
				return nil, fmt.Errorf("%s[%d]: %w", where("args"), i, err)
			}
			s.Args = append(s.Args, v)
		}
	}
	if raw, ok := inst.Field("env"); ok {
		m, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s: must be a map of variable names to values", where("env"))
		}
		for _, k := range sortedKeys(m) {
			if !validEnvName(k) {
				return nil, fmt.Errorf("%s: %q is not a variable name", where("env"), k)
			}
			v, err := valueOf(m[k])
			if err != nil {
				return nil, fmt.Errorf("%s.%s: %w", where("env"), k, err)
			}
			s.Env = append(s.Env, EnvVar{Name: k, Value: v})
		}
	}
	if n := inst.String("network"); n != "" {
		if n != NetworkScrim && n != NetworkDirect {
			return nil, fmt.Errorf("%s: must be scrim or direct", where("network"))
		}
		s.Network = n
	} else if _, set := inst.Field("network"); set {
		return nil, fmt.Errorf("%s: must be scrim or direct", where("network"))
	}
	if raw, ok := inst.Field("display"); ok {
		b, ok := raw.(bool)
		if !ok {
			return nil, fmt.Errorf("%s: must be true or false", where("display"))
		}
		s.Display = b
	}
	if a := inst.String("as"); a != "" {
		if a != AsScrim && a != AsExecUser {
			return nil, fmt.Errorf("%s: must be scrim or exec-user", where("as"))
		}
		s.As = a
	} else if _, set := inst.Field("as"); set {
		return nil, fmt.Errorf("%s: must be scrim or exec-user", where("as"))
	}
	var err error
	for _, f := range []struct {
		name string
		dst  *[]string
	}{{"allow-tools", &s.Tools.Allow}, {"deny-tools", &s.Tools.Deny}, {"ask-tools", &s.Tools.Ask}} {
		raw, ok := inst.Field(f.name)
		if !ok {
			continue
		}
		if *f.dst, err = globs(raw); err != nil {
			return nil, fmt.Errorf("%s: %w", where(f.name), err)
		}
	}
	return s, nil
}

// valueOf reads a plain string or {secret: <reference>}.
func valueOf(raw any) (Value, error) {
	switch v := raw.(type) {
	case string:
		if strings.ContainsRune(v, 0) {
			return Value{}, errors.New("must not hold a NUL byte")
		}
		return Value{Text: v}, nil
	case int, int64, float64, bool:
		return Value{Text: fmt.Sprint(v)}, nil
	case map[string]any:
		ref, ok := v["secret"].(string)
		if !ok || len(v) != 1 {
			return Value{}, errors.New("must be a string or {secret: <reference>}")
		}
		r := config.SecretRef(ref)
		switch r.Kind() {
		case config.RefStore, config.RefEnv, config.RefFile, config.RefCredential:
		default:
			return Value{}, errors.New("secret must be a store, env:, file: or cred: reference, never the value itself")
		}
		return Value{Ref: r}, nil
	}
	return Value{}, errors.New("must be a string or {secret: <reference>}")
}

func globs(raw any) ([]string, error) {
	items, ok := raw.([]any)
	if !ok {
		return nil, errors.New("must be a list of tool name globs")
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		s, ok := it.(string)
		if !ok || s == "" {
			return nil, errors.New("must be a list of tool name globs")
		}
		out = append(out, s)
	}
	return out, nil
}

func validEnvName(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if c != '_' && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return true
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// ToolPolicy is a server's allow, deny and ask lists over its tool names.
type ToolPolicy struct {
	Allow, Deny, Ask []string
}

// Verdict is what the lists say about one tool.
type Verdict int

// Verdicts.
const (
	// NotListed: no allow-tools glob matches; the call is refused.
	NotListed Verdict = iota
	// Denied: a deny-tools glob matches; the call is refused.
	Denied
	// Ask: an ask-tools glob matches; the call waits for an approval.
	Ask
	// Allowed: the call goes through the policy rules, allowed unless a rule
	// denies or asks.
	Allowed
)

// Check decides a tool by name. Deny wins over ask, ask over allow.
func (p ToolPolicy) Check(tool string) Verdict {
	match := func(globs []string) bool {
		return slices.ContainsFunc(globs, func(g string) bool { return policy.Glob(g, tool) })
	}
	switch {
	case match(p.Deny):
		return Denied
	case !match(p.Allow):
		return NotListed
	case match(p.Ask):
		return Ask
	}
	return Allowed
}

// Visible reports whether the agent sees the tool in tools/list.
func (p ToolPolicy) Visible(tool string) bool {
	v := p.Check(tool)
	return v == Allowed || v == Ask
}
