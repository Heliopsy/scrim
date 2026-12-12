// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// Origins of [OwnPath] entries that are not a setting key.
const (
	// OwnOriginConfigFile is a config file scrim read.
	OwnOriginConfigFile = "config file"
	// OwnOriginStateDir is scrim's local state directory (StateDir).
	OwnOriginStateDir = "state directory"
	// OwnOriginAdminSocket is the daemon's admin API socket and
	// OwnOriginDaemonInfo its info file (daemon.json). Neither holds a
	// secret; `scrim run` hides them from sessions all the same.
	OwnOriginAdminSocket = "admin socket"
	OwnOriginDaemonInfo  = "daemon info file"
)

// OwnPath is a file or directory scrim reads secrets or key material from:
// the target of a file: reference, a config file, the state directory, a
// key-material setting or store field. It is a path, never content.
type OwnPath struct {
	// Path is absolute and clean.
	Path string `json:"path"`
	// Origin names what points at it: the setting or field key, or one of
	// the OwnOrigin constants.
	Origin string `json:"origin"`
	// ReadOnly says sessions may read the path but not change it, rather
	// than not see it: a config file that holds no literal secret. The
	// agent can read its own policy and a repository that tracks the file
	// works in the session; a write, which scrim would load, is refused.
	ReadOnly bool `json:"read_only,omitempty"`
}

// OwnPaths lists the files and directories this configuration makes scrim
// read secrets or key material from, by path, each once (the first origin
// wins), sorted by path. Relative paths are left out, and so is a
// key-material setting whose feature the configuration does not use
// ([Spec.KeyMaterialWhen]), even at a non-empty default. `scrim run` hides
// them from sessions (specs/credential-injection, "Session filesystem view
// hides scrim's own files").
func (c *Config) OwnPaths() []OwnPath {
	var out []OwnPath
	seen := map[string]bool{}
	add := func(p, origin string) {
		if p == "" || !filepath.IsAbs(p) {
			return
		}
		p = filepath.Clean(p)
		if seen[p] {
			return
		}
		seen[p] = true
		out = append(out, OwnPath{Path: p, Origin: origin})
	}
	for _, f := range c.secretFields() {
		if f.ref.Kind() == RefFile {
			add(strings.TrimPrefix(string(f.ref), "file:"), f.key)
		}
	}
	// A file: reference can sit anywhere a component reads references
	// from: a map or list setting (identity.store-credentials), a field
	// that is not a declared secret field (an MCP server's
	// `env: {X: {secret: file:...}}`, a catalog entry's ref, an adapter
	// option). Every string value of every setting and collection instance
	// that is a file: reference counts, with its path expanded as
	// [Config.ResolveRef] expands it.
	addRef := func(v, origin string) {
		p, ok := strings.CutPrefix(v, "file:")
		if !ok {
			return
		}
		if e, _, err := ExpandPath(p, c.resolver.env); err == nil {
			add(e, origin)
		}
	}
	for _, e := range c.Entries() {
		if e.Setting.Kind == KindSecretRef {
			continue
		}
		walkStrings(e.Value, e.Setting.Key, addRef)
	}
	for _, e := range c.Entries() {
		if !e.Setting.KeyMaterialIn(c) {
			continue
		}
		p, _ := e.Value.(string)
		if p == "" || !filepath.IsAbs(p) {
			continue
		}
		add(p, e.Setting.Key)
		for _, suffix := range e.Setting.Companions {
			add(p+suffix, e.Setting.Key)
		}
	}
	if c.reg != nil {
		for _, col := range c.reg.Collections() {
			st := c.collections[col.Key]
			for _, name := range slices.Sorted(maps.Keys(st)) {
				inst := st[name]
				addKey := func(f, p string) {
					if p == "" || col.KeyMaterialPaths == nil {
						add(p, inst.Key(col.Key, f))
						return
					}
					for _, x := range col.KeyMaterialPaths(*inst, f, p) {
						add(x, inst.Key(col.Key, f))
					}
				}
				for _, f := range col.KeyMaterialFields {
					p := inst.String(f)
					if p == "" {
						p, _ = inst.Fields[f].(string)
					}
					addKey(f, p)
				}
				for _, f := range col.KeyMaterialLists {
					v, _ := inst.Field(f)
					for _, p := range pathList(v) {
						if x, err := ExpandHome(p); err == nil {
							addKey(f, x)
						}
					}
				}
				walkStrings(inst.Fields, col.Key+"."+name, addRef)
			}
		}
	}
	if dir, err := c.StateDir(); err == nil {
		add(dir, OwnOriginStateDir)
	}
	literal := map[string]bool{}
	for _, f := range c.secretFields() {
		if f.ref.Kind() == RefLiteral && f.source.Kind == SourceFile {
			// The source names the file and the line: /path/config.yaml:4.
			name := f.source.Name
			if i := strings.LastIndexByte(name, ':'); i > 0 {
				if _, err := strconv.Atoi(name[i+1:]); err == nil {
					name = name[:i]
				}
			}
			literal[filepath.Clean(name)] = true
		}
	}
	for _, f := range c.files {
		f = filepath.Clean(f)
		if seen[f] || f == "" || !filepath.IsAbs(f) {
			continue
		}
		seen[f] = true
		out = append(out, OwnPath{Path: f, Origin: OwnOriginConfigFile, ReadOnly: !literal[f]})
	}
	slices.SortFunc(out, func(a, b OwnPath) int { return strings.Compare(a.Path, b.Path) })
	return out
}

// pathList reads a key-material list field: a list of paths or of maps
// with a `path` key, or a comma-separated string.
func pathList(v any) []string {
	var out []string
	switch x := v.(type) {
	case string:
		for p := range strings.SplitSeq(x, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
	case []string:
		out = append(out, x...)
	case []any:
		for _, it := range x {
			switch e := it.(type) {
			case string:
				out = append(out, e)
			case map[string]any:
				if p, ok := e["path"].(string); ok {
					out = append(out, p)
				}
			}
		}
	}
	return out
}

// ExpandHome replaces a leading `~` or `~/` in p with the home directory of
// the user scrim runs as. Other paths are returned unchanged; `~user` is
// not expanded.
func ExpandHome(p string) (string, error) {
	if p != "~" && !strings.HasPrefix(p, "~/") {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, p[1:]), nil
}

// walkStrings calls fn with every string in v (a setting value or a
// collection instance's decoded fields) and the dotted key it sits at, in a
// stable order. List items are keyed by their index.
func walkStrings(v any, key string, fn func(s, key string)) {
	switch t := v.(type) {
	case string:
		fn(t, key)
	case []string:
		for i, s := range t {
			fn(s, key+"."+strconv.Itoa(i))
		}
	case map[string]string:
		for _, k := range slices.Sorted(maps.Keys(t)) {
			fn(t[k], key+"."+k)
		}
	case []any:
		for i, x := range t {
			walkStrings(x, key+"."+strconv.Itoa(i), fn)
		}
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(t)) {
			walkStrings(t[k], key+"."+k, fn)
		}
	}
}
