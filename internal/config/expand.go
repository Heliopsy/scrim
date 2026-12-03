// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
)

// ExpandedPath is a path setting, collection field or file: reference whose
// value was written with `~` or `${NAME}` and expanded when the
// configuration was built, for `scrim status` and `scrim config show`. Both
// forms are paths or reference forms, never secret values.
type ExpandedPath struct {
	Key     string `json:"key"`
	Written string `json:"written"`
	Value   string `json:"value"`
	Source  string `json:"source"`
}

// xdgDefaults are the XDG base directories that have a default below HOME,
// used when the variable is unset, empty or not absolute (as the XDG Base
// Directory specification says). XDG_RUNTIME_DIR has no default.
var xdgDefaults = map[string]string{
	"XDG_CONFIG_HOME": ".config",
	"XDG_DATA_HOME":   ".local/share",
	"XDG_STATE_HOME":  ".local/state",
	"XDG_CACHE_HOME":  ".cache",
}

// ExpandPath expands a path written in a configuration value: a leading `~`
// or `~/` becomes $HOME and `${NAME}` becomes the variable NAME of env.
// Anything else, `$NAME` without braces included, is kept as written. A
// variable that is unset or empty is an error, never an empty string, and so
// is a value that expands to a relative path. An expanded path is cleaned
// ([filepath.Clean]); a value with nothing to expand is returned as written.
// changed reports whether anything was expanded. Expanding an expanded path again changes nothing
// unless a variable's value itself holds `${`.
func ExpandPath(p string, env map[string]string) (out string, changed bool, err error) {
	var b strings.Builder
	rest := p
	if rest == "~" || strings.HasPrefix(rest, "~/") || (filepath.Separator == '\\' && strings.HasPrefix(rest, `~\`)) {
		home, err := homeDir(env)
		if err != nil {
			return "", false, err
		}
		b.WriteString(home)
		rest = rest[1:]
		changed = true
	}
	for {
		i := strings.Index(rest, "${")
		if i < 0 {
			b.WriteString(rest)
			break
		}
		b.WriteString(rest[:i])
		end := strings.IndexByte(rest[i:], '}')
		if end < 0 {
			return "", false, fmt.Errorf("%q has a ${ without a closing }", p)
		}
		val, err := lookupVar(rest[i+2:i+end], env)
		if err != nil {
			return "", false, err
		}
		b.WriteString(val)
		rest = rest[i+end+1:]
		changed = true
	}
	out = b.String()
	if !changed {
		return out, false, nil
	}
	if !filepath.IsAbs(out) {
		return "", false, fmt.Errorf("%q expands to %q, which is not an absolute path", p, out)
	}
	// An expanded path is cleaned, so `${HOME}/x` with HOME ending in a
	// separator, or a Windows HOME followed by `/x`, gives one form.
	return filepath.Clean(out), true, nil
}

func homeDir(env map[string]string) (string, error) {
	home := env["HOME"]
	switch {
	case home == "":
		return "", errors.New("~ needs HOME, which is not set")
	case !filepath.IsAbs(home):
		return "", fmt.Errorf("~ needs an absolute HOME, but HOME is %q", home)
	}
	return home, nil
}

func lookupVar(name string, env map[string]string) (string, error) {
	if !envNamePattern.MatchString(name) {
		if n, ok := strings.CutPrefix(name, "env:"); ok && envNamePattern.MatchString(n) {
			return "", fmt.Errorf("${%s}: write ${%s}; a path reads the variable directly, and env: is the form of a secret reference", name, n)
		}
		return "", fmt.Errorf("${%s}: %q is not a valid environment variable name", name, name)
	}
	val, ok := env[name]
	if sub, isXDG := xdgDefaults[name]; isXDG && !filepath.IsAbs(val) {
		home, err := homeDir(env)
		if err != nil {
			return "", fmt.Errorf("${%s} is not set and its default needs HOME: %w", name, err)
		}
		return filepath.Join(home, filepath.FromSlash(sub)), nil
	}
	switch {
	case !ok:
		return "", fmt.Errorf("${%s} is not set", name)
	case val == "":
		return "", fmt.Errorf("${%s} is empty", name)
	}
	return val, nil
}

// expandRaws expands the path settings and the paths of file: references
// among raws, with env. A value that fails is dropped and reported; the
// others are returned with their expanded value. Every expansion is recorded
// in into, by key, so the last one applied wins as it does in [Load].
func expandRaws(r *Registry, raws []Raw, env map[string]string, into map[string]ExpandedPath) ([]Raw, []error) {
	out := make([]Raw, 0, len(raws))
	var errs []error
	for _, raw := range raws {
		s, ok := r.Lookup(raw.Key)
		if !ok {
			out = append(out, raw)
			continue
		}
		var (
			v       any
			written string
			changed bool
			err     error
		)
		switch {
		case s.Kind == KindSecretRef:
			str, isStr := raw.Value.(string)
			if !isStr || !strings.HasPrefix(str, "file:") {
				out = append(out, raw)
				continue
			}
			var p string
			p, changed, err = ExpandPath(strings.TrimPrefix(str, "file:"), env)
			v, written = "file:"+p, str
		case s.Path:
			parsed, perr := parse(s.Kind, raw.Value)
			if perr != nil {
				out = append(out, raw) // Load reports the type error
				continue
			}
			v, changed, err = expandSettingValue(s, parsed, env)
			written = FormatValue(parsed)
		default:
			out = append(out, raw)
			continue
		}
		if err != nil {
			errs = append(errs, &Problem{Key: s.Key, Source: raw.Source, Err: err})
			continue
		}
		if changed {
			raw.Value = v
			into[s.Key] = ExpandedPath{Key: s.Key, Written: written, Value: FormatValue(v), Source: raw.Source.String()}
		} else {
			delete(into, s.Key)
		}
		out = append(out, raw)
	}
	return out, errs
}

func expandSettingValue(s *Setting, v any, env map[string]string) (any, bool, error) {
	switch t := v.(type) {
	case string:
		if s.PathPrefix != "" {
			p, ok := strings.CutPrefix(t, s.PathPrefix)
			if !ok {
				return t, false, nil
			}
			e, changed, err := ExpandPath(p, env)
			return s.PathPrefix + e, changed, err
		}
		return ExpandPath(t, env)
	case []string:
		out := make([]string, len(t))
		anyChanged := false
		for i, item := range t {
			e, changed, err := ExpandPath(item, env)
			if err != nil {
				return nil, false, fmt.Errorf("item %d: %w", i+1, err)
			}
			out[i] = e
			anyChanged = anyChanged || changed
		}
		return out, anyChanged, nil
	}
	return v, false, nil
}

// expandCollections expands the path fields (KeyMaterialFields and
// PathFields) and the paths of file: references in the secret fields of
// every instance, with env.
func expandCollections(r *Registry, states map[string]colState, env map[string]string, into map[string]ExpandedPath) []error {
	var errs []error
	for _, col := range r.Collections() {
		st := states[col.Key]
		for _, name := range slices.Sorted(maps.Keys(st)) {
			inst := st[name]
			for _, f := range col.pathFields() {
				v, ok := inst.Field(f)
				if !ok {
					continue
				}
				key, src := inst.Key(col.Key, f), inst.Sources[f]
				nv, written, changed, err := expandFieldValue(v, col.PathPrefixes[f], false, env)
				if err != nil {
					errs = append(errs, &Problem{Key: key, Source: src, Err: err})
					continue
				}
				if changed {
					inst.setLeaf(strings.Split(f, "."), nv, src)
					into[key] = ExpandedPath{Key: key, Written: written, Value: FormatValue(fieldText(nv)), Source: src.String()}
				}
			}
			for _, f := range col.SecretFields {
				v, ok := inst.Fields[f]
				if !ok {
					continue
				}
				key, src := inst.Key(col.Key, f), inst.Sources[f]
				nv, written, changed, err := expandFieldValue(v, "file:", true, env)
				if err != nil {
					errs = append(errs, &Problem{Key: key, Source: src, Err: err})
					continue
				}
				if changed {
					inst.setLeaf([]string{f}, nv, src)
					into[key] = ExpandedPath{Key: key, Written: written, Value: nv.(string), Source: src.String()}
				}
			}
		}
	}
	return errs
}

// expandFieldValue expands one collection field: a path string or a list of
// them. With a prefix, only a string that starts with it is expanded, after
// it; a secret field (ref) is expanded only as the path of a file:
// reference, and never as a list.
func expandFieldValue(v any, prefix string, ref bool, env map[string]string) (out any, written string, changed bool, err error) {
	switch t := v.(type) {
	case string:
		p, ok := strings.CutPrefix(t, prefix)
		if !ok {
			return t, "", false, nil
		}
		e, changed, err := ExpandPath(p, env)
		return prefix + e, t, changed, err
	case []any:
		if ref || prefix != "" {
			return v, "", false, nil
		}
		items := make([]any, len(t))
		var texts []string
		for i, it := range t {
			s, ok := it.(string)
			if !ok {
				items[i] = it
				continue
			}
			e, c, err := ExpandPath(s, env)
			if err != nil {
				return nil, "", false, fmt.Errorf("item %d: %w", i+1, err)
			}
			items[i] = e
			texts = append(texts, s)
			changed = changed || c
		}
		return items, FormatValue(texts), changed, nil
	}
	return v, "", false, nil
}

// fieldText renders a collection field value for [ExpandedPath].
func fieldText(v any) any {
	if items, ok := v.([]any); ok {
		out := make([]string, 0, len(items))
		for _, it := range items {
			out = append(out, fmt.Sprint(it))
		}
		return out
	}
	return v
}

// pathFields are the fields of every instance that hold paths.
func (col *CollectionSpec) pathFields() []string {
	out := slices.Clone(col.KeyMaterialFields)
	for _, f := range col.PathFields {
		if !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

// ExpandedPaths lists the values of c written with `~` or `${NAME}`, sorted
// by key, with the form written and the expanded value.
func (c *Config) ExpandedPaths() []ExpandedPath {
	out := slices.Clone(c.expanded)
	slices.SortFunc(out, func(a, b ExpandedPath) int { return strings.Compare(a.Key, b.Key) })
	return out
}
