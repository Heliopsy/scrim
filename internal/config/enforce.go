// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v4"
)

// keyEnforce is the reserved top-level file key that locks settings
// against the config files below the file's layer.
const keyEnforce = "enforce"

// Layers of config files, most general first. A file's `enforce` list
// locks settings against every layer after its own (docs/configuration.md,
// "Enforcing settings").
const (
	// LayerSystem is <systemDir>/config.yaml.
	LayerSystem = iota
	// LayerUser is the user's config file, or the files --config and
	// SCRIM_CONFIG name for a command.
	LayerUser
	// LayerProject is the project config files scrim run layers over the
	// user's for a session (.scrim.yaml, .scrim.local.yaml).
	LayerProject
)

var layerNames = map[int]string{LayerSystem: "system", LayerUser: "user", LayerProject: "project"}

// lock is one entry of a file's `enforce` list.
type lock struct {
	key    string
	layer  int
	source Source
}

// covers reports whether the lock on l covers key: the key itself or a
// key below it.
func (l lock) covers(key string) bool {
	return key == l.key || strings.HasPrefix(key, l.key+".")
}

// layerMark says that the values found from rawFrom (Raws) and colFrom
// (collection values) on come from a file of layer, until the next mark.
type layerMark struct {
	rawFrom, colFrom int
	layer            int
	// lockedOnly keeps only the values the file's own layer locks: the
	// system file read for its `enforce` list while a user file shadows it.
	lockedOnly bool
}

// enforceEntries records the `enforce` list v of file, checking every
// entry names a setting, a collection, a collection instance or field, or
// a section.
func (fs *FileSet) enforceEntries(file string, v *yaml.Node) {
	src := fileSource(file, v.Line)
	if v.Kind != yaml.SequenceNode {
		fs.problems = append(fs.problems, &Problem{Key: keyEnforce, Source: src, Err: fmt.Errorf("must be a list of setting keys or sections")})
		return
	}
	for _, item := range v.Content {
		isrc := fileSource(file, item.Line)
		if item.Kind != yaml.ScalarNode || item.Tag == "!!null" || item.Value == "" {
			fs.problems = append(fs.problems, &Problem{Key: keyEnforce, Source: isrc, Err: fmt.Errorf("entries must be setting keys or sections")})
			continue
		}
		key := item.Value
		if !fs.reg.enforceable(key) {
			fs.problems = append(fs.problems, &Problem{Key: keyEnforce, Source: isrc,
				Err: fmt.Errorf("%s names no setting, collection or section", key)})
			continue
		}
		fs.locks = append(fs.locks, lock{key: key, layer: fs.layer, source: isrc})
	}
}

// enforceable reports whether key can be locked: a setting, a section of
// settings, a collection, or an instance of one or a field of an instance.
func (r *Registry) enforceable(key string) bool {
	if _, ok := r.Lookup(key); ok {
		return true
	}
	segs := strings.Split(key, ".")
	if col, n := r.collectionAt(segs); col != nil {
		return n == len(segs) || instanceNamePattern.MatchString(segs[n])
	}
	return r.isSection(key)
}

// beginLayer starts the values of a top-level file of layer.
func (fs *FileSet) beginLayer(layer int, lockedOnly bool) {
	fs.layer = layer
	fs.marks = append(fs.marks, layerMark{rawFrom: len(fs.Raws), colFrom: len(fs.colRaws), layer: layer, lockedOnly: lockedOnly})
}

// markAt returns the mark of the value at index i of Raws (col false) or
// of the collection values (col true).
func (fs *FileSet) markAt(i int, col bool) (layerMark, bool) {
	var found layerMark
	ok := false
	for _, m := range fs.marks {
		from := m.rawFrom
		if col {
			from = m.colFrom
		}
		if from > i {
			break
		}
		found, ok = m, true
	}
	return found, ok
}

// lockFor returns the most general lock that covers key from a layer above
// layer.
func (fs *FileSet) lockFor(key string, layer int) (lock, bool) {
	var best lock
	ok := false
	for _, l := range fs.locks {
		if l.layer < layer && l.covers(key) && (!ok || l.layer < best.layer) {
			best, ok = l, true
		}
	}
	return best, ok
}

// lockedBySelf reports whether a lock of layer itself covers key.
func (fs *FileSet) lockedBySelf(key string, layer int) bool {
	for _, l := range fs.locks {
		if l.layer == layer && l.covers(key) {
			return true
		}
	}
	return false
}

// applyLocks drops the values that a lock of a more general layer covers,
// with a warning naming the key, the file that set it and the file that
// locked it, and the values of a lockedOnly file that its layer does not
// lock. Values from no file layer (no mark) are kept.
func (fs *FileSet) applyLocks() []Warning {
	if len(fs.marks) == 0 {
		return nil
	}
	var warnings []Warning
	warned := map[string]bool{}
	drop := func(key string, src Source, m layerMark) bool {
		if m.lockedOnly {
			return !fs.lockedBySelf(key, m.layer)
		}
		l, ok := fs.lockFor(key, m.layer)
		if !ok {
			return false
		}
		file := sourceFile(src)
		if id := key + "\x00" + file; !warned[id] {
			warned[id] = true
			warnings = append(warnings, Warning{Key: key, Source: src, Message: fmt.Sprintf(
				"ignored: the %s configuration %s enforces %s, so this %s file cannot change it",
				layerNames[l.layer], sourceFile(l.source), l.key, layerNames[m.layer])})
		}
		return true
	}
	kept := fs.Raws[:0:0]
	for i, raw := range fs.Raws {
		if m, ok := fs.markAt(i, false); ok && drop(raw.Key, raw.Source, m) {
			continue
		}
		kept = append(kept, raw)
	}
	fs.Raws = kept
	keptCol := fs.colRaws[:0:0]
	for i, cr := range fs.colRaws {
		if m, ok := fs.markAt(i, true); ok && drop(cr.key(), cr.source, m) {
			continue
		}
		keptCol = append(keptCol, cr)
	}
	fs.colRaws = keptCol
	return warnings
}

// sourceFile is the file of a file source, without its line.
func sourceFile(src Source) string {
	name := src.Name
	if i := strings.LastIndexByte(name, ':'); i > 0 && i > len(filepath.VolumeName(name)) {
		if _, err := fmt.Sscanf(name[i+1:], "%d", new(int)); err == nil {
			return name[:i]
		}
	}
	return name
}

// loadLayers is [LoadFiles] with each file's layer recorded: paths from
// index nBase on (when not negative) are the project's, the system file is
// the system layer and every other file the user's. A system file that
// the paths do not include, because a user file shadows it, is read first
// for its `enforce` list, and only the values it locks are kept.
func loadLayers(r *Registry, paths []string, nBase int, systemDir string) (*FileSet, error) {
	if systemDir == "" {
		systemDir = SystemConfigDir
	}
	sys := filepath.Join(systemDir, configFileName)
	fs := &FileSet{reg: r, watch: map[string]bool{}}
	if !containsFile(paths, sys) && hasEnforce(sys) {
		unknown, problems := len(fs.Unknown), len(fs.problems)
		fs.beginLayer(LayerSystem, true)
		fs.load(sys, Source{})
		// The rest of a shadowed system file does not apply: neither its
		// unknown keys nor its bad values of settings it does not lock
		// stop the build.
		fs.Unknown = fs.Unknown[:unknown]
		kept := fs.problems[:problems]
		for _, p := range fs.problems[problems:] {
			var pr *Problem
			if !errors.As(p, &pr) || pr.Key == "" || pr.Key == keyEnforce || fs.lockedBySelf(pr.Key, LayerSystem) {
				kept = append(kept, p)
			}
		}
		fs.problems = kept
	}
	for i, p := range paths {
		layer := LayerUser
		switch {
		case nBase >= 0 && i >= nBase:
			layer = LayerProject
		case sameFile(p, sys):
			layer = LayerSystem
		}
		fs.beginLayer(layer, false)
		fs.load(p, Source{})
	}
	return fs, errors.Join(fs.problems...)
}

// hasEnforce reports whether the config file at path exists and has an
// `enforce` list at its top level.
func hasEnforce(path string) bool {
	if regularFile(path) != nil {
		return false
	}
	data, err := readConfigFile(path)
	if err != nil {
		return false
	}
	var doc map[string]any
	if yaml.Unmarshal(data, &doc) != nil {
		return false
	}
	_, ok := doc[keyEnforce]
	return ok
}
