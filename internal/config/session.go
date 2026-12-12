// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Project config files: a repository's own scrim configuration, looked for
// in the directory `scrim run` starts in and its parents up to the
// repository root. The local file is meant to stay untracked.
const (
	ProjectConfigFile      = ".scrim.yaml"
	ProjectLocalConfigFile = ".scrim.local.yaml"
)

// Session is the configuration of one `scrim run` session: the user/global
// configuration every session shares, with the project's files layered on
// top (docs/run.md, "Configuration per repository").
type Session struct {
	// Base are the user/global config files: the first existing file of the
	// search path, or none.
	Base []string
	// Project are the session's own config files, absolute, in layering
	// order (later wins). Empty outside a project with a config.
	Project []string
	// Explicit says Project came from --config or SCRIM_CONFIG rather than
	// from the project files found in the directory tree.
	Explicit bool
	// Root is the directory Project is in: the repository root (the
	// closest directory above the files holding .git, below the home
	// directory) or, outside a repository, the directory holding them. The
	// daemon reads only project files that resolve inside it. Empty
	// without project files.
	Root string
}

// ResolveSession finds the configuration of a session started in dir. The
// base is the search path ($XDG_CONFIG_HOME/scrim/config.yaml,
// ~/.config/scrim/config.yaml, <systemDir>/config.yaml), never SCRIM_CONFIG.
// The project is the explicit list (--config, then SCRIM_CONFIG) when there
// is one, less the base file if it names it; otherwise .scrim.yaml and
// .scrim.local.yaml from the closest directory, from dir up to the
// repository root, holding either.
func ResolveSession(explicit []string, env map[string]string, dir, systemDir string) (Session, error) {
	base, err := Discover(nil, withoutConfigEnv(env), systemDir)
	if err != nil {
		return Session{}, err
	}
	s := Session{Base: base.Paths}
	if len(explicit) > 0 || env[EnvConfig] != "" {
		d, err := Discover(explicit, env, systemDir)
		if err != nil {
			return Session{}, err
		}
		s.Explicit = true
		for _, p := range d.Paths {
			if !containsFile(s.Base, p) && !containsFile(s.Project, p) {
				s.Project = append(s.Project, p)
			}
		}
		s.Root = projectRoot(s.Project, env["HOME"])
		return s, nil
	}
	s.Project = FindProject(dir, env["HOME"])
	s.Root = projectRoot(s.Project, env["HOME"])
	return s, nil
}

// projectRoot is the directory files are in: the repository root above
// their common directory (the closest directory holding .git, below the
// home directory), or else that common directory. Empty for no files.
func projectRoot(files []string, home string) string {
	if len(files) == 0 {
		return ""
	}
	sep := string(filepath.Separator)
	common := filepath.Dir(filepath.Clean(files[0]))
	for _, f := range files[1:] {
		d := filepath.Dir(filepath.Clean(f))
		for common != d && !strings.HasPrefix(d, strings.TrimSuffix(common, sep)+sep) {
			parent := filepath.Dir(common)
			if parent == common {
				break
			}
			common = parent
		}
	}
	if home != "" {
		home = filepath.Clean(home)
	}
	for dir := common; home == "" || dir != home; {
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return common
}

// Options is the [Options] that builds this session's configuration from o:
// the base files and then the project files.
func (s Session) Options(o Options) Options {
	o.ConfigPaths = nil
	o.BaseOnly = true
	o.ProjectPaths = slices.Clone(s.Project)
	return o
}

// FindProject returns the project config files of the closest directory,
// from dir up to the repository root (the first directory holding .git),
// that holds .scrim.yaml or .scrim.local.yaml, in layering order. The home
// directory and the directories above it are not searched: a file there is
// not a project's. Nil when there is none.
func FindProject(dir, home string) []string {
	if dir == "" {
		return nil
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil
	}
	if home != "" {
		home = filepath.Clean(home)
	}
	for {
		sep := string(filepath.Separator)
		if home != "" && (dir == home || strings.HasPrefix(home, strings.TrimSuffix(dir, sep)+sep)) {
			return nil
		}
		var out []string
		for _, name := range []string{ProjectConfigFile, ProjectLocalConfigFile} {
			p := filepath.Join(dir, name)
			if regularFile(p) == nil {
				out = append(out, p)
			}
		}
		if len(out) > 0 {
			return out
		}
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil
		}
		dir = parent
	}
}

// discoverLayered is the discovery of a layered build: base, or the search
// path without base (SCRIM_CONFIG ignored), then the project files, each of
// which must exist. A project file that is a base file is not read twice.
// It also returns where the project files start in the paths.
func discoverLayered(base, project []string, env map[string]string, systemDir string) (Discovery, int, error) {
	var d Discovery
	var err error
	if len(base) > 0 {
		d, err = Discover(base, env, systemDir)
	} else {
		d, err = Discover(nil, withoutConfigEnv(env), systemDir)
	}
	if err != nil {
		return d, -1, err
	}
	nBase := len(d.Paths)
	var errs []error
	for _, p := range project {
		abs, err := filepath.Abs(p)
		if err != nil {
			errs = append(errs, &Problem{Err: fmt.Errorf("config file %s: %w", p, err)})
			continue
		}
		if err := regularFile(abs); err != nil {
			errs = append(errs, &Problem{Err: fmt.Errorf("config file %s: %w", abs, err)})
			continue
		}
		if !containsFile(d.Paths, abs) {
			d.Paths = append(d.Paths, abs)
		}
	}
	return d, nBase, errors.Join(errs...)
}

// SessionHash identifies a set of project config files by their paths and
// contents, so a session started after one of them changed gets a new
// profile. Included files are not part of it. Empty for no files.
func SessionHash(paths []string) (string, error) {
	if len(paths) == 0 {
		return "", nil
	}
	h := sha256.New()
	for _, p := range paths {
		data, err := os.ReadFile(p) //nolint:gosec // a config file the caller named
		if err != nil {
			var pe *fs.PathError
			if errors.As(err, &pe) {
				err = pe.Err
			}
			return "", fmt.Errorf("config file %s: %w", p, err)
		}
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(data)
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// WithoutConfigEnv returns environ without SCRIM_CONFIG, for a daemon that
// must read the user/global configuration only.
func WithoutConfigEnv(environ []string) []string {
	out := make([]string, 0, len(environ))
	for _, kv := range environ {
		if !strings.HasPrefix(kv, EnvConfig+"=") {
			out = append(out, kv)
		}
	}
	return out
}

func withoutConfigEnv(env map[string]string) map[string]string {
	if _, ok := env[EnvConfig]; !ok {
		return env
	}
	out := make(map[string]string, len(env))
	for k, v := range env {
		if k != EnvConfig {
			out[k] = v
		}
	}
	return out
}

// containsFile reports whether list names p, as the same path or the same
// file through a symbolic link.
func containsFile(list []string, p string) bool {
	for _, q := range list {
		if sameFile(q, p) {
			return true
		}
	}
	return false
}

func sameFile(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	fa, err := os.Stat(a)
	if err != nil {
		return false
	}
	fb, err := os.Stat(b)
	if err != nil {
		return false
	}
	return os.SameFile(fa, fb)
}

// Options returns the options the Manager builds its configuration from,
// with the environment it froze, so a session profile is built the same
// way over the same base.
func (m *Manager) Options() Options {
	o := m.opts
	o.ConfigPaths = slices.Clone(o.ConfigPaths)
	o.ProjectPaths = slices.Clone(o.ProjectPaths)
	o.Environ = slices.Clone(o.Environ)
	return o
}

// LayerOptions returns o with project layered over the files o reads: the
// configuration of a session started in a project, over a daemon's own.
func LayerOptions(o Options, project []string) Options {
	o.ProjectPaths = append(slices.Clone(o.ProjectPaths), project...)
	if len(o.ConfigPaths) > 0 || (!o.BaseOnly && envHasConfig(o.Environ)) {
		// An explicitly configured daemon: its files, then the project's.
		paths := slices.Clone(o.ConfigPaths)
		if len(paths) == 0 {
			paths = filepath.SplitList(environMap(o.Environ)[EnvConfig])
		}
		o.ConfigPaths = paths
		o.BaseOnly = false
		return o
	}
	o.BaseOnly = true
	return o
}

func envHasConfig(environ []string) bool {
	env := environ
	if env == nil {
		env = os.Environ()
	}
	return environMap(env)[EnvConfig] != ""
}

// Wipe wipes the resolved secrets of a Config built outside a [Manager]
// once it is no longer used: a session profile's.
func (c *Config) Wipe() { c.wipe() }
