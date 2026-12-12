// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"github.com/heliopsy/scrim/internal/fsview"
)

// The session's cache directory, $XDG_CACHE_HOME/scrim/sessions/<id>: the
// session's own temporary directory (TMPDIR) and podman store, on disk
// rather than in the runtime directory's tmpfs. scrim run holds an
// exclusive lock on its lock file for the session's life and removes the
// directory when the session ends. A directory whose lock nobody holds was
// left by a scrim run that did not get to remove it (killed, crashed): the
// next scrim run removes it.

const (
	sessionCacheLock = ".lock"
	sessionTmpDir    = "tmp"
	// legacyCacheAge is how old a session cache directory without a lock
	// file (made before there was one) must be before it is swept.
	legacyCacheAge = 24 * time.Hour
	// freshCacheAge is how long a new lock file is left alone, between its
	// creation and its scrim run taking the lock.
	freshCacheAge = time.Minute
)

// sessionCacheState is the session's cache directory and its lock, held
// while the session runs.
type sessionCacheState struct {
	dir  string
	lock *os.File
}

// sessionCacheRoot is $XDG_CACHE_HOME/scrim/sessions of the agent's
// environment, ~/.cache when it is unset.
func sessionCacheRoot(env map[string]string) string {
	cache := env["XDG_CACHE_HOME"]
	if cache == "" {
		cache = filepath.Join(env["HOME"], ".cache")
	}
	return filepath.Join(cache, "scrim", "sessions")
}

// sessionCache creates the session's cache directory and takes its lock,
// once, then sweeps the directories of sessions that are gone in the
// background; later calls return it.
func (p *Prepared) sessionCache() (string, error) {
	if p.cache.dir != "" {
		return p.cache.dir, nil
	}
	dir := filepath.Join(sessionCacheRoot(envMap(p.opts.environ())), p.Session.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	f, err := os.OpenFile(filepath.Join(dir, sessionCacheLock), os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // the session's own directory
	if err != nil {
		return "", err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil { //nolint:gosec // a descriptor
		_ = f.Close()
		return "", err
	}
	p.cache = sessionCacheState{dir: dir, lock: f}
	go sweepSessionCaches(filepath.Dir(dir), p.Session.ID, p.opts.Log)
	return dir, nil
}

// planTmpDir gives a session in namespaces of its own (the namespace view
// or the session network) a temporary directory of its own: a daemon a
// program starts in the session (gopls -remote=auto, a build server) keeps
// the session's view and network after it ends, and programs outside must
// not find its socket in the shared /tmp. Without XDG_RUNTIME_DIR, scrim's
// own runtime directory is under the temporary directory, so TMPDIR stays.
func (p *Prepared) planTmpDir() error {
	env := envMap(p.opts.environ())
	v := p.Plan.FSView
	namespaced := p.Plan.Network.Namespaced() || (v.Active() && v.Mode == fsview.ModeNamespace)
	if p.Unprotected || !namespaced || env["XDG_RUNTIME_DIR"] == "" {
		return nil
	}
	const why = "a temporary directory of the session's own, removed when it ends"
	if p.opts.dry() {
		p.setPlanVar("TMPDIR", filepath.Join(sessionCacheRoot(env), "<session-id>", sessionTmpDir), why)
		return nil
	}
	dir, err := p.sessionCache()
	if err != nil {
		return refused("the session's cache directory: %v", err)
	}
	tmp := filepath.Join(dir, sessionTmpDir)
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return refused("the session's temporary directory: %v", err)
	}
	p.setPlanVar("TMPDIR", tmp, why)
	return nil
}

// removeSessionCache removes the session's cache directory and releases
// its lock.
func (p *Prepared) removeSessionCache() {
	if p.cache.dir == "" {
		return
	}
	if err := removeCacheDir(p.cache.dir); err != nil && p.opts.Log != nil {
		p.opts.Log.Warn("removing the session's cache directory failed", "dir", p.cache.dir, "error", err)
	}
	_ = p.cache.lock.Close()
	p.cache = sessionCacheState{}
}

// removeCacheDir removes a session cache directory. A podman store in it
// holds files of subordinate IDs, so it is removed inside podman's user
// namespace first.
func removeCacheDir(dir string) error {
	if _, err := os.Stat(filepath.Join(dir, containersDir)); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if podman, err := exec.LookPath("podman"); err == nil {
			_ = exec.CommandContext(ctx, podman, "unshare", "rm", "-rf", dir).Run() //nolint:gosec // podman from PATH, a session cache directory
		}
	}
	return os.RemoveAll(dir)
}

// sweepSessionCaches removes the cache directories under root, other than
// the session own's, that no live scrim run holds: their lock is free, or,
// made before there was a lock, they are older than legacyCacheAge.
func sweepSessionCaches(root, own string, log *slog.Logger) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() || e.Name() == own {
			continue
		}
		dir := filepath.Join(root, e.Name())
		lock, ok := staleCache(dir)
		if !ok {
			continue
		}
		err := removeCacheDir(dir)
		if lock != nil {
			_ = lock.Close()
		}
		if log == nil {
			continue
		}
		if err != nil {
			log.Warn("removing a stale session cache directory failed", "dir", dir, "error", err)
		} else {
			log.Info("removed the cache directory of a session that is gone", "dir", dir)
		}
	}
}

// staleCache reports whether dir belongs to no live session. When it has a
// lock file, the lock is returned held, so no other sweep removes it at the
// same time.
func staleCache(dir string) (*os.File, bool) {
	f, err := os.OpenFile(filepath.Join(dir, sessionCacheLock), os.O_RDWR, 0) //nolint:gosec // a session cache directory
	if errors.Is(err, os.ErrNotExist) {
		fi, err := os.Stat(dir)
		newest := time.Time{}
		if err == nil {
			newest = fi.ModTime()
		}
		if fi, err := os.Stat(filepath.Join(dir, containersDir)); err == nil && fi.ModTime().After(newest) {
			newest = fi.ModTime()
		}
		return nil, !newest.IsZero() && time.Since(newest) > legacyCacheAge
	}
	if err != nil {
		return nil, false
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil { //nolint:gosec // a descriptor
		_ = f.Close()
		return nil, false
	}
	// A lock file just created may not be locked yet by its scrim run.
	if fi, err := f.Stat(); err != nil || time.Since(fi.ModTime()) < freshCacheAge {
		_ = f.Close()
		return nil, false
	}
	return f, true
}
