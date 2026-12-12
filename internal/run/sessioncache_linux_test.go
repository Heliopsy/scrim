// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestRunSessionTmpDir: a session in namespaces of its own gets a TMPDIR of
// its own under the session's cache directory, which is gone once the
// session ends.
func TestRunSessionTmpDir(t *testing.T) {
	requireNetwork(t)
	h := newHarness(t, true)
	env := baseEnv(t, envAgent+"=env", "TMPDIR=/tmp")
	cache := envMap(env)["XDG_CACHE_HOME"]
	var out, errb syncBuf
	err := Run(context.Background(), Options{
		Command: []string{selfAgent(t)}, Environ: env,
		Dir: t.TempDir(), Daemon: h.daemon(), Stdout: &out, Stderr: &errb, RuntimeDir: t.TempDir(),
		Network: NetworkOptions{Mode: NetworkProxyOnly},
	})
	if err != nil {
		t.Fatalf("run: %v\n%s", err, errb.String())
	}
	var tmp string
	for _, line := range strings.Split(out.String(), "\n") {
		if v, ok := strings.CutPrefix(line, "TMPDIR="); ok {
			tmp = v
		}
	}
	root := filepath.Join(cache, "scrim", "sessions")
	if !strings.HasPrefix(tmp, root+string(filepath.Separator)) || filepath.Base(tmp) != sessionTmpDir {
		t.Fatalf("TMPDIR in the session is %q, want one under %s", tmp, root)
	}
	if _, err := os.Stat(filepath.Dir(tmp)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the session's cache directory is still there after it ended: %v", err)
	}
}

// TestSweepSessionCaches: the cache directories of sessions that are gone
// are removed; those of live sessions, the session's own, a lock file just
// created and a recent directory from before lock files are kept.
func TestSweepSessionCaches(t *testing.T) {
	root := t.TempDir()
	old := time.Now().Add(-48 * time.Hour)
	mk := func(name string, lock bool, at time.Time) string {
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Join(dir, sessionTmpDir), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, sessionTmpDir, "big"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if lock {
			l := filepath.Join(dir, sessionCacheLock)
			if err := os.WriteFile(l, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(l, at, at); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chtimes(dir, at, at); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	live := mk("live", true, old)
	f, err := os.Open(filepath.Join(live, sessionCacheLock))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil { //nolint:gosec // a descriptor
		t.Fatal(err)
	}
	dead := mk("dead", true, old)
	own := mk("own", true, old)
	fresh := mk("fresh", true, time.Now())
	legacyOld := mk("legacy-old", false, old)
	legacyNew := mk("legacy-new", false, time.Now())

	sweepSessionCaches(root, "own", nil)

	for dir, kept := range map[string]bool{live: true, dead: false, own: true, fresh: true, legacyOld: false, legacyNew: true} {
		_, err := os.Stat(dir)
		if gone := errors.Is(err, os.ErrNotExist); gone == kept {
			t.Errorf("%s: kept %v, want %v", filepath.Base(dir), !gone, kept)
		}
	}
}
