// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/heliopsy/scrim/internal/fsview"
	"github.com/heliopsy/scrim/internal/localapi"
)

// recordConfigs is a daemon's SessionConfigs that records what scrim run
// sent it.
type recordConfigs struct {
	mu       sync.Mutex
	prepared [][]string
	asked    [][]string
	bound    []string
	secrets  string
}

func (r *recordConfigs) Prepare(_ context.Context, files []string) (localapi.PreparedConfig, error) {
	r.mu.Lock()
	r.prepared = append(r.prepared, files)
	r.mu.Unlock()
	return localapi.PreparedConfig{
		MintedConfig: localapi.MintedConfig{Profile: "p1", Warnings: []string{"state.backend applies to the whole daemon"}},
		Bind: func(_ context.Context, id string) error {
			r.mu.Lock()
			r.bound = append(r.bound, id)
			r.mu.Unlock()
			return nil
		},
		Cancel: func() {},
	}, nil
}

func (r *recordConfigs) KnownOwnPaths() []localapi.OwnPath { return nil }

func (r *recordConfigs) OwnPaths(_ context.Context, files []string) ([]localapi.OwnPath, error) {
	r.mu.Lock()
	r.asked = append(r.asked, files)
	r.mu.Unlock()
	return []localapi.OwnPath{{Path: r.secrets, Origin: "stores.repo.root"}}, nil
}

// TestSessionConfigReachesTheDaemon: scrim run names the repository's
// config files when it asks for scrim's own files and when it mints, hides
// what the daemon names for them and what it found itself, and reports the
// daemon's warnings.
func TestSessionConfigReachesTheDaemon(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no session filesystem view")
	}
	home := t.TempDir()
	repo := filepath.Join(home, "repo")
	secrets := filepath.Join(repo, "secrets")
	local := filepath.Join(home, ".config", "repo-key")
	for _, d := range []string{secrets, filepath.Dir(local)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(local, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgFile := filepath.Join(repo, ".scrim.yaml")
	if err := os.WriteFile(cfgFile, []byte("apiVersion: scrim.dev/v1\nkind: Config\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rc := &recordConfigs{secrets: secrets}
	h := newHarness(t, false)
	h.api.API.SessionConfigs = rc
	env := setEnv(baseEnv(t), "HOME", home)
	p, err := Prepare(context.Background(), Options{Command: []string{"true"}, Environ: env, Daemon: h.daemon(),
		RuntimeDir: shortDir(t), SessionConfig: []string{cfgFile},
		OwnPaths: []fsview.OwnPath{{Path: local, Origin: "stores.repo.age-identity"}},
		FSView:   FSViewOptions{Mode: fsview.ModeHome, PasswdHome: home}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close(context.Background())
	rc.mu.Lock()
	if len(rc.asked) != 1 || !slices.Equal(rc.asked[0], []string{cfgFile}) {
		t.Errorf("own paths asked for %v", rc.asked)
	}
	if len(rc.prepared) != 1 || !slices.Equal(rc.prepared[0], []string{cfgFile}) || len(rc.bound) != 1 || rc.bound[0] != p.Session.ID {
		t.Errorf("mint: prepared %v, bound %v", rc.prepared, rc.bound)
	}
	rc.mu.Unlock()
	hidden := map[string]bool{}
	for _, e := range p.Plan.FSView.Entries {
		if e.Hidden() {
			hidden[e.Target] = true
		}
	}
	if !hidden[secrets] || !hidden[local] {
		t.Errorf("hidden %v, want the daemon's %s and the run's own %s", hidden, secrets, local)
	}
	if !slices.ContainsFunc(p.Plan.Warnings, func(w string) bool { return strings.Contains(w, "state.backend applies to the whole daemon") }) {
		t.Errorf("the daemon's warning is not reported: %q", p.Plan.Warnings)
	}
}
