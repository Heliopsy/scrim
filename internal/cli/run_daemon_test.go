// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/config"
)

// TestRunPrintEnvWithRealDaemon runs `scrim run --print-env` against a
// daemon started in process with the real data plane, as a user without a
// running scrim gets it.
func TestRunPrintEnvWithRealDaemon(t *testing.T) {
	dp := os.Getenv("SCRIM_TEST_DATAPLANE")
	if dp == "" || dp == "embedded" {
		t.Skip("SCRIM_TEST_DATAPLANE is not set; run `just test` to build and use the Rust data plane")
	}
	sock, err := os.MkdirTemp("", "scrim-r")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(sock) }()
	home := t.TempDir()
	e, out, errb := newEnv("HOME="+home, "XDG_STATE_HOME="+home, "XDG_CONFIG_HOME="+home, "XDG_RUNTIME_DIR="+sock,
		"SCRIM_DATAPLANE_PATH="+dp, "SCRIM_PROXY_LISTEN=127.0.0.1:0", "SCRIM_PROXY_FORWARD_LISTEN=127.0.0.1:0",
		"SCRIM_ADMIN_URL=unix:"+sock+"/admin.sock", "SCRIM_API_SOCKET="+sock+"/api.sock")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if code := Run(ctx, e, []string{"run", "--print-env", "--", "claude"}); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	for _, want := range []string{"ANTHROPIC_BASE_URL=http://127.0.0.1:", "HTTPS_PROXY=http://127.0.0.1:", "SCRIM_API_SOCKET=" + sock + "/api.sock", "NODE_EXTRA_CA_CERTS="} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("print-env lacks %q:\n%s", want, out.String())
		}
	}
	if _, err := os.Stat(sock + "/admin.sock"); !os.IsNotExist(err) {
		t.Fatal("the daemon started for the run is still running")
	}
}

// TestRunDaemonConfig: the daemon a run starts or looks for runs on the
// user configuration, unless the run's own files name another daemon
// (admin.url, api.socket): then they are that daemon's configuration, as
// before per-session configuration.
func TestRunDaemonConfig(t *testing.T) {
	home := t.TempDir()
	repo := filepath.Join(home, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) string {
		p := filepath.Join(repo, name)
		if err := os.WriteFile(p, []byte("apiVersion: scrim.dev/v1\nkind: Config\n"+body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	project := write("project.yaml", "log.level: debug\n")
	dedicated := write("dedicated.yaml", "admin.url: unix:"+filepath.Join(home, "other.sock")+"\n")
	for _, c := range []struct {
		name     string
		file     string
		baseOnly bool
	}{
		{"repository files", project, true},
		{"files of another daemon", dedicated, false},
	} {
		env := []string{"HOME=" + home, "XDG_CONFIG_HOME=" + filepath.Join(home, ".config"), "SCRIM_CONFIG=" + c.file}
		o, err := runDaemonOptions(config.Options{Registry: config.Default, Environ: env}, repo)
		if err != nil {
			t.Fatal(err)
		}
		if o.BaseOnly != c.baseOnly {
			t.Errorf("%s: BaseOnly = %v, want %v", c.name, o.BaseOnly, c.baseOnly)
		}
		hasEnv := slices.ContainsFunc(o.Environ, func(kv string) bool { return strings.HasPrefix(kv, "SCRIM_CONFIG=") })
		if hasEnv == c.baseOnly {
			t.Errorf("%s: SCRIM_CONFIG kept = %v", c.name, hasEnv)
		}
	}
}
