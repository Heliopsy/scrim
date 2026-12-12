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

// scrim run starts the daemon it shares as `scrim proxy --detach` with the
// run's config flags and an absolute SCRIM_CONFIG, so the daemon reads the
// configuration the run read even after the run's directory changes.
func TestRunSpawnOptions(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("cfg.yaml", []byte("apiVersion: scrim.dev/v1\nkind: Config\nrun: {daemon-idle-timeout: 45s}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e, _, _ := newEnv("HOME="+dir, "SCRIM_CONFIG=cfg.yaml")
	root := NewRoot(e)
	// Parsed as cobra does for `scrim --config cfg.yaml ... run`: in the
	// subcommand's flag set.
	run, _, err := root.Find([]string{"run"})
	if err != nil {
		t.Fatal(err)
	}
	if err := run.ParseFlags([]string{"--config", "cfg.yaml", "--proxy-listen", "127.0.0.1:19999"}); err != nil {
		t.Fatal(err)
	}
	old := scrimExecutable
	scrimExecutable = func() (string, error) { return "/opt/scrim/bin/scrim", nil }
	t.Cleanup(func() { scrimExecutable = old })
	cfg, err := e.Config()
	if err != nil {
		t.Fatal(err)
	}
	sp, err := runDaemonAdapter{e: e}.spawnOptions(cfg, filepath.Join(dir, "run-daemon.log"))
	if err != nil {
		t.Fatal(err)
	}
	abs := filepath.Join(dir, "cfg.yaml")
	got := strings.Join(sp.Command, " ")
	want := "/opt/scrim/bin/scrim --config=" + abs + " --proxy-listen=127.0.0.1:19999 proxy --detach --exit-when-idle=45s"
	if got != want {
		t.Fatalf("command\n got %s\nwant %s", got, want)
	}
	if !slices.Contains(sp.Env, "SCRIM_CONFIG="+abs) {
		t.Fatalf("SCRIM_CONFIG not made absolute: %v", sp.Env)
	}
	if sp.Dir != dir || sp.LockPath == "" {
		t.Fatalf("dir %q lock %q", sp.Dir, sp.LockPath)
	}
}
