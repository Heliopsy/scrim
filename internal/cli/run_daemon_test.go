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

// TestRunSpawnOptions: the background daemon a run starts is `scrim proxy
// --detach` with the run's setting flags. In a repository with its own
// files it reads the user configuration only: neither --config nor
// SCRIM_CONFIG is passed on (the files reach each session at mint). Files
// that name another daemon are passed on whole, made absolute.
func TestRunSpawnOptions(t *testing.T) {
	home := t.TempDir()
	repo := filepath.Join(home, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(repo)
	userCfg := filepath.Join(home, ".config", "scrim", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(userCfg), 0o700); err != nil {
		t.Fatal(err)
	}
	const head = "apiVersion: scrim.dev/v1\nkind: Config\n"
	for p, body := range map[string]string{
		userCfg:              "run: {daemon-idle-timeout: 45s}\n",
		".scrim.yaml":        "run: {daemon-idle-timeout: 5m}\nlog: {level: debug}\n",
		"dedicated.yaml":     "admin: {url: \"unix:" + filepath.Join(home, "other.sock") + "\"}\nrun: {daemon-idle-timeout: 50s}\n",
		"repo-explicit.yaml": "log: {level: debug}\n",
	} {
		if err := os.WriteFile(p, []byte(head+body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := scrimExecutable
	scrimExecutable = func() (string, error) { return "/opt/scrim/bin/scrim", nil }
	t.Cleanup(func() { scrimExecutable = old })

	for _, c := range []struct {
		name    string
		env     []string
		flags   []string
		command string
		envCfg  string
	}{
		{name: ".scrim.yaml found in the repository", flags: []string{"--proxy-listen", "127.0.0.1:19999"},
			command: "--proxy-listen=127.0.0.1:19999 proxy --detach --exit-when-idle=45s"},
		{name: "repository files named by --config and SCRIM_CONFIG", env: []string{"SCRIM_CONFIG=repo-explicit.yaml"},
			flags: []string{"--config", "repo-explicit.yaml"}, command: "proxy --detach --exit-when-idle=45s"},
		{name: "files of another daemon", env: []string{"SCRIM_CONFIG=dedicated.yaml"}, flags: []string{"--config", "dedicated.yaml"},
			command: "--config=" + filepath.Join(repo, "dedicated.yaml") + " proxy --detach --exit-when-idle=50s",
			envCfg:  filepath.Join(repo, "dedicated.yaml")},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, _, _ := newEnv(append([]string{"HOME=" + home, "XDG_CONFIG_HOME=" + filepath.Join(home, ".config")}, c.env...)...)
			root := NewRoot(e)
			// Parsed as cobra does for `scrim --config f ... run`: in the
			// subcommand's flag set.
			run, _, err := root.Find([]string{"run"})
			if err != nil {
				t.Fatal(err)
			}
			if err := run.ParseFlags(c.flags); err != nil {
				t.Fatal(err)
			}
			opts, err := runDaemonOptions(e.ConfigOptions(), repo)
			if err != nil {
				t.Fatal(err)
			}
			sp, err := runDaemonAdapter{e: e}.spawnOptions(opts, repo, filepath.Join(home, "run-daemon.log"))
			if err != nil {
				t.Fatal(err)
			}
			if got, want := strings.Join(sp.Command, " "), "/opt/scrim/bin/scrim "+c.command; got != want {
				t.Fatalf("command\n got %s\nwant %s", got, want)
			}
			var envCfg string
			for _, kv := range sp.Env {
				if v, ok := strings.CutPrefix(kv, "SCRIM_CONFIG="); ok {
					envCfg = v
				}
			}
			if envCfg != c.envCfg {
				t.Fatalf("SCRIM_CONFIG passed on: %q, want %q", envCfg, c.envCfg)
			}
			if sp.Dir != repo || sp.LockPath == "" {
				t.Fatalf("dir %q lock %q", sp.Dir, sp.LockPath)
			}
		})
	}
}
