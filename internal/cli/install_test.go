// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/bpfredirect"
	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/daemon"
	"github.com/heliopsy/scrim/internal/install"
	"github.com/heliopsy/scrim/internal/status"
)

type okProbe struct{}

func (okProbe) WaitReady(context.Context, string) error { return nil }
func (okProbe) CA(context.Context, string) (string, error) {
	return "-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----\n", nil
}

// systemctlRunner records calls and answers `systemctl show` with active.
type systemctlRunner struct{ cliFakeRunner }

func (r *systemctlRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	_, _ = r.cliFakeRunner.Run(ctx, name, args...)
	if name == "systemctl" && slices.Contains(args, "show") {
		return []byte("active\n"), nil
	}
	return nil, nil
}

type installFixture struct {
	root, home string
	runner     *systemctlRunner
}

// newInstallFixture points every install injection point at fakes: a fake
// root, a fake binary, a recording runner and a probe that is always ready.
func newInstallFixture(t *testing.T, euid int) *installFixture {
	t.Helper()
	f := &installFixture{root: t.TempDir(), home: t.TempDir(), runner: &systemctlRunner{}}
	for _, d := range []string{"etc/systemd/system", "usr/local/bin", "usr/sbin", "var/lib", "run"} {
		if err := os.MkdirAll(filepath.Join(f.root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(f.root, "etc/passwd"), []byte("root:x:0:0::/root:/bin/sh\n"), 0o644)
	_ = os.WriteFile(filepath.Join(f.root, "etc/group"), []byte("root:x:0:\n"), 0o644)
	bin := filepath.Join(t.TempDir(), "scrim")
	_ = os.WriteFile(bin, []byte("fake scrim"), 0o755)
	roots := filepath.Join(t.TempDir(), "roots.pem")
	_ = os.WriteFile(roots, []byte("# roots\n"), 0o644)

	oRunner, oProbe, oRoot, oExe, oEUID, oEBPF := installRunner, installProbe, installRoot, installExecutable, installEUID, installEBPF
	oGOOS, oMemlock, oChown, oCARunner, oCAGOOS, oCARoots := installGOOS, installMemlock, installChown, caRunner, caGOOS, caSysRoots
	t.Cleanup(func() {
		installRunner, installProbe, installRoot, installExecutable, installEUID, installEBPF = oRunner, oProbe, oRoot, oExe, oEUID, oEBPF
		installGOOS, installMemlock, installChown, caRunner, caGOOS, caSysRoots = oGOOS, oMemlock, oChown, oCARunner, oCAGOOS, oCARoots
	})
	installRunner, installProbe, installRoot = f.runner, okProbe{}, f.root
	installExecutable = func() (string, error) { return bin, nil }
	installEUID = func() int { return euid }
	installGOOS, installMemlock = "linux", func() bool { return false }
	installChown = func(string, int, int) error { return nil }
	caRunner, caGOOS, caSysRoots = &f.runner.cliFakeRunner, "linux", []string{roots}
	return f
}

func (f *installFixture) run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	e, out, errb := newEnv("HOME="+f.home, "XDG_STATE_HOME="+filepath.Join(f.home, ".local/state"),
		"XDG_CONFIG_HOME="+filepath.Join(f.home, ".config"), "XDG_DATA_HOME="+filepath.Join(f.home, ".local/share"),
		"XDG_RUNTIME_DIR="+filepath.Join(f.home, "run"))
	code := Run(context.Background(), e, args)
	return code, out.String(), errb.String()
}

func treeOf(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		v := d.Type().String()
		if d.Type().IsRegular() {
			b, _ := os.ReadFile(p)
			s := sha256.Sum256(b)
			v = hex.EncodeToString(s[:])
		}
		out[p] = v
		return nil
	})
	return out
}

func TestInstallNeedsAMode(t *testing.T) {
	f := newInstallFixture(t, 1000)
	code, _, errb := f.run(t, "install")
	if code == 0 || !strings.Contains(errb, "--user") || !strings.Contains(errb, "--system") || !strings.Contains(errb, "--quadlet") {
		t.Fatalf("exit %d: %s", code, errb)
	}
}

func TestSystemInstallNeedsRoot(t *testing.T) {
	f := newInstallFixture(t, 1000)
	code, _, errb := f.run(t, "install", "--system")
	if code == 0 || !strings.Contains(errb, "as root") {
		t.Fatalf("exit %d: %s", code, errb)
	}
}

func TestUserInstallRefusedAsRoot(t *testing.T) {
	f := newInstallFixture(t, 0)
	installRoot = ""
	code, _, errb := f.run(t, "install", "--user")
	if code == 0 || !strings.Contains(errb, "use --system") {
		t.Fatalf("exit %d: %s", code, errb)
	}
}

func TestInstallOnlyOnLinux(t *testing.T) {
	f := newInstallFixture(t, 1000)
	installGOOS = "darwin"
	if code, _, errb := f.run(t, "install", "--user"); code == 0 || !strings.Contains(errb, "Linux") {
		t.Fatalf("exit %d: %s", code, errb)
	}
}

func TestSystemDryRunShowsEveryChange(t *testing.T) {
	f := newInstallFixture(t, 1000)
	before := treeOf(t, f.root)
	code, out, errb := f.run(t, "install", "--system", "--dry-run")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errb)
	}
	for _, w := range []string{"would create the system user scrim", "would write " + filepath.Join(f.root, install.SystemUnitPath),
		"would enable and start scrim.service", "Nothing was changed"} {
		if !strings.Contains(out, w) {
			t.Errorf("dry run lacks %q:\n%s", w, out)
		}
	}
	if !sameTree(before, treeOf(t, f.root)) || len(f.runner.calls) > 0 {
		t.Errorf("dry run changed something: calls %q", f.runner.calls)
	}
}

func sameTree(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func TestUserInstallTrustsTheCAAndUninstallLeavesNoTrace(t *testing.T) {
	f := newInstallFixture(t, 1000)
	before := treeOf(t, f.home)
	code, out, errb := f.run(t, "install", "--user")
	if code != 0 {
		t.Fatalf("install: exit %d: %s\n%s", code, errb, out)
	}
	data := filepath.Join(f.home, ".local/share/scrim")
	for _, p := range []string{filepath.Join(f.home, ".local/bin/scrim"), filepath.Join(f.home, ".config/systemd/user/scrim.service"),
		filepath.Join(data, "scrim-ca.pem"), filepath.Join(data, "ca-bundle.pem")} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("not installed: %v", err)
		}
	}
	if !strings.Contains(out, "export NODE_EXTRA_CA_CERTS=") {
		t.Errorf("trust variables not printed:\n%s", out)
	}

	code, out, errb = f.run(t, "status", "-o", "json")
	if code != 0 {
		t.Fatalf("status: exit %d: %s", code, errb)
	}
	var r status.Report
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	if r.Service == nil || r.Service.Mode != "user" || r.Service.Active != "active" || r.Service.System {
		t.Fatalf("status service = %+v", r.Service)
	}

	code, out, errb = f.run(t, "uninstall", "--purge")
	if code != 0 {
		t.Fatalf("uninstall: exit %d: %s\n%s", code, errb, out)
	}
	after := treeOf(t, f.home)
	for p := range after {
		if _, ok := before[p]; !ok {
			t.Errorf("left behind: %s", p)
		}
	}
}

func TestDefaultImageFollowsTheVersion(t *testing.T) {
	if img := defaultImage(); !strings.HasPrefix(img, install.DefaultImage+":") {
		t.Fatal(img)
	}
}

func TestCertsFromPEM(t *testing.T) {
	pem := "-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nb3RoZXI=\n-----END CERTIFICATE-----\n"
	cs := certsFromPEM(pem)
	if len(cs) != 2 || !cs[0].Current || cs[1].Current || cs[0].ID == cs[1].ID {
		t.Fatalf("certs = %+v", cs)
	}
}

func TestInterceptionDryRunUsesTheProviderHosts(t *testing.T) {
	f := newInstallFixture(t, 1000)
	before := treeOf(t, f.root)
	code, out, errb := f.run(t, "install", "--system", "--dns", "--dry-run")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errb)
	}
	for _, w := range []string{"would write " + filepath.Join(f.root, install.DropInPath),
		"would resolve api.anthropic.com, api.openai.com, generativelanguage.googleapis.com, chatgpt.com, ab.chatgpt.com to scrim (127.0.83.1)",
		"connecting by address bypasses it"} {
		if !strings.Contains(out, w) {
			t.Errorf("dry run lacks %q:\n%s", w, out)
		}
	}
	if !sameTree(before, treeOf(t, f.root)) || len(f.runner.calls) > 0 {
		t.Errorf("dry run changed something: calls %q", f.runner.calls)
	}
}

func TestInterceptionDropInNamesTheDaemonSettings(t *testing.T) {
	for env, s := range map[string]string{
		install.EnvTransparentListen:   daemon.TransparentListen.Name(),
		install.EnvTransparentUnrouted: daemon.TransparentUnrouted.Name(),
		install.EnvSNIListen:           daemon.SNIListen.Name(),
	} {
		if got := config.EnvVar(s); got != env {
			t.Errorf("%s: variable %s, the drop-in sets %s", s, got, env)
		}
	}
}

type checkLoader struct{ err error }

func (l checkLoader) Check() error        { return l.err }
func (l checkLoader) Detach(string) error { return nil }

func (l checkLoader) Current(string, int) (bool, string) { return true, "" }

func TestEBPFInstallDryRunAndRefusals(t *testing.T) {
	f := newInstallFixture(t, 1000)
	unprivileged := &bpfredirect.PrivilegeError{Op: "attaching eBPF programs", Missing: []string{"CAP_BPF", "CAP_NET_ADMIN"}}
	installEBPF = checkLoader{err: unprivileged}
	before := treeOf(t, f.root)
	code, out, errb := f.run(t, "install", "--system", "--ebpf", "--cover-cgroup", "agents.slice", "--dry-run")
	if code != 0 {
		t.Fatalf("dry run: exit %d: %s", code, errb)
	}
	for _, w := range []string{"lacks CAP_BPF and CAP_NET_ADMIN", "would write " + filepath.Join(f.root, install.EBPFUnitPath),
		"    ExecStart=/usr/local/bin/scrim ebpf attach --cgroup agents.slice --port 9793 --no-listener-check",
		"    Environment=SCRIM_PROXY_TRANSPARENT_LISTEN=", "would enable and start scrim-ebpf.service"} {
		if !strings.Contains(out, w) {
			t.Errorf("dry run lacks %q:\n%s", w, out)
		}
	}
	if !sameTree(before, treeOf(t, f.root)) || len(f.runner.calls) > 0 {
		t.Errorf("dry run changed something: calls %q", f.runner.calls)
	}

	// As root without the capabilities (a user namespace): refused before any change.
	f = newInstallFixture(t, 0)
	installEBPF = checkLoader{err: unprivileged}
	before = treeOf(t, f.root)
	code, _, errb = f.run(t, "install", "--system", "--ebpf", "--cover-cgroup", "agents.slice")
	if code == 0 || !strings.Contains(errb, "--ebpf: attaching eBPF programs needs root, or CAP_BPF and CAP_NET_ADMIN") {
		t.Fatalf("unprivileged: exit %d: %s", code, errb)
	}
	if !sameTree(before, treeOf(t, f.root)) || len(f.runner.calls) > 0 {
		t.Errorf("refused install changed something: calls %q", f.runner.calls)
	}

	installEBPF = checkLoader{}
	if code, _, errb := f.run(t, "install", "--user", "--ebpf", "--cover-cgroup", "agents.slice"); code == 0 || !strings.Contains(errb, "--system") {
		t.Fatalf("user unit: exit %d: %s", code, errb)
	}
	installGOOS = "darwin"
	if code, _, errb := f.run(t, "install", "--system", "--ebpf", "--cover-cgroup", "agents.slice", "--dry-run"); code == 0 || !strings.Contains(errb, "Linux") {
		t.Fatalf("darwin: exit %d: %s", code, errb)
	}
}

// scrim install --apparmor and uninstall --apparmor refuse cleanly where
// there is no AppArmor.
func TestAppArmorInstallOnlyOnLinux(t *testing.T) {
	for _, goos := range []string{"darwin", "windows"} {
		f := newInstallFixture(t, 0)
		installGOOS = goos
		for _, args := range [][]string{{"install", "--apparmor"}, {"uninstall", "--apparmor"}} {
			code, out, errb := f.run(t, args...)
			if code == 0 || !strings.Contains(errb, "supports Linux") || out != "" {
				t.Errorf("%s %v: exit %d: %s%s", goos, args, code, out, errb)
			}
		}
		if len(f.runner.calls) != 0 {
			t.Errorf("%s: calls %v", goos, f.runner.calls)
		}
	}
}

func TestAppArmorInstallFlags(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the profile names the binary's Linux path")
	}
	f := newInstallFixture(t, 1000)
	installRoot = ""
	if code, _, errb := f.run(t, "install", "--apparmor"); code == 0 || !strings.Contains(errb, "install --apparmor") || !strings.Contains(errb, "sudo /") {
		t.Errorf("not root: exit %d: %s", code, errb)
	}
	installRoot = f.root
	for _, args := range [][]string{{"install", "--apparmor", "--system"}, {"install", "--apparmor", "--hooks"}, {"uninstall", "--apparmor", "--managed-settings"}} {
		if code, _, errb := f.run(t, args...); code == 0 || !strings.Contains(errb, "--apparmor") {
			t.Errorf("%v: exit %d: %s", args, code, errb)
		}
	}
	// The profile for the running binary, recorded and reverted.
	_ = os.MkdirAll(filepath.Join(f.root, "proc/sys/kernel"), 0o755)
	_ = os.MkdirAll(filepath.Join(f.root, "etc/apparmor.d"), 0o755)
	_ = os.WriteFile(filepath.Join(f.root, "proc/sys/kernel/apparmor_restrict_unprivileged_userns"), []byte("1\n"), 0o644)
	code, out, errb := f.run(t, "install", "--apparmor")
	loaded := slices.ContainsFunc(f.runner.calls, func(c string) bool {
		return strings.HasPrefix(c, "apparmor_parser -r "+f.root+"/etc/apparmor.d/scrim-")
	})
	if code != 0 || !strings.Contains(out, "/etc/apparmor.d/scrim-") || !loaded {
		t.Fatalf("install --apparmor: exit %d: %s%s\ncalls %v", code, out, errb, f.runner.calls)
	}
	if code, out, errb := f.run(t, "uninstall", "--apparmor"); code != 0 || !strings.Contains(out, "unload the AppArmor profile") {
		t.Fatalf("uninstall --apparmor: exit %d: %s%s", code, out, errb)
	}
}

// scrim install --hooks --project writes Claude Code's hooks into the
// current directory's local project settings, records them per project so
// status reports them, and uninstall --hooks --project takes them out again.
func TestHooksProjectInstallStatusAndUninstall(t *testing.T) {
	f := newInstallFixture(t, 1000)
	project := t.TempDir()
	oGetwd := installGetwd
	t.Cleanup(func() { installGetwd = oGetwd })
	installGetwd = func() (string, error) { return project, nil }
	local := filepath.Join(project, ".claude", "settings.local.json")
	if err := os.MkdirAll(filepath.Dir(local), 0o755); err != nil {
		t.Fatal(err)
	}
	const own = `{"permissions": {"deny": ["Read(./.env)"]}}` + "\n"
	if err := os.WriteFile(local, []byte(own), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{
		{"install", "--hooks", "--project", "--agent", "codex"},
		{"install", "--hooks", "--project", "--agent", "claude", "--agent", "codex"},
		{"install", "--project"},
		{"install", "--managed-settings", "--project"},
		{"uninstall", "--project"},
	} {
		if code, _, errOut := f.run(t, args...); code == 0 {
			t.Fatalf("%v was accepted", args)
		} else if strings.Contains(args[len(args)-1], "codex") && !strings.Contains(errOut, "Claude Code only") {
			t.Fatalf("%v: %s", args, errOut)
		}
	}
	if b, _ := os.ReadFile(local); string(b) != own { //nolint:gosec // test file
		t.Fatalf("a refused install changed the project settings:\n%s", b)
	}

	if code, out, errOut := f.run(t, "install", "--hooks", "--project"); code != 0 {
		t.Fatalf("install: %d\n%s\n%s", code, out, errOut)
	}
	b, err := os.ReadFile(local) //nolint:gosec // test file
	if err != nil || !install.HasHooks(b, install.AgentClaude) || !strings.Contains(string(b), "Read(./.env)") ||
		!strings.Contains(string(b), "hooks run --agent claude --event PostToolUse") {
		t.Fatalf("project settings (%v):\n%s", err, b)
	}
	if _, err := os.Stat(filepath.Join(f.home, ".claude")); !os.IsNotExist(err) {
		t.Fatal("the user's Claude Code configuration was touched")
	}

	e, _, _ := newEnv("HOME="+f.home, "XDG_STATE_HOME="+filepath.Join(f.home, ".local/state"))
	NewRoot(e)
	cfg, err := e.Config()
	if err != nil {
		t.Fatal(err)
	}
	modes := installedAgentModes(cfg)
	if len(modes) != 1 || modes[0].Mode != status.AgentModeHooks || modes[0].Project != project ||
		modes[0].Coverage != status.CoveragePartial || len(modes[0].Files) != 1 || modes[0].Files[0] != local {
		t.Fatalf("agent modes = %+v", modes)
	}

	// A plain uninstall --hooks reverts this user's hooks, not the project's.
	if code, out, errOut := f.run(t, "uninstall", "--hooks"); code != 0 || !strings.Contains(out, "nothing to uninstall") {
		t.Fatalf("uninstall --hooks: %d\n%s\n%s", code, out, errOut)
	}
	if b, _ := os.ReadFile(local); !install.HasHooks(b, install.AgentClaude) { //nolint:gosec // test file
		t.Fatal("uninstall --hooks removed the project's hooks")
	}
	if code, out, errOut := f.run(t, "uninstall", "--hooks", "--project"); code != 0 {
		t.Fatalf("uninstall: %d\n%s\n%s", code, out, errOut)
	}
	if b, _ := os.ReadFile(local); !jsonEqual(t, b, []byte(own)) { //nolint:gosec // test file
		t.Fatalf("uninstall left:\n%s", b)
	}
	if modes := installedAgentModes(cfg); len(modes) != 0 {
		t.Fatalf("agent modes after uninstall = %+v", modes)
	}
}

func jsonEqual(t *testing.T, a, b []byte) bool {
	t.Helper()
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	xa, _ := json.Marshal(x)
	ya, _ := json.Marshal(y)
	return string(xa) == string(ya)
}
