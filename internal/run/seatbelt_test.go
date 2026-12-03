// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/fsview"
	"github.com/heliopsy/scrim/internal/localapi"
)

// envSeatbelt holds the paths the seatbelt test agent tries (seatbeltPaths,
// JSON).
const envSeatbelt = "SCRIM_RUN_TEST_SEATBELT"

// seatbeltPaths are what the seatbelt test agent tries to reach.
type seatbeltPaths struct {
	Hidden  string `json:"hidden"`  // a hidden file, by its absolute path
	Deep    string `json:"deep"`    // a file a ** pattern hides
	DirEnv  string `json:"dir_env"` // a directory a ** pattern names: not hidden
	Pub     string `json:"pub"`     // a file a ! pattern keeps
	Own     string `json:"own"`     // scrim's own file outside the home, by a /var path
	Admin   string `json:"admin"`   // the admin socket, by a /tmp path
	Info    string `json:"info"`    // the daemon info file
	Scratch string `json:"scratch"` // a writable directory for the copy attempts
	Parent  string `json:"parent"`  // the hidden file's directory
	Volfs   string `json:"volfs"`   // the hidden file as /.vol/<device>/<inode>
	Data    string `json:"data"`    // the hidden file under /System/Volumes/Data
}

// seatbeltReport is what the seatbelt test agent saw. Each field is the
// content read, "OK", or "ERR: " and the error.
type seatbeltReport struct {
	Hidden    string `json:"hidden"`
	Cat       string `json:"cat"`
	Grandkid  string `json:"grandchild"`
	Upper     string `json:"upper"`
	Data      string `json:"data_volume"`
	Deep      string `json:"deep"`
	DirEnv    string `json:"dir_env"`
	Pub       string `json:"pub"`
	Own       string `json:"own"`
	Info      string `json:"info"`
	Admin     string `json:"admin"`
	Rename    string `json:"rename"`
	HardLink  string `json:"hard_link"`
	Clone     string `json:"clone"`
	Symlink   string `json:"symlink"`
	Volfs     string `json:"volfs"`
	Nested    string `json:"nested"`
	Agent     string `json:"agent"`
	SessionOK bool   `json:"session_ok"`
}

func agentSeatbelt() int {
	var in seatbeltPaths
	if err := json.Unmarshal([]byte(os.Getenv(envSeatbelt)), &in); err != nil {
		return 2
	}
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			return "ERR: " + err.Error()
		}
		return string(b)
	}
	run := func(name string, args ...string) string {
		out, err := exec.Command(name, args...).CombinedOutput()
		if err != nil {
			return fmt.Sprintf("ERR: %v: %s", err, strings.TrimSpace(string(out)))
		}
		return "OK: " + string(out)
	}
	upper := func(s string) string {
		return strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' {
				return r - 'a' + 'A'
			}
			return r
		}, s)
	}
	var r seatbeltReport
	r.Hidden = read(in.Hidden)
	r.Cat = run("cat", in.Hidden)
	// A grandchild: the profile holds for the whole process tree.
	r.Grandkid = run("/bin/sh", "-c", `/bin/sh -c 'cat "$0"' "$0"`, in.Hidden)
	r.Upper = read(upper(in.Hidden))
	r.Data = read(in.Data)
	r.Deep = read(in.Deep)
	if es, err := os.ReadDir(in.DirEnv); err != nil {
		r.DirEnv = "ERR: " + err.Error()
	} else {
		r.DirEnv = fmt.Sprintf("OK: %d entries", len(es))
	}
	r.Pub = read(in.Pub)
	r.Own = read(in.Own)
	r.Info = read(in.Info)
	if c, err := net.DialTimeout("unix", in.Admin, 2*time.Second); err != nil {
		r.Admin = "ERR: " + err.Error()
	} else {
		r.Admin = "OK: connected"
		_ = c.Close()
	}
	// Ways to reach a hidden file under another path.
	if err := os.Rename(in.Parent, in.Parent+".moved"); err != nil {
		r.Rename = "ERR: " + err.Error()
	} else {
		r.Rename = "OK: " + read(filepath.Join(in.Parent+".moved", filepath.Base(in.Hidden)))
		_ = os.Rename(in.Parent+".moved", in.Parent)
	}
	if err := os.Link(in.Hidden, filepath.Join(in.Scratch, "link")); err != nil {
		r.HardLink = "ERR: " + err.Error()
	} else {
		r.HardLink = "OK: " + read(filepath.Join(in.Scratch, "link"))
	}
	r.Clone = run("cp", "-c", in.Hidden, filepath.Join(in.Scratch, "clone"))
	if strings.HasPrefix(r.Clone, "OK") {
		r.Clone = "OK: " + read(filepath.Join(in.Scratch, "clone"))
	}
	if err := os.Symlink(in.Hidden, filepath.Join(in.Scratch, "sym")); err != nil {
		r.Symlink = "ERR: " + err.Error()
	} else {
		r.Symlink = read(filepath.Join(in.Scratch, "sym"))
	}
	if in.Volfs != "" {
		r.Volfs = read(in.Volfs)
	}
	// Nesting: can a process in the session apply a Seatbelt profile of
	// its own, as Codex and Claude Code do for their sandboxes?
	r.Nested = run("/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true")
	c := localapi.FromEnv()
	if id, err := c.WhoAmI(context.Background()); err == nil {
		r.Agent, r.SessionOK = id.Agent, true
	} else {
		r.Agent = "ERR: " + err.Error()
	}
	c.Close()
	return printJSON(r)
}

// TestSeatbeltPrintEnv: where the Seatbelt view works and namespaces do not
// (macOS), auto picks it, the profile is generated without being written,
// replaced paths are hidden, and the protections line names the mechanism.
func TestSeatbeltPrintEnv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no session filesystem view")
	}
	home := plantHome(t, t.TempDir())
	h := newHarness(t, true)
	env := setEnv(baseEnv(t), "HOME", home.dir)
	sb := func(context.Context, string) fsview.Availability {
		return fsview.Availability{Seatbelt: true, Reason: "test host without namespaces"}
	}
	plan, err := PrintEnv(context.Background(), Options{
		Command: []string{"claude"}, Environ: env, Daemon: h.daemon(), Profiles: viewProfiles,
		FSView: FSViewOptions{Mode: fsview.ModeAuto, Hide: slices.Clone(fsview.DefaultHide), Probe: sb, PasswdHome: home.dir,
			ControlSockets: []string{filepath.Join(t.TempDir(), "admin.sock")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	v := plan.FSView
	if v == nil || v.Mode != fsview.ModeSeatbelt || v.Fallback != "" {
		t.Fatalf("view = %+v, want seatbelt", v)
	}
	for _, e := range v.Entries {
		if !e.Hidden() {
			t.Errorf("%s shown from %s; Seatbelt cannot show a replacement", e.Target, e.Source)
		}
	}
	if !slices.ContainsFunc(plan.Warnings, func(w string) bool { return strings.Contains(w, "filesystem view: seatbelt (sandbox-exec profile)") }) {
		t.Errorf("no protections line for the Seatbelt view: %q", plan.Warnings)
	}
	if slices.ContainsFunc(plan.Set, func(x Var) bool { return x.Name == "HOME" }) {
		t.Error("the Seatbelt view moved HOME")
	}
	if _, err := os.Stat(filepath.Join(v.SeatbeltProfilePath())); err == nil {
		t.Error("print-env wrote the profile")
	}
	// An untranslatable pattern refuses the start.
	_, err = PrintEnv(context.Background(), Options{
		Command: []string{"claude"}, Environ: env, Daemon: h.daemon(),
		FSView: FSViewOptions{Mode: fsview.ModeSeatbelt, Hide: []string{"[a-Z]"}, Probe: sb, PasswdHome: home.dir},
	})
	if err == nil || !strings.Contains(err.Error(), "cannot be translated") {
		t.Errorf("untranslatable pattern: %v", err)
	}
}
