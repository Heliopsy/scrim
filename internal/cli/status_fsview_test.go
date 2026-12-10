// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/fsview"
	"github.com/heliopsy/scrim/internal/status"
)

// TestStatusRunFSViewOnThisHost is task 10a.8's check, run on macOS in CI:
// status names the filesystem view scrim run gives sessions here, and on
// macOS that is the Seatbelt view with its gaps.
func TestStatusRunFSViewOnThisHost(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no session filesystem view; internal/fsview tests what it reports there")
	}
	e, out, errb := newEnv(isolatedEnv(t)...)
	if code := Run(context.Background(), e, []string{"status", "-o", "json"}); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	var r status.Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	v := r.RunView
	if v == nil || v.Requested != fsview.ModeAuto {
		t.Fatalf("status has no run filesystem view: %+v", v)
	}
	t.Logf("run filesystem view here: %+v", *v)
	switch {
	case runtime.GOOS == "darwin":
		if v.Mode != fsview.ModeSeatbelt || v.Fallback != "" || len(v.Gaps) == 0 {
			t.Fatalf("macOS view = %+v, want the Seatbelt view with gaps", *v)
		}
	case v.Mode == fsview.ModeNamespace:
	case v.Mode == fsview.ModeHome && v.Fallback != "" && len(v.Gaps) > 0:
	default:
		t.Fatalf("view = %+v", *v)
	}

	e, out, _ = newEnv(isolatedEnv(t)...)
	_ = Run(context.Background(), e, []string{"status"})
	if !strings.Contains(out.String(), "Filesystem view (scrim run)") {
		t.Errorf("human status lacks the filesystem view:\n%s", out.String())
	}
}

// TestStatusRunFSViewFallbackAndRefusal: without namespaces, status lists
// the fallback and its gaps and doctor warns; with run.fs-view namespace,
// status reports scrim run as refusing and doctor fails.
func TestStatusRunFSViewFallbackAndRefusal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no session filesystem view; internal/fsview tests what it reports there")
	}
	old := runViewProbe
	runViewProbe = func(context.Context) fsview.Availability {
		return fsview.Availability{Reason: "creating a user namespace is not allowed: operation not permitted"}
	}
	t.Cleanup(func() { runViewProbe = old })

	e, out, _ := newEnv(isolatedEnv(t)...)
	_ = Run(context.Background(), e, []string{"status"})
	for _, want := range []string{"home (fallback: creating a user namespace is not allowed", "not covered: tools that find the home directory through the password database"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("status lacks %q:\n%s", want, out.String())
		}
	}
	e, out, _ = newEnv(isolatedEnv(t)...)
	_ = Run(context.Background(), e, []string{"doctor"})
	if !strings.Contains(out.String(), "[warn] run-fs-view: scrim run falls back to the home mirror") {
		t.Errorf("doctor does not warn:\n%s", out.String())
	}

	e, out, _ = newEnv(isolatedEnv(t, "SCRIM_RUN_FS_VIEW=namespace")...)
	_ = Run(context.Background(), e, []string{"status"})
	if !strings.Contains(out.String(), "REFUSED: run.fs-view is namespace") || !strings.Contains(out.String(), "run-fs-view: run.fs-view is namespace") {
		t.Errorf("status does not report the refusal:\n%s", out.String())
	}
	e, out, _ = newEnv(isolatedEnv(t, "SCRIM_RUN_FS_VIEW=namespace")...)
	_ = Run(context.Background(), e, []string{"doctor"})
	if !strings.Contains(out.String(), "[fail] run-fs-view") {
		t.Errorf("doctor does not fail:\n%s", out.String())
	}
}

// TestDoctorWarnsReadableOwnFiles: scrim's own secret file behind a file:
// reference that this user (the agent's) can read is listed by status and
// warned about by doctor, with the system install as the fix. (A file it
// cannot read is skipped: internal/fsview TestBuildOwnFilesUnreadableSkipped.)
func TestDoctorWarnsReadableOwnFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no session filesystem view")
	}
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	key := filepath.Join(t.TempDir(), "signing.key")
	if err := os.WriteFile(key, []byte(strings.Repeat("k", 40)), 0o600); err != nil {
		t.Fatal(err)
	}
	env := isolatedEnv(t, "SCRIM_APPROVALS_SIGNING_KEY=file:"+key)
	e, out, _ := newEnv(env...)
	_ = Run(context.Background(), e, []string{"doctor"})
	for _, want := range []string{"[warn] own-files:", key + " (approvals.signing-key)", "sudo scrim install --system --agent-user"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("doctor lacks %q:\n%s", want, out.String())
		}
	}
	e, out, _ = newEnv(env...)
	_ = Run(context.Background(), e, []string{"status"})
	if !strings.Contains(out.String(), "scrim's own secret files readable by this user") || !strings.Contains(out.String(), key) {
		t.Errorf("status does not list the readable file:\n%s", out.String())
	}
}

// TestStatusRunNetwork: status and doctor report run.network; proxy-only
// on a host without the namespace is a refusal and a doctor failure, open
// is a note that passes.
func TestStatusRunNetwork(t *testing.T) {
	old := runNetworkProbe
	runNetworkProbe = func(context.Context, bool) fsview.Availability {
		return fsview.Availability{Reason: "creating a user namespace is not allowed: operation not permitted"}
	}
	t.Cleanup(func() { runNetworkProbe = old })

	e, out, _ := newEnv(isolatedEnv(t, "SCRIM_RUN_NETWORK=open")...)
	_ = Run(context.Background(), e, []string{"doctor"})
	if !strings.Contains(out.String(), "[pass] run-network: run.network is open") {
		t.Errorf("doctor lacks the open note:\n%s", out.String())
	}
	e, out, _ = newEnv(isolatedEnv(t)...)
	_ = Run(context.Background(), e, []string{"doctor"})
	if !strings.Contains(out.String(), "[warn] run-network: run.network is auto, but this host cannot") {
		t.Errorf("doctor lacks the auto fallback warning:\n%s", out.String())
	}

	e, out, _ = newEnv(isolatedEnv(t, "SCRIM_RUN_NETWORK=proxy-only")...)
	_ = Run(context.Background(), e, []string{"status"})
	if !strings.Contains(out.String(), "REFUSED: run.network is proxy-only") || !strings.Contains(out.String(), "run-network: run.network is proxy-only") {
		t.Errorf("status does not report the refusal:\n%s", out.String())
	}
	e, out, _ = newEnv(isolatedEnv(t, "SCRIM_RUN_NETWORK=proxy-only")...)
	_ = Run(context.Background(), e, []string{"doctor"})
	if !strings.Contains(out.String(), "[fail] run-network") {
		t.Errorf("doctor does not fail:\n%s", out.String())
	}

	runNetworkProbe = func(context.Context, bool) fsview.Availability { return fsview.Availability{Namespace: true} }
	e, out, _ = newEnv(isolatedEnv(t, "SCRIM_RUN_NETWORK=proxy-only")...)
	_ = Run(context.Background(), e, []string{"status", "-o", "json"})
	var r struct {
		RunNetwork struct {
			Requested string `json:"requested"`
			Available bool   `json:"available"`
		} `json:"run_network"`
	}
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.RunNetwork.Requested != "proxy-only" || !r.RunNetwork.Available {
		t.Errorf("status json run_network = %+v (%v)\n%s", r.RunNetwork, err, out.String())
	}
}

// TestDoctorWarnsApprovalReach: with a policy that can ask, scrim running as
// the agent's user, and sessions that leave the agent processes outside them
// in reach (the view not namespace, or run.network open), doctor warns that
// approvals can be decided outside the session and names both fixes, and
// status shows it. Without an ask, or with the namespace view and
// proxy-only, it says nothing.
func TestDoctorWarnsApprovalReach(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root runs no agents")
	}
	oldView, oldNet := runViewProbe, runNetworkProbe
	t.Cleanup(func() { runViewProbe, runNetworkProbe = oldView, oldNet })
	yes := func(context.Context) fsview.Availability { return fsview.Availability{Namespace: true} }
	runViewProbe = yes
	runNetworkProbe = func(context.Context, bool) fsview.Availability { return fsview.Availability{Namespace: true} }
	const ask = "SCRIM_POLICY_BUILTIN_INJECT=ask"

	for _, tc := range []struct {
		name string
		env  []string
		warn bool
	}{
		{"no rule asks", nil, false},
		{"ask, namespace view, open network", []string{ask, "SCRIM_RUN_NETWORK=open"}, true},
		{"ask, namespace view, default network", []string{ask, "SCRIM_RUN_FS_VIEW=namespace"}, false},
		{"ask, home mirror, proxy-only", []string{ask, "SCRIM_RUN_FS_VIEW=home", "SCRIM_RUN_NETWORK=proxy-only"}, true},
		{"ask, namespace view, proxy-only", []string{ask, "SCRIM_RUN_FS_VIEW=namespace", "SCRIM_RUN_NETWORK=proxy-only"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, out, _ := newEnv(isolatedEnv(t, tc.env...)...)
			_ = Run(context.Background(), e, []string{"doctor"})
			got := out.String()
			has := strings.Contains(got, "[warn] approvals-reach:")
			if has != tc.warn {
				t.Fatalf("approvals-reach warning = %v, want %v:\n%s", has, tc.warn, got)
			}
			if !tc.warn {
				return
			}
			for _, want := range []string{"get approvals decided there", "run.fs-view: namespace with run.network: scrim or proxy-only",
				"sudo scrim install --system --agent-user $USER"} {
				if !strings.Contains(got, want) {
					t.Errorf("doctor lacks %q:\n%s", want, got)
				}
			}
			e, out, _ = newEnv(isolatedEnv(t, tc.env...)...)
			_ = Run(context.Background(), e, []string{"status"})
			if !strings.Contains(out.String(), "Approvals (scrim run)") {
				t.Errorf("status lacks the approvals section:\n%s", out.String())
			}
		})
	}
}
