// SPDX-License-Identifier: AGPL-3.0-only

package install

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/apparmor"
)

// restrictUserns gives the fake host the AppArmor restriction knob and the
// kernel's list of loaded profiles.
func (h *fakeHost) restrictUserns() {
	h.t.Helper()
	for _, d := range []string{"proc/sys/kernel", "sys/kernel/security/apparmor", "etc/apparmor.d"} {
		if err := os.MkdirAll(filepath.Join(h.root, d), 0o755); err != nil {
			h.t.Fatal(err)
		}
	}
	h.write("proc/sys/kernel/apparmor_restrict_unprivileged_userns", "1\n")
	h.write("sys/kernel/security/apparmor/profiles", "unprivileged_userns (enforce)\n")
	h.tools["apparmor_parser"] = true
}

func (h *fakeHost) loaded(name string) bool {
	return slices.Contains(strings.Split(h.read("sys/kernel/security/apparmor/profiles"), "\n"), name+" (unconfined)")
}

func (h *fakeHost) appArmor(t *testing.T, out *bytes.Buffer) (*Installer, string) {
	t.Helper()
	exe := fakeBinary(t, "scrim binary v1")
	bin, err := filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
	return &Installer{Mode: ModeAppArmor, Root: h.root, Executable: exe, Runner: h, Out: out}, bin
}

func TestAppArmorInstallAndUninstall(t *testing.T) {
	h := newFakeHost(t)
	h.restrictUserns()
	before := snapshot(t, h.root)
	var out bytes.Buffer
	in, bin := h.appArmor(t, &out)
	if err := in.Install(context.Background()); err != nil {
		t.Fatalf("install: %v\n%s", err, out.String())
	}
	file := apparmor.File(bin)
	want, _ := apparmor.Profile(bin)
	if got := h.read(file); got != string(want) {
		t.Errorf("profile:\n%s\nwant:\n%s", got, want)
	}
	if !h.loaded(apparmor.Name(bin)) || !slices.Contains(h.calls, "apparmor_parser -r "+filepath.Join(h.root, file)) {
		t.Errorf("profile not loaded; calls %v", h.calls)
	}
	if !strings.Contains(h.read("etc/scrim/apparmor.json"), `"kind": "apparmor-profile"`) {
		t.Errorf("manifest:\n%s", h.read("etc/scrim/apparmor.json"))
	}
	if os.Geteuid() != 0 && !strings.Contains(out.String(), "is owned by uid") {
		t.Errorf("no note about a binary its user can replace:\n%s", out.String())
	}

	// Again: nothing changes, nothing is reloaded.
	h.calls = nil
	out.Reset()
	in, _ = h.appArmor(t, &out)
	in.Executable = bin
	if err := in.Install(context.Background()); err != nil {
		t.Fatalf("install again: %v\n%s", err, out.String())
	}
	if len(h.calls) != 0 || strings.Contains(out.String(), "+ ") {
		t.Errorf("a second install changed something: %v\n%s", h.calls, out.String())
	}

	// A profile unloaded by hand is loaded again.
	if _, err := h.Run(context.Background(), "apparmor_parser", "-R", filepath.Join(h.root, file)); err != nil {
		t.Fatal(err)
	}
	if err := in.Install(context.Background()); err != nil || !h.loaded(apparmor.Name(bin)) {
		t.Fatalf("install after unload: %v, loaded %v", err, h.loaded(apparmor.Name(bin)))
	}

	out.Reset()
	un := &Installer{Mode: ModeAppArmor, Root: h.root, Runner: h, Out: &out}
	if err := un.Uninstall(context.Background()); err != nil {
		t.Fatalf("uninstall: %v\n%s", err, out.String())
	}
	if h.loaded(apparmor.Name(bin)) {
		t.Error("profile still loaded after uninstall")
	}
	if d := diff(before, snapshot(t, h.root)); len(d) > 0 {
		t.Errorf("uninstall left changes: %v\n%s", d, out.String())
	}
}

func TestAppArmorInstallNeedsTheRestriction(t *testing.T) {
	h := newFakeHost(t)
	var out bytes.Buffer
	in, _ := h.appArmor(t, &out)
	err := in.Install(context.Background())
	if err == nil || !strings.Contains(err.Error(), "no AppArmor restriction of user namespaces") {
		t.Fatalf("install = %v", err)
	}
	if len(h.calls) != 0 {
		t.Errorf("calls %v", h.calls)
	}
}

// A profile another scrim install wrote for the same path is kept and left
// to that install.
func TestAppArmorInstallKeepsAnotherInstallsProfile(t *testing.T) {
	h := newFakeHost(t)
	h.restrictUserns()
	var out bytes.Buffer
	in, bin := h.appArmor(t, &out)
	p, _ := apparmor.Profile(bin)
	h.write(apparmor.File(bin), string(p))
	if err := in.Install(context.Background()); err != nil {
		t.Fatalf("install: %v\n%s", err, out.String())
	}
	if len(h.calls) != 0 || !strings.Contains(out.String(), "written by another scrim install") {
		t.Errorf("calls %v\n%s", h.calls, out.String())
	}
	if err := (&Installer{Mode: ModeAppArmor, Root: h.root, Runner: h, Out: &out}).Uninstall(context.Background()); err != nil {
		t.Fatal(err)
	}
	if h.read(apparmor.File(bin)) != string(p) {
		t.Error("uninstall removed a profile it did not write")
	}
}

func TestSystemInstallWritesAppArmorProfile(t *testing.T) {
	h := newFakeHost(t)
	h.restrictUserns()
	var out bytes.Buffer
	in := h.system(t, ModeSystem, &out)
	if err := in.Install(context.Background()); err != nil {
		t.Fatalf("install: %v\n%s", err, out.String())
	}
	file := apparmor.File(SystemBinary)
	if !strings.Contains(h.read(file), `"`+SystemBinary+`" flags=(unconfined)`) || !h.loaded(apparmor.Name(SystemBinary)) {
		t.Fatalf("no loaded profile for %s:\n%s", SystemBinary, out.String())
	}
	out.Reset()
	un := &Installer{Mode: ModeSystem, Root: h.root, Runner: h, Probe: fakeProbe{}, Out: &out}
	if err := un.Uninstall(context.Background()); err != nil {
		t.Fatalf("uninstall: %v\n%s", err, out.String())
	}
	if _, err := os.Stat(filepath.Join(h.root, file)); err == nil || h.loaded(apparmor.Name(SystemBinary)) {
		t.Errorf("profile left behind:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "unload the AppArmor profile") {
		t.Errorf("uninstall output:\n%s", out.String())
	}
}

func TestSystemInstallWithoutAppArmorToolsWritesNoProfile(t *testing.T) {
	h := newFakeHost(t)
	h.restrictUserns()
	delete(h.tools, "apparmor_parser")
	var out bytes.Buffer
	if err := h.system(t, ModeSystem, &out).Install(context.Background()); err != nil {
		t.Fatalf("install: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "apparmor_parser is not installed; no profile for /usr/local/bin/scrim") {
		t.Errorf("output:\n%s", out.String())
	}
}

func TestSystemInstallWithoutTheRestrictionWritesNoProfile(t *testing.T) {
	h := newFakeHost(t)
	var out bytes.Buffer
	if err := h.system(t, ModeSystem, &out).Install(context.Background()); err != nil {
		t.Fatalf("install: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "does not restrict user namespaces with AppArmor") {
		t.Errorf("output:\n%s", out.String())
	}
	for _, c := range h.calls {
		if strings.HasPrefix(c, "apparmor_parser") {
			t.Errorf("call %q", c)
		}
	}
}
