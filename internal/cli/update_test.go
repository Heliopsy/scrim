// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/install"
	"github.com/heliopsy/scrim/internal/selfupdate"
	"github.com/heliopsy/scrim/internal/version"
)

// verdict stands in for the Sigstore check, which internal/selfupdate tests
// against real and virtual signatures; here only its answer matters.
type verdict struct{ err error }

func (v verdict) VerifyChecksums(context.Context, []byte, []byte) error { return v.err }

type updateFixture struct {
	root, home, bin string
	runner          *cliFakeRunner
	newBinary       []byte
	mu              sync.Mutex
	served          []string
	verifier        verdict
	modVer          string
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// newUpdateFixture serves releases v1.0.0 and v9.0.0 (the latest) of a
// fake scrim, and points the running binary at a file in a temporary bin
// directory.
func newUpdateFixture(t *testing.T, euid int) *updateFixture {
	t.Helper()
	f := &updateFixture{root: t.TempDir(), home: t.TempDir(), runner: &cliFakeRunner{}, newBinary: []byte("new scrim " + t.Name())}
	f.bin = filepath.Join(t.TempDir(), "scrim")
	if err := os.WriteFile(f.bin, []byte("old scrim"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The path update reports is the resolved one; on Windows the temporary
	// directory comes as an 8.3 short name that resolving expands.
	if r, err := filepath.EvalSymlinks(f.bin); err == nil {
		f.bin = r
	}
	archive := func() []byte {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		_ = tw.WriteHeader(&tar.Header{Name: "./" + selfupdate.BinaryName(runtime.GOOS), Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(f.newBinary))})
		_, _ = tw.Write(f.newBinary)
		_ = tw.Close()
		_ = gz.Close()
		return buf.Bytes()
	}()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.served = append(f.served, r.URL.Path)
		f.mu.Unlock()
		if r.URL.Path == "/repos/"+selfupdate.Repo+"/releases/latest" {
			_, _ = w.Write([]byte(`{"tag_name":"v9.0.0"}`))
			return
		}
		for _, tag := range []string{"v1.0.0", "v9.0.0"} {
			dl := "/" + selfupdate.Repo + "/releases/download/" + tag + "/"
			name := selfupdate.ArchiveName(tag, runtime.GOOS, runtime.GOARCH)
			switch r.URL.Path {
			case dl + name:
				_, _ = w.Write(archive)
				return
			case dl + selfupdate.ChecksumsName:
				_, _ = fmt.Fprintf(w, "%s  %s\n", sha(archive), name)
				return
			case dl + selfupdate.BundleName:
				_, _ = w.Write([]byte("{}"))
				return
			}
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)

	oClient, oInfo, oExe, oEUID, oGOOS, oRoot, oRunner, oVersion := updateClient, updateBuildInfo, installExecutable, installEUID, installGOOS, installRoot, installRunner, version.Version
	t.Cleanup(func() {
		updateClient, updateBuildInfo, installExecutable, installEUID, installGOOS, installRoot, installRunner, version.Version = oClient, oInfo, oExe, oEUID, oGOOS, oRoot, oRunner, oVersion
	})
	updateClient = func() selfupdate.Client {
		return selfupdate.Client{BaseAPI: srv.URL, BaseDownload: srv.URL, Verifier: f.verifier}
	}
	updateBuildInfo = func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{Main: debug.Module{Path: selfupdate.GoModule, Version: f.modVer}}, true
	}
	installExecutable = func() (string, error) { return f.bin, nil }
	installEUID = func() int { return euid }
	installGOOS, installRoot, installRunner = "linux", f.root, f.runner
	version.Version = "2.0.0"
	return f
}

func (f *updateFixture) run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	return f.runEnv(t, nil, args...)
}

// runEnv is run with environ added to the invocation's environment.
func (f *updateFixture) runEnv(t *testing.T, environ []string, args ...string) (int, string, string) {
	t.Helper()
	e, out, errb := newEnv(append([]string{"HOME=" + f.home, "XDG_STATE_HOME=" + filepath.Join(f.home, ".local/state")}, environ...)...)
	code := Run(context.Background(), e, append([]string{"update"}, args...))
	return code, out.String(), errb.String()
}

func (f *updateFixture) downloaded() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range f.served {
		if strings.Contains(p, "/releases/download/") {
			return true
		}
	}
	return false
}

func (f *updateFixture) binary(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(f.bin)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (f *updateFixture) writeUnit(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateCheckWritesNothing(t *testing.T) {
	f := newUpdateFixture(t, 1000)
	before := treeOf(t, filepath.Dir(f.bin))
	code, out, errb := f.run(t, "--check")
	if code != 0 || !strings.Contains(out, "scrim 9.0.0 is available; this is 2.0.0") {
		t.Fatalf("exit %d, out %q, err %q", code, out, errb)
	}
	if f.downloaded() {
		t.Error("--check downloaded release files")
	}
	if after := treeOf(t, filepath.Dir(f.bin)); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Error("--check changed the binary's directory")
	}

	version.Version = "9.0.0"
	if code, out, _ := f.run(t, "--check"); code != 0 || !strings.Contains(out, "scrim 9.0.0 is the newest release") {
		t.Fatalf("exit %d, out %q", code, out)
	}
}

func TestUpdateAlreadyNewest(t *testing.T) {
	f := newUpdateFixture(t, 1000)
	version.Version = "9.0.0"
	code, out, _ := f.run(t)
	if code != 0 || !strings.Contains(out, "already the newest") || f.downloaded() || f.binary(t) != "old scrim" {
		t.Fatalf("exit %d, out %q", code, out)
	}
}

func TestUpdateInstallsTheNewestRelease(t *testing.T) {
	f := newUpdateFixture(t, 1000)
	code, out, errb := f.run(t)
	if code != 0 {
		t.Fatalf("exit %d, out %q, err %q", code, out, errb)
	}
	if f.binary(t) != string(f.newBinary) {
		t.Fatal("the binary was not replaced")
	}
	for _, want := range []string{"scrim 2.0.0 -> 9.0.0", "signature and checksum verified", "`scrim run` sessions"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if len(f.runner.calls) != 0 {
		t.Errorf("ran %v with no service installed", f.runner.calls)
	}
}

func TestUpdateInstallsANamedOlderRelease(t *testing.T) {
	f := newUpdateFixture(t, 1000)
	code, out, errb := f.run(t, "--version", "1.0.0")
	if code != 0 || f.binary(t) != string(f.newBinary) || !strings.Contains(out, "scrim 2.0.0 -> 1.0.0") {
		t.Fatalf("exit %d, out %q, err %q", code, out, errb)
	}
	if code, _, errb := f.run(t, "--version", "latest"); code == 0 || !strings.Contains(errb, "not a release version") {
		t.Fatalf("--version latest: exit %d, err %q", code, errb)
	}
}

func TestUpdateRefusesABadSignature(t *testing.T) {
	f := newUpdateFixture(t, 1000)
	f.verifier = verdict{errors.New("certificate identity mismatch")}
	code, _, errb := f.run(t)
	if code == 0 || !strings.Contains(errb, "did not verify") || !strings.Contains(errb, "identity mismatch") {
		t.Fatalf("exit %d, err %q", code, errb)
	}
	if f.binary(t) != "old scrim" {
		t.Fatal("the binary was replaced although the signature failed")
	}
	if entries, _ := os.ReadDir(filepath.Dir(f.bin)); len(entries) != 1 {
		t.Fatalf("the directory holds %d entries", len(entries))
	}
}

func TestUpdateRefusesGoInstall(t *testing.T) {
	f := newUpdateFixture(t, 1000)
	f.modVer = "v2.0.0"
	code, _, errb := f.run(t)
	if code == 0 || !strings.Contains(errb, "go install github.com/heliopsy/scrim@latest") {
		t.Fatalf("exit %d, err %q", code, errb)
	}
	if f.downloaded() || f.binary(t) != "old scrim" {
		t.Fatal("downloaded or replaced a go install binary")
	}
}

func TestUpdateRefusesAPackageManagerPath(t *testing.T) {
	for _, tc := range []struct {
		path string
		env  []string
		want []string
	}{
		{"/nix/store/abc-scrim-2.0.0/bin/scrim", nil, []string{"belongs to nix", "nix profile upgrade"}},
		{"/opt/homebrew/Caskroom/scrim/2.0.0/scrim", nil, []string{"belongs to Homebrew", "upgrade with: brew upgrade scrim"}},
		{`C:\Users\ada\scoop\apps\scrim\current\scrim.exe`, nil, []string{"belongs to Scoop", "upgrade with: scoop update scrim"}},
		{"/srv/tools/mise/installs/scrim/2.0.0/scrim", []string{"MISE_DATA_DIR=/srv/tools/mise"}, []string{"belongs to mise", "upgrade with: mise upgrade"}},
		{"/srv/aqua/pkgs/github_release/github.com/Heliopsy/scrim/v2.0.0/scrim", []string{"AQUA_ROOT_DIR=/srv/aqua"}, []string{"belongs to aqua", "aqua update scrim"}},
		{"/usr/bin/scrim", nil, []string{"belongs to the system package manager"}},
	} {
		t.Run(tc.path, func(t *testing.T) {
			f := newUpdateFixture(t, 1000)
			installExecutable = func() (string, error) { return tc.path, nil }
			code, _, errb := f.runEnv(t, tc.env)
			if code == 0 {
				t.Fatalf("exit 0, err %q", errb)
			}
			for _, w := range tc.want {
				if !strings.Contains(errb, w) {
					t.Errorf("err %q, want it to contain %q", errb, w)
				}
			}
			if f.downloaded() {
				t.Fatal("downloaded before refusing")
			}
		})
	}
}

func TestUpdateRefusesAnUnwritableDirectoryBeforeDownloading(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs directory permissions that bind the user")
	}
	f := newUpdateFixture(t, 1000)
	dir := filepath.Dir(f.bin)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	code, _, errb := f.run(t)
	if code == 0 || !strings.Contains(errb, "is not writable") {
		t.Fatalf("exit %d, err %q", code, errb)
	}
	if f.downloaded() {
		t.Fatal("downloaded before refusing")
	}
}

// The user service of `scrim install --user` runs this binary: it is
// restarted, and its manifest entry follows the new content so `scrim
// uninstall` still removes it.
func TestUpdateRestartsTheUserService(t *testing.T) {
	f := newUpdateFixture(t, 1000)
	f.writeUnit(t, filepath.Join(f.home, ".config/systemd/user", install.UnitName), install.UserUnit(f.bin, false))
	manifest := filepath.Join(f.home, ".local/state/scrim", install.ManifestName)
	mf := install.Manifest{Version: 1, Mode: install.ModeUser, Entries: []install.Entry{
		{Kind: install.KindFile, Target: f.bin, SHA256: sha([]byte("old scrim")), At: time.Now()},
	}}
	b, _ := json.Marshal(mf)
	f.writeUnit(t, manifest, string(b))

	code, out, errb := f.run(t)
	if code != 0 {
		t.Fatalf("exit %d, out %q, err %q", code, out, errb)
	}
	if got := strings.Join(f.runner.calls, "; "); got != "systemctl --user try-restart scrim.service" {
		t.Errorf("ran %q", got)
	}
	if !strings.Contains(out, "restarted the user service") {
		t.Errorf("output %q", out)
	}
	got, _, err := install.ReadManifest(manifest)
	if err != nil || got.Entries[0].SHA256 != sha(f.newBinary) {
		t.Errorf("manifest entry %+v, %v; want the new binary's hash", got.Entries, err)
	}
}

func TestUpdateUserServiceOfAnotherBinary(t *testing.T) {
	f := newUpdateFixture(t, 1000)
	other := filepath.Join(f.home, ".local/bin/scrim")
	f.writeUnit(t, filepath.Join(f.home, ".config/systemd/user", install.UnitName), install.UserUnit(other, false))
	code, out, _ := f.run(t)
	want := fmt.Sprintf("The user service runs %s, which this update did not replace. Upgrade it with: %s install --user", other, f.bin)
	if code != 0 || !strings.Contains(out, want) || len(f.runner.calls) != 0 {
		t.Fatalf("exit %d, calls %v, out %q", code, f.runner.calls, out)
	}
}

func TestUpdateSystemServiceAsAUser(t *testing.T) {
	f := newUpdateFixture(t, 1000)
	f.writeUnit(t, filepath.Join(f.root, install.SystemUnitPath), install.SystemUnit(install.SystemBinary))
	code, out, _ := f.run(t)
	want := fmt.Sprintf("Upgrade it with: sudo %s install --system", f.bin)
	if code != 0 || !strings.Contains(out, want) || len(f.runner.calls) != 0 {
		t.Fatalf("exit %d, calls %v, out %q", code, f.runner.calls, out)
	}
}

func TestUpdateSystemServiceAsRoot(t *testing.T) {
	f := newUpdateFixture(t, 0)
	sys := filepath.Join(f.root, install.SystemBinary)
	if err := os.MkdirAll(filepath.Dir(sys), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sys, []byte("old scrim"), 0o755); err != nil {
		t.Fatal(err)
	}
	f.bin = sys
	f.writeUnit(t, filepath.Join(f.root, install.SystemUnitPath), install.SystemUnit(install.SystemBinary))
	mf := install.Manifest{Version: 1, Mode: install.ModeSystem, System: true, Entries: []install.Entry{
		{Kind: install.KindFile, Target: sys, SHA256: sha([]byte("old scrim")), At: time.Now()},
	}}
	b, _ := json.Marshal(mf)
	f.writeUnit(t, filepath.Join(f.root, install.SystemManifest), string(b))

	code, out, errb := f.run(t)
	if code != 0 {
		t.Fatalf("exit %d, out %q, err %q", code, out, errb)
	}
	if got := strings.Join(f.runner.calls, "; "); got != "systemctl try-restart scrim.service" {
		t.Errorf("ran %q", got)
	}
	got, _, err := install.ReadManifest(filepath.Join(f.root, install.SystemManifest))
	if err != nil || got.Entries[0].SHA256 != sha(f.newBinary) {
		t.Errorf("manifest entry %+v, %v", got.Entries, err)
	}
}

func TestUpdateQuadletSaysHowToMoveItsImage(t *testing.T) {
	f := newUpdateFixture(t, 1000)
	f.writeUnit(t, filepath.Join(f.home, ".config/containers/systemd/scrim.container"), install.QuadletRootless("ghcr.io/heliopsy/scrim:2.0.0", ""))
	code, out, _ := f.run(t)
	want := fmt.Sprintf("runs the image ghcr.io/heliopsy/scrim:2.0.0, which this update does not change. Move it to the image of v9.0.0 with: %s install --quadlet", f.bin)
	if code != 0 || !strings.Contains(out, want) || len(f.runner.calls) != 0 {
		t.Fatalf("exit %d, calls %v, out %q", code, f.runner.calls, out)
	}
}
