// SPDX-License-Identifier: AGPL-3.0-only

package selfupdate_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/heliopsy/scrim/internal/selfupdate"
)

// tarGz builds a release archive the way package.sh does: ./scrim (or
// ./scrim.exe), LICENSE and README.md at the top.
func tarGz(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, payload := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(payload))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(payload); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func payload(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 64)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// fakeRelease is a GitHub stand-in serving one release. Its fields are
// what it serves; nil serves 404.
type fakeRelease struct {
	tag     string
	archive []byte
	sums    []byte
	bundle  []byte
	mu      sync.Mutex
	served  []string
}

func (f *fakeRelease) client(t *testing.T, v *virtual) selfupdate.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.served = append(f.served, r.URL.Path)
		f.mu.Unlock()
		dl := "/" + selfupdate.Repo + "/releases/download/" + f.tag + "/"
		var body []byte
		switch r.URL.Path {
		case "/repos/" + selfupdate.Repo + "/releases/latest":
			body = fmt.Appendf(nil, `{"tag_name": %q}`, f.tag)
		case dl + selfupdate.ArchiveName(f.tag, runtime.GOOS, runtime.GOARCH):
			body = f.archive
		case dl + selfupdate.ChecksumsName:
			body = f.sums
		case dl + selfupdate.BundleName:
			body = f.bundle
		}
		if body == nil {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return selfupdate.Client{BaseAPI: srv.URL, BaseDownload: srv.URL, Verifier: v.verifier()}
}

func (f *fakeRelease) fetched(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range f.served {
		if strings.HasSuffix(p, "/"+name) {
			return true
		}
	}
	return false
}

// signedRelease is a release whose checksums.txt lists archive and is
// signed by the release workflow on the test's virtual Sigstore.
func signedRelease(t *testing.T, v *virtual, tag string, bin []byte) *fakeRelease {
	t.Helper()
	archive := tarGz(t, map[string][]byte{
		"./" + selfupdate.BinaryName(runtime.GOOS): bin,
		"./LICENSE":   []byte("license"),
		"./README.md": []byte("readme"),
	})
	name := selfupdate.ArchiveName(tag, runtime.GOOS, runtime.GOARCH)
	sums := fmt.Appendf(nil, "%s  %s\n%s  %s.spdx.json\n", sum(archive), name, sum([]byte("x")), name)
	return &fakeRelease{tag: tag, archive: archive, sums: sums, bundle: v.sign(t, mainIdentity, selfupdate.ReleaseIssuer, sums)}
}

func TestFetchReturnsTheVerifiedBinary(t *testing.T) {
	v := newVirtual(t)
	bin := payload(t)
	f := signedRelease(t, v, "v9.9.9", bin)
	got, err := f.client(t, v).Fetch(context.Background(), "9.9.9")
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if !bytes.Equal(got, bin) {
		t.Fatal("Fetch returned something other than the binary in the archive")
	}
}

func TestLatest(t *testing.T) {
	v := newVirtual(t)
	f := signedRelease(t, v, "v9.9.9", payload(t))
	tag, err := f.client(t, v).Latest(context.Background())
	if err != nil || tag != "v9.9.9" {
		t.Fatalf("Latest = %q, %v", tag, err)
	}
}

func TestLatestWithNothingPublished(t *testing.T) {
	v := newVirtual(t)
	f := &fakeRelease{tag: "v1.0.0"}
	c := f.client(t, v)
	c.BaseAPI += "/nothing"
	_, err := c.Latest(context.Background())
	if err == nil || !strings.Contains(err.Error(), "no published release") {
		t.Fatalf("Latest = %v, want no published release", err)
	}
}

// The archive served is not the one the signed checksums list: a swapped
// download. Refused, and no binary comes back.
func TestFetchRefusesAnArchiveTheSignedChecksumsDoNotMatch(t *testing.T) {
	v := newVirtual(t)
	f := signedRelease(t, v, "v9.9.9", payload(t))
	f.archive = tarGz(t, map[string][]byte{"./" + selfupdate.BinaryName(runtime.GOOS): payload(t)})
	got, err := f.client(t, v).Fetch(context.Background(), "v9.9.9")
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") || got != nil {
		t.Fatalf("Fetch = %d bytes, %v; want a checksum mismatch", len(got), err)
	}
}

// checksums.txt edited after signing, to match a swapped archive: the
// signature no longer verifies, and the archive is never downloaded.
func TestFetchRefusesTamperedChecksums(t *testing.T) {
	v := newVirtual(t)
	f := signedRelease(t, v, "v9.9.9", payload(t))
	f.archive = tarGz(t, map[string][]byte{"./" + selfupdate.BinaryName(runtime.GOOS): payload(t)})
	f.sums = fmt.Appendf(nil, "%s  %s\n", sum(f.archive), selfupdate.ArchiveName("v9.9.9", runtime.GOOS, runtime.GOARCH))
	_, err := f.client(t, v).Fetch(context.Background(), "v9.9.9")
	if err == nil || !strings.Contains(err.Error(), "did not verify") {
		t.Fatalf("Fetch = %v, want a signature failure", err)
	}
	if f.fetched(selfupdate.ArchiveName("v9.9.9", runtime.GOOS, runtime.GOARCH)) {
		t.Error("the archive was downloaded although the signature failed")
	}
}

// checksums.txt signed by someone else (a fork's release workflow) on the
// same Sigstore: valid signature, wrong signer.
func TestFetchRefusesChecksumsSignedByAnotherIdentity(t *testing.T) {
	v := newVirtual(t)
	f := signedRelease(t, v, "v9.9.9", payload(t))
	f.bundle = v.sign(t, "https://github.com/evil/scrim/.github/workflows/release.yaml@refs/heads/main", selfupdate.ReleaseIssuer, f.sums)
	_, err := f.client(t, v).Fetch(context.Background(), "v9.9.9")
	if err == nil || !strings.Contains(err.Error(), "did not verify") {
		t.Fatalf("Fetch = %v, want a signature failure", err)
	}
}

func TestFetchRefusesAReleaseWithoutSignature(t *testing.T) {
	v := newVirtual(t)
	f := signedRelease(t, v, "v9.9.9", payload(t))
	f.bundle = nil
	_, err := f.client(t, v).Fetch(context.Background(), "v9.9.9")
	if err == nil || !strings.Contains(err.Error(), "no signature") {
		t.Fatalf("Fetch = %v, want no signature", err)
	}
}

func TestFetchRefusesAnArchiveTheChecksumsDoNotList(t *testing.T) {
	v := newVirtual(t)
	f := signedRelease(t, v, "v9.9.9", payload(t))
	f.sums = fmt.Appendf(nil, "%s  scrim_9.9.9_plan9_amd64.tar.gz\n", sum(f.archive))
	f.bundle = v.sign(t, mainIdentity, selfupdate.ReleaseIssuer, f.sums)
	_, err := f.client(t, v).Fetch(context.Background(), "v9.9.9")
	if err == nil || !strings.Contains(err.Error(), "not listed") {
		t.Fatalf("Fetch = %v, want not listed", err)
	}
}

// The signed checksums of one release cannot vouch for another release's
// archive: the archive name carries the version.
func TestFetchRefusesChecksumsOfAnotherRelease(t *testing.T) {
	v := newVirtual(t)
	old := signedRelease(t, v, "v1.0.0", payload(t))
	f := signedRelease(t, v, "v9.9.9", payload(t))
	f.archive, f.sums, f.bundle = old.archive, old.sums, old.bundle
	_, err := f.client(t, v).Fetch(context.Background(), "v9.9.9")
	if err == nil || !strings.Contains(err.Error(), "not listed") {
		t.Fatalf("Fetch = %v, want not listed", err)
	}
}

func TestFetchReportsAMissingRelease(t *testing.T) {
	v := newVirtual(t)
	f := signedRelease(t, v, "v9.9.9", payload(t))
	_, err := f.client(t, v).Fetch(context.Background(), "v9.9.8")
	if err == nil || !strings.Contains(err.Error(), "v9.9.8") || strings.Contains(err.Error(), "404") {
		t.Fatalf("Fetch = %v, want the release named and no HTTP status", err)
	}
}

func TestFetchRefusesAnArchiveWithoutTheBinaryAtItsTop(t *testing.T) {
	v := newVirtual(t)
	f := signedRelease(t, v, "v9.9.9", payload(t))
	f.archive = tarGz(t, map[string][]byte{"./sub/" + selfupdate.BinaryName(runtime.GOOS): payload(t)})
	f.sums = fmt.Appendf(nil, "%s  %s\n", sum(f.archive), selfupdate.ArchiveName("v9.9.9", runtime.GOOS, runtime.GOARCH))
	f.bundle = v.sign(t, mainIdentity, selfupdate.ReleaseIssuer, f.sums)
	_, err := f.client(t, v).Fetch(context.Background(), "v9.9.9")
	if err == nil || !strings.Contains(err.Error(), "holds no") {
		t.Fatalf("Fetch = %v, want holds no binary", err)
	}
}

func TestFetchRefusesANameThatIsNotAVersion(t *testing.T) {
	for _, bad := range []string{"", "latest", "v1.2", "v1.2.3/../../x", "1.2.3?x=1"} {
		if _, err := (selfupdate.Client{BaseAPI: "http://127.0.0.1:1", BaseDownload: "http://127.0.0.1:1"}).Fetch(context.Background(), bad); err == nil ||
			!strings.Contains(err.Error(), "not a release version") {
			t.Errorf("Fetch(%q) = %v", bad, err)
		}
	}
}

func TestReplace(t *testing.T) {
	for _, goos := range []string{"linux", "windows"} {
		t.Run(goos, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "scrim")
			if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := selfupdate.ReplaceFor(target, []byte("new"), goos); err != nil {
				t.Fatal(err)
			}
			if b, _ := os.ReadFile(target); string(b) != "new" {
				t.Fatalf("target holds %q", b)
			}
			if fi, _ := os.Stat(target); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o755 {
				t.Errorf("mode %v, want 0755", fi.Mode().Perm())
			}
			entries, _ := os.ReadDir(dir)
			var names []string
			for _, e := range entries {
				names = append(names, e.Name())
			}
			want := "scrim"
			if goos == "windows" {
				// The running binary moved aside, deleted once it exits.
				want = "scrim scrim.old"
				if b, _ := os.ReadFile(target + ".old"); string(b) != "old" {
					t.Errorf("scrim.old holds %q", b)
				}
			}
			if got := strings.Join(names, " "); got != want {
				t.Errorf("directory holds %q, want %q", got, want)
			}
		})
	}
}

// A replacement that cannot be written leaves the old binary in place and
// no temporary file.
func TestReplaceFailureKeepsTheOldBinary(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs directory permissions that bind the user")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "scrim")
	if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if err := selfupdate.Writable(target); err == nil {
		t.Fatal("Writable accepted a read-only directory")
	}
	if err := selfupdate.Replace(target, []byte("new")); err == nil {
		t.Fatal("Replace wrote into a read-only directory")
	}
	if b, _ := os.ReadFile(target); string(b) != "old" {
		t.Fatalf("target holds %q", b)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("directory holds %d entries", len(entries))
	}
}

func TestWritableLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "scrim")
	if err := selfupdate.Writable(target); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("the probe left %d entries", len(entries))
	}
}

func TestDetect(t *testing.T) {
	const rev = "4676b75573f401a2dea9e27370e422c612806e1e"
	for _, tc := range []struct {
		name, path, modVer, rev string
		want                    selfupdate.Method
	}{
		{"release in a user bin", "/home/ada/.local/bin/scrim", "(devel)", "", selfupdate.MethodRelease},
		{"release ldflags build", "/home/ada/.local/bin/scrim", "", "", selfupdate.MethodRelease},
		{"system install", "/usr/local/bin/scrim", "", "", selfupdate.MethodRelease},
		{"go install", "/home/ada/go/bin/scrim", "v2.2.0", "", selfupdate.MethodGoInstall},
		{"go build at a pseudo-version", "/home/ada/src/scrim/scrim", "v2.2.1-0.20261209063127-09c88a06a12a", rev, selfupdate.MethodRelease},
		{"go build from a tagged tree", "/home/ada/src/scrim/scrim", "v2.2.0+dirty", rev, selfupdate.MethodRelease},
		{"nix", "/nix/store/abc-scrim-2.2.0/bin/scrim", "", "", selfupdate.MethodManaged},
		{"homebrew", "/opt/homebrew/Cellar/scrim/2.2.0/bin/scrim", "", "", selfupdate.MethodManaged},
		{"snap", "/snap/scrim/12/bin/scrim", "", "", selfupdate.MethodManaged},
		{"flatpak", "/var/lib/flatpak/app/x/scrim", "", "", selfupdate.MethodManaged},
		{"user flatpak", "/home/ada/.local/share/flatpak/app/x/scrim", "", "", selfupdate.MethodManaged},
		{"distro package", "/usr/bin/scrim", "", "", selfupdate.MethodManaged},
	} {
		if got, _ := selfupdate.Detect(tc.path, tc.modVer, tc.rev, noEnv); got != tc.want {
			t.Errorf("%s: Detect(%q, %q, %q) = %v, want %v", tc.name, tc.path, tc.modVer, tc.rev, got, tc.want)
		}
	}
}

func noEnv(string) string { return "" }

// TestDetectNamesThePackageManager covers every package manager scrim
// recognises, each path with both separators: a Windows path must be
// recognised wherever the test runs.
func TestDetectNamesThePackageManager(t *testing.T) {
	env := map[string]string{
		"AQUA_ROOT_DIR": "/srv/aqua",
		"ASDF_DATA_DIR": "/srv/asdf",
		"MISE_DATA_DIR": "/srv/mise",
	}
	getenv := func(k string) string { return env[k] }
	for _, tc := range []struct {
		path, manager, upgrade string
	}{
		{"/opt/homebrew/Cellar/scrim/3.1.0/bin/scrim", "Homebrew", "brew upgrade scrim"},
		{"/usr/local/Cellar/scrim/3.1.0/bin/scrim", "Homebrew", "brew upgrade scrim"},
		{"/opt/homebrew/Caskroom/scrim/3.1.0/scrim", "Homebrew", "brew upgrade scrim"},
		{"/home/linuxbrew/.linuxbrew/opt/scrim/bin/scrim", "Homebrew", "brew upgrade scrim"},
		{"/home/linuxbrew/.linuxbrew/Cellar/scrim/3.1.0/bin/scrim", "Homebrew", "brew upgrade scrim"},
		{"C:/Users/ada/scoop/apps/scrim/current/scrim.exe", "Scoop", "scoop update scrim"},
		{"D:/Tools/Scoop/Apps/scrim/3.1.0/scrim.exe", "Scoop", "scoop update scrim"},
		{"C:/Users/ada/AppData/Local/Microsoft/WinGet/Packages/Heliopsy.scrim_Microsoft.Winget.Source_8wekyb3d8bbwe/scrim.exe", "WinGet", "winget upgrade"},
		{"C:/Users/ada/AppData/Local/Microsoft/winget/links/scrim.exe", "WinGet", "winget upgrade"},
		{"/home/ada/.local/share/mise/installs/github-heliopsy-scrim/3.1.0/scrim", "mise", "mise upgrade"},
		{"/srv/mise/installs/scrim/3.1.0/scrim", "mise", "mise upgrade"},
		{"/home/ada/.local/share/aquaproj-aqua/pkgs/github_release/github.com/Heliopsy/scrim/v3.1.0/scrim", "aqua", "aqua update scrim"},
		{"/srv/aqua/pkgs/github_release/github.com/Heliopsy/scrim/v3.1.0/scrim", "aqua", "aqua update scrim"},
		{"/home/ada/.asdf/installs/scrim/3.1.0/bin/scrim", "asdf", "asdf install scrim latest"},
		{"/srv/asdf/installs/scrim/3.1.0/bin/scrim", "asdf", "asdf install scrim latest"},
		{"/nix/store/abc-scrim-3.1.0/bin/scrim", "nix", "nix profile upgrade"},
		{"/snap/scrim/12/bin/scrim", "snap", "snap refresh scrim"},
		{"/var/lib/flatpak/app/x/scrim", "flatpak", "flatpak update"},
		{"/home/ada/.local/share/flatpak/app/x/scrim", "flatpak", "flatpak update"},
		{"/usr/bin/scrim", "the system package manager", "apt, dnf, pacman"},
		{"/usr/lib/scrim/scrim", "the system package manager", "apt, dnf, pacman"},
		{"/usr/libexec/scrim/scrim", "the system package manager", "apt, dnf, pacman"},
		{"/bin/scrim", "the system package manager", "apt, dnf, pacman"},
	} {
		for _, sep := range []string{"/", `\`} {
			path := strings.ReplaceAll(tc.path, "/", sep)
			method, owner := selfupdate.Detect(path, "", "", getenv)
			if method != selfupdate.MethodManaged {
				t.Errorf("Detect(%q) = %v, want MethodManaged", path, method)
				continue
			}
			if owner.Name != tc.manager {
				t.Errorf("Detect(%q) manager = %q, want %q", path, owner.Name, tc.manager)
			}
			if !strings.Contains(owner.Upgrade, tc.upgrade) {
				t.Errorf("Detect(%q) upgrade = %q, want it to contain %q", path, owner.Upgrade, tc.upgrade)
			}
		}
	}
}

// TestDetectLeavesUnmanagedPathsAlone holds the near misses: a directory
// whose name only starts like a package manager's, a data directory with
// no installs/ under it, and the places scrim's own installs go.
func TestDetectLeavesUnmanagedPathsAlone(t *testing.T) {
	env := map[string]string{
		"AQUA_ROOT_DIR": "/srv/aqua",
		"ASDF_DATA_DIR": "/srv/asdf",
		"MISE_DATA_DIR": "/srv/mise",
	}
	getenv := func(k string) string { return env[k] }
	for _, p := range []string{
		"/home/ada/.local/bin/scrim",
		"/usr/local/bin/scrim",
		"/home/ada/bin/scrim",
		"/home/ada/tools/apps/scrim",
		"/home/ada/scoop/shims-old/scrim.exe",
		"/home/ada/scoopapps/scrim",
		"/home/ada/WinGet/scrim.exe",
		"/srv/aquarium/scrim",
		"/srv/aqua-backup/scrim",
		"/srv/mise-notes/scrim",
		"/srv/mise/shims/scrim",
		"/home/ada/mise/install/scrim",
		"/srv/asdf/shims/scrim",
		"/home/ada/.asdf/shims-old/scrim",
		"/home/ada/Cellarfiles/scrim",
		"/home/linuxbrew/scrim",
		"/opt/nix/store/scrim",
		"/home/ada/usr/bin/scrim",
	} {
		for _, sep := range []string{"/", `\`} {
			path := strings.ReplaceAll(p, "/", sep)
			if method, owner := selfupdate.Detect(path, "", "", getenv); method != selfupdate.MethodRelease {
				t.Errorf("Detect(%q) = %v (%q), want MethodRelease", path, method, owner.Name)
			}
		}
	}
	if method, _ := selfupdate.Detect(`C:\Users\ada\bin\scrim.exe`, "", "", noEnv); method != selfupdate.MethodRelease {
		t.Errorf("a Windows user bin is managed: %v", method)
	}
}

func TestNewer(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"2.1.0", "v2.2.0", true},
		{"2.2.0", "v2.2.0", false},
		{"2.2.0", "v2.1.0", false},
		{"2.9.0", "v2.10.0", true},
		{"2.2.0-rc.1", "v2.2.0", true},
		{"2.2.0", "v2.2.0-rc.1", false},
		{"dev", "v2.2.0", true},
		{"2.2.0", "dev", false},
	} {
		if got := selfupdate.Newer(tc.a, tc.b); got != tc.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

// The names of the v2.2.0 release, as listed in its checksums.txt.
func TestArchiveNameMatchesThePublishedRelease(t *testing.T) {
	sums, err := os.ReadFile("testdata/v2.2.0/checksums.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range [][2]string{{"linux", "amd64"}, {"linux", "arm64"}, {"darwin", "amd64"}, {"darwin", "arm64"}, {"windows", "amd64"}, {"windows", "arm64"}} {
		name := selfupdate.ArchiveName("v2.2.0", p[0], p[1])
		if !strings.Contains(string(sums), "  "+name+"\n") {
			t.Errorf("%s is not in the v2.2.0 checksums", name)
		}
	}
}

func TestNormalizeTag(t *testing.T) {
	for in, want := range map[string]string{"2.2.0": "v2.2.0", "v2.2.0": "v2.2.0", " v1.1.0-rc.1 ": "v1.1.0-rc.1"} {
		if got, err := selfupdate.NormalizeTag(in); err != nil || got != want {
			t.Errorf("NormalizeTag(%q) = %q, %v", in, got, err)
		}
	}
}
