// SPDX-License-Identifier: AGPL-3.0-only

// Package selfupdate replaces the running scrim binary with a published
// release (`scrim update`, specs/deployment "Self-update from a signed
// release").
//
// The trust chain: checksums.txt is accepted only after its keyless cosign
// signature verifies against the Sigstore public-good trust root, issued to
// scrim's release workflow; the archive is accepted only when its sha256 is
// the one that verified file lists under the archive's exact name. The
// archive name carries the version, so a validly signed checksums file of
// another release cannot vouch for it. Nothing is written before both
// checks pass.
package selfupdate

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
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Repo is the repository releases are published from.
const Repo = "Heliopsy/scrim"

// GoModule is the module path, for the `go install` hint.
const GoModule = "github.com/heliopsy/scrim"

// Release asset names beside the archives.
const (
	ChecksumsName = "checksums.txt"
	BundleName    = "checksums.txt.sigstore.json"
)

// Size ceilings for what is read from the network and out of an archive.
// A release archive is about 30 MB and the binary inside about 80 MB; a
// response that never ends must fail here, not fill the disk or memory.
const (
	maxArchive  = 256 << 20
	maxBinary   = 512 << 20
	maxMetadata = 4 << 20
)

// tagPattern is a release tag. A named version is checked against it before
// it becomes part of a URL.
var tagPattern = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)

// NormalizeTag turns "2.2.0" or "v2.2.0" into the tag "v2.2.0", refusing
// anything that is not a release version.
func NormalizeTag(v string) (string, error) {
	t := strings.TrimSpace(v)
	if !strings.HasPrefix(t, "v") {
		t = "v" + t
	}
	if !tagPattern.MatchString(t) {
		return "", fmt.Errorf("%q is not a release version (vX.Y.Z)", v)
	}
	return t, nil
}

// Method is how the running binary arrived, which decides whether `scrim
// update` may replace it.
type Method int

// The install methods worth telling apart.
const (
	// MethodRelease is a binary from a release archive (or `scrim install`,
	// which copies one): ours to replace.
	MethodRelease Method = iota
	// MethodGoInstall came from the module toolchain, which would put its
	// own build back on the next `go install`.
	MethodGoInstall
	// MethodManaged sits inside a path a package manager owns.
	MethodManaged
)

// PackageManager is a tool that owns an installed binary, and how to upgrade
// scrim with it.
type PackageManager struct {
	// Name is how the user knows the tool.
	Name string
	// Upgrade is the command, or the advice, that upgrades scrim through it.
	Upgrade string
}

// managedPath is one place a package manager keeps what it installs.
//
// A root is matched as a prefix, not as a substring: "/bin/" is in
// ~/.local/bin/scrim, where install.sh puts the binary for a user who cannot
// write /usr/local/bin, and treating that as managed refuses the most common
// install this command exists to serve. A fragment can sit under any prefix,
// so it matches anywhere, ignoring case because Windows paths do. An env root
// is a directory the user moved the manager's data to, with envSub the part
// of it that holds installs.
type managedPath struct {
	root, fragment, env, envSub string
	manager                     PackageManager
}

var (
	homebrew = PackageManager{"Homebrew", "brew upgrade scrim"}
	scoop    = PackageManager{"Scoop", "scoop update scrim"}
	winget   = PackageManager{"WinGet", "winget upgrade scrim"}
	mise     = PackageManager{"mise", "mise upgrade github:Heliopsy/scrim, or the name it has in your mise configuration"}
	aqua     = PackageManager{"aqua", "aqua update scrim, then aqua install"}
	asdf     = PackageManager{"asdf", "asdf install scrim latest, then asdf set scrim latest"}
	flatpak  = PackageManager{"flatpak", "flatpak update"}
	system   = PackageManager{"the system package manager", "apt, dnf, pacman or whichever tool installed the package"}
)

// managedPaths are checked in order, so the specific entries come before the
// system roots.
//
// Deliberately absent: /usr/local/bin. That is where `scrim install
// --system` copies the binary. Homebrew reaches it through a symlink into
// its Cellar, which the resolved path exposes, so the overlap costs nothing.
var managedPaths = []managedPath{
	{fragment: "/Cellar/", manager: homebrew},
	{fragment: "/Caskroom/", manager: homebrew},
	{root: "/home/linuxbrew/.linuxbrew/", manager: homebrew},
	{fragment: "/scoop/apps/", manager: scoop},
	{fragment: "/WinGet/Packages/", manager: winget},
	{fragment: "/WinGet/Links/", manager: winget},
	{env: "MISE_DATA_DIR", envSub: "installs/", manager: mise},
	{fragment: "/mise/installs/", manager: mise},
	{env: "AQUA_ROOT_DIR", manager: aqua},
	{fragment: "/aquaproj-aqua/", manager: aqua},
	{env: "ASDF_DATA_DIR", envSub: "installs/", manager: asdf},
	{fragment: "/.asdf/installs/", manager: asdf},
	{root: "/nix/store/", manager: PackageManager{"nix", "nix profile upgrade, or your NixOS or home-manager configuration"}},
	{root: "/snap/", manager: PackageManager{"snap", "sudo snap refresh scrim"}},
	{root: "/var/lib/flatpak/", manager: flatpak},
	{fragment: "/.local/share/flatpak/", manager: flatpak},
	{root: "/usr/bin/", manager: system},
	{root: "/usr/lib/", manager: system},
	{root: "/usr/libexec/", manager: system},
	{root: "/bin/", manager: system},
}

// match reports whether slashed, a path with forward slashes only, lies
// under p.
func (p managedPath) match(slashed string, getenv func(string) string) bool {
	switch {
	case p.root != "":
		return strings.HasPrefix(slashed, p.root)
	case p.fragment != "":
		return strings.Contains(strings.ToLower(slashed), strings.ToLower(p.fragment))
	}
	dir := getenv(p.env)
	if dir == "" {
		return false
	}
	dir = strings.TrimSuffix(slashes(dir), "/") + "/" + p.envSub
	return strings.HasPrefix(slashed, dir)
}

// slashes turns either separator into a forward slash. filepath.ToSlash only
// converts the host's own, and a Windows path has to be recognised wherever
// the table is tested.
func slashes(path string) string {
	return strings.ReplaceAll(path, `\`, "/")
}

// Detect reports how the binary at path was installed and, for a managed
// install, which package manager owns it. moduleVersion and vcsRevision are
// what the Go toolchain recorded: `go install pkg@version` records a module
// version and no VCS revision, a build from a working tree records a
// revision. The ldflags of a release build set neither a module version nor
// a revision that makes it look like `go install`. getenv reads the
// variables a package manager uses to move its data directory.
func Detect(path, moduleVersion, vcsRevision string, getenv func(string) string) (Method, PackageManager) {
	if vcsRevision == "" && isModuleVersion(moduleVersion) {
		return MethodGoInstall, PackageManager{}
	}
	// The resolved path, because a package manager is usually reached
	// through a symlink: /opt/homebrew/bin/scrim pointing into the Cellar
	// looks unmanaged until it is followed.
	resolved := path
	if r, err := filepath.EvalSymlinks(path); err == nil {
		resolved = r
	}
	slashed := slashes(resolved)
	for _, p := range managedPaths {
		if p.match(slashed, getenv) {
			return MethodManaged, p.manager
		}
	}
	return MethodRelease, PackageManager{}
}

var pseudoVersion = regexp.MustCompile(`[0-9]{14}-[0-9a-f]{12}(\+[0-9A-Za-z.-]+)?$`)

func isModuleVersion(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" || v == "(devel)" {
		return false
	}
	return !pseudoVersion.MatchString(v)
}

// ErrNotFound reports that the host answered 404 for a file.
var ErrNotFound = errors.New("not published")

// Client fetches releases. The zero value reads from GitHub and verifies
// with the Sigstore public-good trust root.
type Client struct {
	HTTP *http.Client
	// BaseAPI and BaseDownload replace https://api.github.com and
	// https://github.com, so tests serve a release without the network.
	BaseAPI      string
	BaseDownload string
	// Verifier checks the signature over checksums.txt. Nil means
	// [Sigstore] with the release identity and the public-good trust root.
	Verifier ChecksumVerifier
}

func (c Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 10 * time.Minute}
}

func (c Client) api() string {
	if c.BaseAPI != "" {
		return strings.TrimSuffix(c.BaseAPI, "/")
	}
	return "https://api.github.com"
}

func (c Client) downloads() string {
	if c.BaseDownload != "" {
		return strings.TrimSuffix(c.BaseDownload, "/")
	}
	return "https://github.com"
}

func (c Client) verifier() ChecksumVerifier {
	if c.Verifier != nil {
		return c.Verifier
	}
	return &Sigstore{}
}

// Latest returns the tag of the newest published release. GitHub's latest
// release skips drafts and pre-releases.
func (c Client) Latest(ctx context.Context) (string, error) {
	body, err := c.get(ctx, fmt.Sprintf("%s/repos/%s/releases/latest", c.api(), Repo), maxMetadata)
	if errors.Is(err, ErrNotFound) {
		return "", fmt.Errorf("%s has no published release", Repo)
	}
	if err != nil {
		return "", err
	}
	var out struct {
		TagName string `json:"tag_name"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", fmt.Errorf("reading the latest release: %w", err)
	}
	tag, err := NormalizeTag(out.TagName)
	if err != nil {
		return "", fmt.Errorf("the latest release: %w", err)
	}
	return tag, nil
}

// get reads a URL with a size ceiling, naming a rate limit and a 404.
func (c Client) get(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "scrim-update")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", url, err)
	}
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, fmt.Errorf("%s: %w", url, ErrNotFound)
	case (resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests) &&
		bytes.Contains(bytes.ToLower(body), []byte("rate limit")):
		return nil, errors.New("the GitHub API rate limit was reached from this address; retry later or name the release with --version")
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("fetching %s: %s", url, resp.Status)
	case int64(len(body)) > limit:
		return nil, fmt.Errorf("fetching %s: larger than %d bytes, refusing it", url, limit)
	}
	return body, nil
}

// ArchiveName is the release archive of scrim for one platform
// (scripts/release/package.sh). Windows archives are tar.gz too.
func ArchiveName(tag, goos, goarch string) string {
	return fmt.Sprintf("scrim_%s_%s_%s.tar.gz", strings.TrimPrefix(tag, "v"), goos, goarch)
}

// BinaryName is the scrim binary inside an archive for goos.
func BinaryName(goos string) string {
	if goos == "windows" {
		return "scrim.exe"
	}
	return "scrim"
}

// Fetch downloads release tag for this platform and returns the scrim binary
// inside it. checksums.txt is fetched and its signature verified first, then
// the archive is checked against it; any failure returns an error and no
// binary.
func (c Client) Fetch(ctx context.Context, tag string) ([]byte, error) {
	return c.FetchFor(ctx, tag, runtime.GOOS, runtime.GOARCH)
}

// FetchFor is [Client.Fetch] for another platform.
func (c Client) FetchFor(ctx context.Context, tag, goos, goarch string) ([]byte, error) {
	tag, err := NormalizeTag(tag)
	if err != nil {
		return nil, err
	}
	base := fmt.Sprintf("%s/%s/releases/download/%s", c.downloads(), Repo, tag)

	sums, err := c.get(ctx, base+"/"+ChecksumsName, maxMetadata)
	if errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("release %s has no %s: it does not exist, or its files are still being uploaded (retry shortly)", tag, ChecksumsName)
	}
	if err != nil {
		return nil, err
	}
	bundle, err := c.get(ctx, base+"/"+BundleName, maxMetadata)
	if errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("release %s publishes no signature (%s): refusing to install it", tag, BundleName)
	}
	if err != nil {
		return nil, err
	}
	if err := c.verifier().VerifyChecksums(ctx, sums, bundle); err != nil {
		return nil, fmt.Errorf("the signature over %s of %s did not verify, refusing to install: %w", ChecksumsName, tag, err)
	}

	name := ArchiveName(tag, goos, goarch)
	want, err := listedSum(sums, name)
	if err != nil {
		return nil, err
	}
	archive, err := c.get(ctx, base+"/"+name, maxArchive)
	if errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("release %s publishes no build for %s/%s", tag, goos, goarch)
	}
	if err != nil {
		return nil, err
	}
	got := sha256.Sum256(archive)
	if hex.EncodeToString(got[:]) != want {
		return nil, fmt.Errorf("checksum mismatch for %s: it is not the archive the signed %s lists, refusing to install", name, ChecksumsName)
	}
	return extract(archive, BinaryName(goos))
}

// listedSum returns the sha256 the checksums file lists for name. A name it
// does not list is refused: "not listed" is not "matches".
func listedSum(sums []byte, name string) (string, error) {
	for line := range strings.SplitSeq(string(sums), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || strings.TrimPrefix(fields[1], "*") != name {
			continue
		}
		s := strings.ToLower(fields[0])
		if len(s) != sha256.Size*2 {
			return "", fmt.Errorf("%s lists a malformed checksum for %s, refusing to install", ChecksumsName, name)
		}
		return s, nil
	}
	return "", fmt.Errorf("%s is not listed in the signed %s, refusing to install", name, ChecksumsName)
}

// extract returns the regular file called binary from a tar.gz archive.
func extract(archive []byte, binary string) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, fmt.Errorf("reading the archive: %w", err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading the archive: %w", err)
		}
		// The binary sits at the top of the archive (./scrim); a file of
		// the same name anywhere else, or a link, is not it.
		if h.Typeflag != tar.TypeReg || strings.TrimPrefix(h.Name, "./") != binary {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxBinary+1))
		if err != nil {
			return nil, fmt.Errorf("reading the archive: %w", err)
		}
		if len(b) > maxBinary || len(b) == 0 {
			return nil, fmt.Errorf("the archive's %s has an implausible size (%d bytes), refusing it", binary, len(b))
		}
		return b, nil
	}
	return nil, fmt.Errorf("the archive holds no %s", binary)
}

// Writable reports whether the directory holding path can be written: the
// replacement is created beside the binary. Checked before any download.
func Writable(path string) error {
	dir := filepath.Dir(path)
	probe, err := os.CreateTemp(dir, ".scrim-update-*")
	if err != nil {
		return fmt.Errorf("%s is not writable: %w", dir, err)
	}
	name := probe.Name()
	_ = probe.Close()
	return os.Remove(name)
}

// Replace writes binary beside path and renames it over path. A rename
// within one directory is atomic, so an interrupted update leaves either
// the old binary or the new one, never a truncated file.
//
// Windows does not let a running executable be replaced, but lets it be
// renamed: the running binary is moved to path+".old" first, and that file
// can be deleted once the process has exited.
func Replace(path string, binary []byte) (err error) {
	return replace(path, binary, runtime.GOOS)
}

func replace(path string, binary []byte, goos string) (err error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".scrim-update-*")
	if err != nil {
		return fmt.Errorf("creating the replacement beside %s: %w", path, err)
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err = tmp.Write(binary); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("writing the replacement: %w", err)
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("writing the replacement: %w", err)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("writing the replacement: %w", err)
	}
	mode := os.FileMode(0o755)
	if fi, statErr := os.Stat(path); statErr == nil {
		mode = fi.Mode().Perm() | 0o100
	}
	if err = os.Chmod(tmpName, mode); err != nil {
		return fmt.Errorf("making the replacement executable: %w", err)
	}
	if goos == "windows" {
		aside := path + ".old"
		_ = os.Remove(aside)
		if err = os.Rename(path, aside); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("moving the running binary aside: %w", err)
		}
		if err = os.Rename(tmpName, path); err != nil {
			// Put the running binary back, so a failed update leaves the
			// old one where it was.
			_ = os.Rename(aside, path)
			return fmt.Errorf("installing the replacement: %w", err)
		}
		return nil
	}
	if err = os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("installing the replacement: %w", err)
	}
	return nil
}

// Newer reports whether release b is later than a. Versions are dotted
// numbers with an optional v; a version that does not parse ("dev") is
// older than every release. A pre-release is older than its release.
func Newer(a, b string) bool {
	av, aok := parseVersion(a)
	bv, bok := parseVersion(b)
	if !bok {
		return false
	}
	if !aok {
		return true
	}
	for i := range 3 {
		if av.n[i] != bv.n[i] {
			return bv.n[i] > av.n[i]
		}
	}
	// Same numbers: a release is newer than its pre-release. Pre-releases
	// of one version are not ordered among themselves.
	return av.pre && !bv.pre
}

type parsed struct {
	n   [3]int
	pre bool
}

func parseVersion(v string) (parsed, bool) {
	var out parsed
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	if i := strings.IndexByte(v, '-'); i >= 0 {
		out.pre = true
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return parsed{}, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return parsed{}, false
		}
		out.n[i] = n
	}
	return out, true
}
