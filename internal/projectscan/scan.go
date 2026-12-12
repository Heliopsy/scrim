// SPDX-License-Identifier: AGPL-3.0-only

// Package projectscan finds secret values in a project's files
// (specs/credential-injection, "Secrets in project files"; tasks 10a.11).
//
// [Scan] walks the session's working directory for the files secrets are
// usually written into (`.env*`, `*.tfvars`, application config, compose
// files, `.npmrc`, ...) and returns every value of a secret-looking key (a
// name with TOKEN, KEY, SECRET, PASSWORD, ...) and every password in a URL.
// `scrim run` registers them as known values for the session, so they are
// redacted from the first request, and rescans to pick up changes. [Move]
// replaces one in its file with a `{{scrim:<ref>}}` reference after the value
// was written to a store; nothing is rewritten without the caller asking.
//
// Values only ever live in [secret.Value]: file content is read into a buffer
// that is wiped once the values are copied out, and a [Finding] holds names,
// positions and the value handle, never a string of the value.
package projectscan

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/heliopsy/scrim/internal/secret"
)

// placeholderOpen starts a generated placeholder (package placeholder).
const placeholderOpen = "\u27e6scrim:"

// Limits and defaults.
const (
	// EnvMinLength is the shortest value of an inherited environment
	// variable SecretValue accepts. Project files have no minimum: every
	// value under a secret key in them is registered, however short.
	EnvMinLength = 8
	// DefaultMaxDepth is how many directory levels below the root are
	// walked.
	DefaultMaxDepth = 4
	// MaxFileSize bounds a scanned file; larger ones are skipped.
	MaxFileSize = 1 << 20
	// MaxFiles bounds the files scanned in one walk.
	MaxFiles = 500
	// MaxEntries bounds the directory entries visited in one walk.
	MaxEntries = 20000
)

// Options tune a scan.
type Options struct {
	// MaxDepth is the directory depth walked; zero is DefaultMaxDepth.
	MaxDepth int
	// KeepContent keeps each scanned file's bytes, wiped with the result,
	// so [Result.Render] can write the overlay copy of exactly what was
	// scanned.
	KeepContent bool
	// Extra are more project files to scan (run.project-files), on top of
	// the built-in names.
	Extra []Pattern
}

// Pattern names project files: a project-relative glob whose segments are
// path.Match patterns or ** (any number of directories). AllKeys treats
// every value in matching files as secret, whatever its key's name.
type Pattern struct {
	Glob    string
	AllKeys bool
}

// AllKeysPrefix marks a run.project-files entry whose every value is
// secret: "all-keys:**/.envrc".
const AllKeysPrefix = "all-keys:"

// ParsePattern reads a run.project-files entry.
func ParsePattern(s string) (Pattern, error) {
	p := Pattern{Glob: s}
	if g, ok := strings.CutPrefix(s, AllKeysPrefix); ok {
		p = Pattern{Glob: g, AllKeys: true}
	}
	switch {
	case p.Glob == "" || strings.Trim(p.Glob, "*/") == "":
		return p, errors.New("must name files")
	case strings.HasPrefix(p.Glob, "/") || slices.Contains(strings.Split(p.Glob, "/"), ".."):
		return p, errors.New("must be relative to the project directory")
	}
	for _, seg := range strings.Split(p.Glob, "/") {
		if strings.Contains(seg, "**") && seg != "**" {
			return p, errors.New("** must be a whole path segment")
		}
		if _, err := path.Match(seg, ""); err != nil {
			return p, err
		}
	}
	return p, nil
}

// MatchGlob matches a slash-separated relative path against a pattern whose
// segments are path.Match patterns or **, which matches any number of
// segments, none included.
func MatchGlob(pat, rel string) bool {
	return matchSegs(strings.Split(pat, "/"), strings.Split(rel, "/"))
}

func matchSegs(pat, segs []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			for i := 0; i <= len(segs); i++ {
				if matchSegs(pat[1:], segs[i:]) {
					return true
				}
			}
			return false
		}
		if len(segs) == 0 {
			return false
		}
		if ok, _ := path.Match(pat[0], segs[0]); !ok {
			return false
		}
		pat, segs = pat[1:], segs[1:]
	}
	return len(segs) == 0
}

// DotenvName reports whether a file name is read as a dotenv file: .env,
// .env.*, *.env and .envrc, not their examples.
func DotenvName(base string) bool {
	lower := strings.ToLower(base)
	if slices.ContainsFunc(exampleSuffixes, func(s string) bool { return strings.HasSuffix(lower, s) }) {
		return false
	}
	return lower == ".env" || strings.HasPrefix(lower, ".env.") || strings.HasSuffix(lower, ".env") ||
		lower == ".envrc" || strings.HasSuffix(lower, ".envrc")
}

// match reports whether the scan reads rel and whether every value in it
// counts as secret.
func (o Options) match(rel string) (ok, allKeys bool) {
	ok = Matches(rel)
	for _, p := range o.Extra {
		if MatchGlob(p.Glob, rel) {
			ok = true
			allKeys = allKeys || p.AllKeys
		}
	}
	return ok, allKeys
}

// Finding is one secret value in a project file. It holds no string of the
// value.
type Finding struct {
	// File is the path relative to the scanned directory, slash-separated.
	File string `json:"file"`
	// Line is 1-based.
	Line int `json:"line"`
	// Key is the setting's name as written; for a password in a URL it is
	// the setting's name plus ".password". A key written twice gives two
	// findings with the same key.
	Key string `json:"key"`
	// Value is the secret. Result.Wipe wipes it.
	Value secret.Value `json:"-"`

	// start and end are the value's byte offsets in the file as written;
	// a multi-line value spans lines.
	start, end int
	// decoded is set when the value was double-quoted with escapes and
	// Value is the decoded form; the raw form is a second finding.
	decoded bool
	// quote is the quote around the value as written, 0 for none.
	quote byte
	// inURL is set for the password of a URL.
	inURL bool
}

// Name is the finding's stable name, `<file>#<key>`, used as its reference
// path and in messages.
func (f Finding) Name() string { return f.File + "#" + f.Key }

// String names the finding without its value.
func (f Finding) String() string { return fmt.Sprintf("%s:%d %s", f.File, f.Line, f.Key) }

// Result is one scan.
type Result struct {
	// Dir is the scanned directory, absolute.
	Dir string
	// Findings are sorted by file and line.
	Findings []Finding
	// Files are the scanned files, relative and slash-separated.
	Files []string
	// Skipped names files that were not read and why.
	Skipped []string
	// URLs are the hosts of URL values in the scanned files, by file and
	// key. Host names are not secret.
	URLs []URLHost
	// Unparsed are scanned files the scan could not read confidently (a
	// value spanning lines it cannot delimit, a line it cannot read in a
	// dotenv file), relative, each with the reason. A copy of such a file
	// could still hold a value: they are hidden, never overlaid.
	Unparsed []Unparsed

	fingerprint []byte
	// content holds each scanned file's bytes with Options.KeepContent.
	content map[string]secret.Value
}

// Unparsed is a project file the scan could not read confidently.
type Unparsed struct {
	File   string `json:"file"`
	Reason string `json:"reason"`
}

// URLHost is the host of a URL value in a project file.
type URLHost struct {
	File string `json:"file"`
	Key  string `json:"key"`
	Host string `json:"host"`
}

// Wipe wipes every value.
func (r *Result) Wipe() {
	if r == nil {
		return
	}
	for _, f := range r.Findings {
		f.Value.Wipe()
	}
	for _, c := range r.content {
		c.Wipe()
	}
	r.content = nil
}

// Same reports whether two scans found the same values at the same names,
// without comparing values outside a keyed digest.
func (r *Result) Same(o *Result) bool {
	if r == nil || o == nil {
		return r == o
	}
	return hmac.Equal(r.fingerprint, o.fingerprint)
}

// fingerprintKey is random per process: the digest never leaves it and
// cannot be checked against guesses elsewhere.
var fingerprintKey = func() []byte {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return k
}()

// skipDirs are never descended into.
var skipDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "node_modules": true, "vendor": true, ".terraform": true,
	"target": true, "dist": true, "build": true, ".venv": true, "venv": true, "__pycache__": true,
	".cache": true, ".next": true, ".tox": true, ".gradle": true, ".idea": true, ".worktrees": true,
}

// exampleSuffixes mark files that hold sample values, not secrets.
var exampleSuffixes = []string{".example", ".sample", ".template", ".dist", ".defaults", ".tmpl", ".tpl"}

// Matches reports whether a file (path relative to the project root,
// slash-separated) is one the scan reads.
func Matches(rel string) bool {
	base := path.Base(rel)
	lower := strings.ToLower(base)
	for _, s := range exampleSuffixes {
		if strings.HasSuffix(lower, s) {
			return false
		}
	}
	switch {
	case lower == ".env", strings.HasPrefix(lower, ".env."), strings.HasSuffix(lower, ".env"):
		return true
	case lower == ".envrc", strings.HasSuffix(lower, ".envrc"):
		// direnv: shell, whose assignments are read like a dotenv file's.
		return true
	case strings.HasSuffix(lower, ".tfvars"), strings.HasSuffix(lower, ".tfvars.json"):
		return true
	case lower == ".npmrc", lower == ".pypirc", lower == ".netrc":
		return true
	case strings.HasPrefix(lower, "application") && hasExt(lower, ".properties", ".yml", ".yaml"):
		return true
	case strings.HasPrefix(lower, "appsettings") && hasExt(lower, ".json"):
		return true
	case (strings.HasPrefix(lower, "docker-compose") || strings.HasPrefix(lower, "compose")) && hasExt(lower, ".yml", ".yaml"):
		return true
	case (strings.HasPrefix(lower, "secrets") || strings.HasPrefix(lower, "credentials")) &&
		hasExt(lower, ".yml", ".yaml", ".json", ".toml", ".ini", ".properties"):
		return true
	}
	dir := path.Base(path.Dir(rel))
	return (dir == "config" || dir == "conf") && hasExt(lower, ".yml", ".yaml", ".json", ".toml", ".ini", ".properties", ".conf")
}

func hasExt(name string, exts ...string) bool {
	return slices.ContainsFunc(exts, func(e string) bool { return strings.HasSuffix(name, e) })
}

// Scan walks dir and returns the secret values in its project files.
func Scan(dir string, o Options) (*Result, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if o.MaxDepth <= 0 {
		o.MaxDepth = DefaultMaxDepth
	}
	r := &Result{Dir: abs}
	if o.KeepContent {
		r.content = map[string]secret.Value{}
	}
	entries := 0
	err = filepath.WalkDir(abs, func(p string, d fs.DirEntry, err error) error {
		if entries++; entries > MaxEntries {
			r.Skipped = append(r.Skipped, "the rest of the tree: more than "+strconv.Itoa(MaxEntries)+" entries")
			return filepath.SkipAll
		}
		if err != nil {
			if p == abs {
				return err
			}
			return nil // unreadable entries are not ours to report
		}
		rel, _ := filepath.Rel(abs, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if p != abs && (skipDirs[d.Name()] || strings.Count(rel, "/")+1 > o.MaxDepth) {
				return filepath.SkipDir
			}
			return nil
		}
		link := d.Type()&fs.ModeSymlink != 0
		if !d.Type().IsRegular() && !link {
			return nil
		}
		want, allKeys := o.match(rel)
		if !want {
			return nil
		}
		var info fs.FileInfo
		if link {
			// A link to a file inside the project is read under the link's
			// name; one leading outside it is not the project's to read.
			fi, ok := linkInside(abs, p)
			if !ok {
				return nil
			}
			info = fi
		}
		if len(r.Files) >= MaxFiles {
			r.Skipped = append(r.Skipped, rel+": more than "+strconv.Itoa(MaxFiles)+" project files")
			return filepath.SkipAll
		}
		if info == nil {
			info, err = d.Info()
		}
		if err != nil {
			r.Skipped = append(r.Skipped, rel+": "+errText(err))
			return nil //nolint:nilerr // a file gone since the listing is skipped, not fatal
		}
		if info.Size() > MaxFileSize {
			r.Skipped = append(r.Skipped, rel+": larger than "+strconv.Itoa(MaxFileSize)+" bytes")
			return nil
		}
		sf, err := scanFile(p, rel, o, allKeys)
		if err != nil {
			r.Skipped = append(r.Skipped, rel+": "+errText(err))
			return nil
		}
		r.Files = append(r.Files, rel)
		if sf.unparsed != "" {
			r.Unparsed = append(r.Unparsed, Unparsed{File: rel, Reason: sf.unparsed})
		}
		r.Findings = append(r.Findings, sf.findings...)
		r.URLs = append(r.URLs, sf.urls...)
		if r.content != nil {
			r.content[rel] = sf.content
		} else {
			sf.content.Wipe()
		}
		return nil
	})
	if err != nil {
		r.Wipe()
		return nil, err
	}
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		return a.start < b.start
	})
	mac := hmac.New(sha256.New, fingerprintKey)
	for _, f := range r.Findings {
		mac.Write([]byte(f.Name()))
		mac.Write([]byte{0})
		mac.Write([]byte(strconv.Itoa(f.start)))
		mac.Write([]byte{0})
		_ = f.Value.Expose(func(b []byte) error { mac.Write(b); return nil })
		mac.Write([]byte{0})
	}
	r.fingerprint = mac.Sum(nil)
	return r, nil
}

// linkInside follows the symbolic link p and returns its target's details
// when it is a regular file inside root.
func linkInside(root, p string) (fs.FileInfo, bool) {
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return nil, false
	}
	rootReal, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, false
	}
	rel, err := filepath.Rel(rootReal, real)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return nil, false
	}
	fi, err := os.Stat(real)
	if err != nil || !fi.Mode().IsRegular() {
		return nil, false
	}
	return fi, true
}

// errText names the failure without file content.
func errText(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return "unreadable"
}

// line is `key = value`, `key: value`, `"key": "value",` or
// `export KEY=value`, with the key optionally quoted.
var line = regexp.MustCompile(`^\s*(?:export\s+|-\s+)?(["']?)([A-Za-z0-9_.\-/:@]+)(["']?)\s*([=:])\s*`)

var (
	secretWords = regexp.MustCompile(`(^|_)(TOKEN|KEY|SECRET|PASSWORD|PASSWD|PASS|PWD|PAT|CREDENTIALS?|AUTH|AUTHTOKEN|APIKEY|DSN|PRIVATE|CLIENTSECRET|JWT|BEARER)(_|$)`)
	notSecret   = regexp.MustCompile(`(^|_)(FILE|PATH|DIR|URL|URI|HOST|PORT|USER|USERNAME|NAME|ID|TYPE|ALGORITHM|ALG|LENGTH|SIZE|TTL|TIMEOUT|EXPIRY|EXPIRES|HEADER|PREFIX|FORMAT|REGION|ENABLED)$`)
	camel       = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	nonAlnum    = regexp.MustCompile(`[^A-Za-z0-9]+`)
)

// NormKey turns apiKey, api-key and api.key into API_KEY, the form
// environment variables and catalog suggestions use.
func NormKey(k string) string { return normKey(k) }

func normKey(k string) string {
	k = camel.ReplaceAllString(k, "${1}_${2}")
	return strings.Trim(strings.ToUpper(nonAlnum.ReplaceAllString(k, "_")), "_")
}

// SecretKey reports whether a setting's name says it holds a secret.
func SecretKey(key string) bool {
	n := normKey(key)
	if !secretWords.MatchString(n) {
		return false
	}
	// AWS_ACCESS_KEY_ID is a credential even though it ends in ID.
	if strings.HasSuffix(n, "ACCESS_KEY_ID") || strings.HasSuffix(n, "KEY_ID") && strings.Contains(n, "ACCESS") {
		return true
	}
	return !notSecret.MatchString(n)
}

// SecretValue reports whether a value set under key is registered as a
// secret: key says it holds one (SecretKey) and the value is one the scan
// would register under such a key in a project file (not empty, a
// reference, a boolean, a sample word, a path or ciphertext) and at least
// EnvMinLength bytes. It is the test for inherited environment variables;
// project files register shorter values too. It does not keep v.
func SecretValue(key string, v []byte) bool {
	return SecretKey(key) && len(v) >= EnvMinLength && classify(v, true, false) == registerValue
}

// scanned is one file's scan: its findings, the hosts of its URL values,
// its bytes, which the caller keeps or wipes, and why it could not be
// parsed, if it could not.
type scanned struct {
	findings []Finding
	urls     []URLHost
	content  secret.Value
	unparsed string
}

func scanFile(p, rel string, o Options, allKeys bool) (scanned, error) {
	data, err := os.ReadFile(p) //nolint:gosec // a project file under the session's working directory
	if err != nil {
		return scanned{}, err
	}
	out := scanned{content: secret.Adopt(data)}
	_ = out.content.Expose(func(b []byte) error {
		if DotenvName(path.Base(rel)) {
			out.findings, out.urls, out.unparsed = scanDotenv(b, rel, o, allKeys)
		} else {
			out.findings, out.urls, out.unparsed = scanLines(b, rel, o, allKeys)
		}
		return nil
	})
	return out, nil
}

// scanLines scans a file line by line: `key = value`, `key: value`,
// `"key": "value",` and the like (YAML, JSON, TOML, INI, properties). A
// secret key whose value spans lines (a YAML block scalar, an unterminated
// quote) cannot be replaced confidently, and the file is reported unparsed.
func scanLines(b []byte, rel string, o Options, allKeys bool) ([]Finding, []URLHost, string) {
	var out []Finding
	var urls []URLHost
	n := 0
	var meta sopsBlock
	for ls := 0; ls < len(b); {
		le := len(b)
		next := len(b)
		if i := bytes.IndexByte(b[ls:], '\n'); i >= 0 {
			le, next = ls+i, ls+i+1
		}
		n++
		if meta.skip(b[ls:le]) {
			ls = next
			continue
		}
		fs, u, bad := scanLine(b[ls:le], ls, rel, n, o, allKeys)
		if bad != "" {
			for _, f := range append(out, fs...) {
				f.Value.Wipe()
			}
			return nil, nil, bad
		}
		out = append(out, fs...)
		if u != nil {
			urls = append(urls, *u)
		}
		ls = next
	}
	return out, urls, ""
}

// hostOf returns the host of a URL value, or "".
func hostOf(v []byte) string {
	i := bytes.Index(v, []byte("://"))
	if i <= 0 {
		return ""
	}
	rest := v[i+3:]
	if j := bytes.IndexAny(rest, "/?#"); j >= 0 {
		rest = rest[:j]
	}
	if at := bytes.LastIndexByte(rest, '@'); at >= 0 {
		rest = rest[at+1:]
	}
	host := string(rest)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if !validHost(host) {
		return ""
	}
	return host
}

// validHost accepts a DNS name or an IP address literal.
func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if net.ParseIP(h) != nil {
		return true
	}
	for _, c := range []byte(h) {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '.' && c != '_' {
			return false
		}
	}
	return !strings.HasPrefix(h, ".") && !strings.HasPrefix(h, "-")
}

// scanLine returns the findings of one line starting at offset base in the
// file, the host of its URL value, and why the file cannot be parsed if this
// line shows it cannot. Every value is copied into a new secret.Value; the
// line itself stays in the caller's wiped buffer.
func scanLine(l []byte, base int, rel string, n int, o Options, allKeys bool) ([]Finding, *URLHost, string) {
	trimmed := bytes.TrimSpace(l)
	if len(trimmed) == 0 || trimmed[0] == '#' || trimmed[0] == ';' || bytes.HasPrefix(trimmed, []byte("//")) && !bytes.Contains(trimmed, []byte("_authToken")) {
		return nil, nil, ""
	}
	m := line.FindSubmatchIndex(l)
	if m == nil || (m[3]-m[2] != m[7]-m[6]) {
		return nil, nil, ""
	}
	key := string(l[m[4]:m[5]])
	keySecret := SecretKey(key)
	start, end, quote, ok := valueSpan(l, m[1])
	if !ok {
		if keySecret || allKeys {
			return nil, nil, "the value of " + key + " spans lines"
		}
		return nil, nil, ""
	}
	if start >= end {
		return nil, nil, ""
	}
	v := l[start:end]
	if quote == 0 && (keySecret || allKeys) && blockScalar.Match(v) {
		return nil, nil, "the value of " + key + " is a multi-line block"
	}
	var u *URLHost
	if h := hostOf(v); h != "" {
		u = &URLHost{File: rel, Key: key, Host: h}
	}
	var sc findingSet
	if bytes.Contains(v, []byte("://")) && !allKeys {
		sc.urlPassword(v, base+start, rel, n, key, quote)
		return sc.out, u, ""
	}
	sc.add(rel, n, key, base+start, base+end, quote, v, classify(v, keySecret, allKeys))
	return sc.out, u, ""
}

// sopsBlock follows the metadata block of a sops-encrypted YAML, JSON or
// INI file (`sops:`, `"sops": {`, `[sops]`): key ids, the encrypted data
// keys and the MAC, none of them a secret value.
type sopsBlock struct {
	in    bool
	kind  byte // 'y' YAML, 'j' JSON, 'i' INI
	depth int
}

// skip reports whether line l belongs to the metadata block.
func (s *sopsBlock) skip(l []byte) bool {
	t := bytes.TrimSpace(l)
	if !s.in {
		switch {
		case bytes.Equal(bytes.TrimRight(l, " \t\r"), []byte("sops:")):
			s.in, s.kind = true, 'y'
			return true
		case bytes.HasPrefix(t, []byte(`"sops":`)) && bytes.HasSuffix(bytes.TrimSuffix(t, []byte(",")), []byte("{")):
			s.in, s.kind, s.depth = true, 'j', 1
			return true
		case bytes.Equal(t, []byte("[sops]")):
			s.in, s.kind = true, 'i'
			return true
		}
		return false
	}
	switch s.kind {
	case 'y':
		if len(t) == 0 || l[0] == ' ' || l[0] == '\t' {
			return true
		}
	case 'j':
		s.depth += bytes.Count(t, []byte("{")) + bytes.Count(t, []byte("[")) - bytes.Count(t, []byte("}")) - bytes.Count(t, []byte("]"))
		if s.depth <= 0 {
			s.in = false
		}
		return true
	case 'i':
		if !bytes.HasPrefix(t, []byte("[")) {
			return true
		}
	}
	s.in = false
	return false
}

// blockScalar is a YAML block indicator: the value is on the lines below.
var blockScalar = regexp.MustCompile(`^[|>][-+0-9]*$`)

// verdict is what a value gets.
type verdict int

const (
	skipValue verdict = iota
	// registerValue is registered and replaced by its placeholder.
	registerValue
)

// classify decides a value's fate. A value of a secret key, or of any key
// with allKeys, is registered unless it is empty, a reference or
// placeholder, a boolean, ciphertext, punctuation or one repeated
// character; for a secret key also unless it is a sample word (template
// text such as `your-token`) or a path. Its length does not matter: a short
// or weak value (`postgres`, a PIN) is still the secret the file holds.
func classify(v []byte, keySecret, allKeys bool) verdict {
	if len(v) == 0 || !keySecret && !allKeys || reference(v) || boolean(v) || SopsCiphertext(v) {
		return skipValue
	}
	if len(bytes.Trim(v, string(v[:1]))) == 0 { // one repeated character
		return skipValue
	}
	alnum := false
	for _, c := range v {
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80 {
			alnum = true
			break
		}
	}
	if !alnum {
		return skipValue
	}
	if !allKeys && (sample(v) || pathLike(v)) {
		return skipValue
	}
	return registerValue
}

// sopsValue is a value sops encrypted: ENC[<cipher>,data:<base64>,iv:<base64>,
// tag:<base64>,type:<type>]. Only this exact shape counts.
var sopsValue = regexp.MustCompile(`^ENC\[[A-Z0-9_]+,data:[A-Za-z0-9+/]*={0,2},iv:[A-Za-z0-9+/]+={0,2},tag:[A-Za-z0-9+/]+={0,2},type:(str|int|float|bool|bytes|comment)\]$`)

// SopsCiphertext reports whether v is a value sops encrypted: ciphertext,
// not a secret, so it is neither redacted, overlaid nor moved.
func SopsCiphertext(v []byte) bool {
	return bytes.HasPrefix(v, []byte("ENC[")) && sopsValue.Match(v)
}

// reference reports a value that names another value: an interpolation, a
// scrim reference or placeholder, a template.
func reference(v []byte) bool {
	if bytes.Contains(v, []byte(placeholderOpen)) {
		return true // a placeholder scrim generated, copied into the file
	}
	lower := bytes.ToLower(v)
	defer secret.WipeBytes(lower)
	for _, p := range [][]byte{[]byte("scrim_"), []byte("{{"), []byte("${"), []byte("$("), []byte("<"), []byte("%("),
		[]byte("#{"), []byte("!ref"), []byte("env("), []byte("process.env"), []byte("os.environ")} {
		if bytes.HasPrefix(lower, p) {
			return true
		}
	}
	// $VAR as the whole value.
	if len(v) > 1 && v[0] == '$' {
		for _, c := range v[1:] {
			if c != '_' && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') {
				return false
			}
		}
		return true
	}
	return false
}

var booleans = []string{"true", "false", "yes", "no", "on", "off", "null", "none", "nil", "undefined"}

func boolean(v []byte) bool {
	return len(v) <= 9 && slices.ContainsFunc(booleans, func(b string) bool { return bytes.EqualFold(v, []byte(b)) })
}

func sample(v []byte) bool {
	return slices.ContainsFunc(sampleWords, func(w []byte) bool { return bytes.EqualFold(v, w) })
}

func pathLike(v []byte) bool {
	for _, p := range [][]byte{[]byte("/"), []byte("./"), []byte("~/"), []byte("../")} {
		if bytes.HasPrefix(v, p) {
			return true
		}
	}
	return false
}

// findingSet collects the findings of one value: the value as written and,
// when the application reads it differently (escapes, line endings), the
// form it reads.
type findingSet struct{ out []Finding }

// add records the value at [start, end) of the file, raw as written.
func (fs *findingSet) add(rel string, n int, key string, start, end int, quote byte, raw []byte, v verdict) {
	if v == skipValue {
		return
	}
	f := Finding{File: rel, Line: n, Key: key, Value: secret.New(raw), start: start, end: end, quote: quote}
	fs.out = append(fs.out, f)
	if dec := decode(raw, quote); !bytes.Equal(dec, raw) {
		f.Value, f.decoded = secret.Adopt(dec), true
		fs.out = append(fs.out, f)
	} else {
		secret.WipeBytes(dec)
	}
}

// urlPassword records the password of the URL value v, which starts at
// offset at in the file.
func (fs *findingSet) urlPassword(v []byte, at int, rel string, n int, key string, quote byte) {
	last := bytes.LastIndexByte(v, '@')
	scheme := bytes.Index(v, []byte("://"))
	if last < 0 || scheme < 0 || last < scheme {
		return
	}
	userinfo := v[scheme+3 : last]
	colon := bytes.IndexByte(userinfo, ':')
	if colon < 0 {
		return
	}
	pw := userinfo[colon+1:]
	if len(pw) == 0 {
		return
	}
	ps := at + scheme + 3 + colon + 1
	before := len(fs.out)
	fs.add(rel, n, key+".password", ps, ps+len(pw), quote, pw, classify(pw, true, false))
	for i := before; i < len(fs.out); i++ {
		fs.out[i].inURL = true
	}
}

// decode is the value an application reads: CRLF line endings inside it
// normalised to LF, and in double quotes the escapes decoded.
func decode(raw []byte, quote byte) []byte {
	out := bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	if quote == '"' && bytes.IndexByte(out, '\\') >= 0 {
		dec := unescape(out)
		secret.WipeBytes(out)
		return dec
	}
	return out
}

// unescape decodes the common escapes of a double-quoted value (\n, \r,
// \t, \", \\) into a new buffer.
func unescape(v []byte) []byte {
	out := make([]byte, 0, len(v))
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c != '\\' || i+1 == len(v) {
			out = append(out, c)
			continue
		}
		i++
		switch v[i] {
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case '"', '\\':
			out = append(out, v[i])
		default:
			out = append(out, '\\', v[i])
		}
	}
	return out
}

// valueSpan finds the value after offset i: the text inside matching
// quotes, or up to a trailing comment, comma or end of line. ok is false
// for a quote that does not close on the line.
func valueSpan(l []byte, i int) (start, end int, quote byte, ok bool) {
	for i < len(l) && (l[i] == ' ' || l[i] == '\t') {
		i++
	}
	if i >= len(l) {
		return i, i, 0, true
	}
	if q := l[i]; q == '"' || q == '\'' || q == '`' {
		for j := i + 1; j < len(l); j++ {
			if l[j] == '\\' && q == '"' {
				j++
				continue
			}
			if l[j] == q {
				return i + 1, j, q, true
			}
		}
		return i + 1, i + 1, q, false
	}
	end = len(l)
	if c := bytes.Index(l[i:], []byte(" #")); c >= 0 {
		end = i + c
	}
	for end > i && (l[end-1] == ' ' || l[end-1] == '\t' || l[end-1] == ',' || l[end-1] == '\r') {
		end--
	}
	return i, end, 0, true
}

// sampleWords are template text a file ships before anyone fills it in.
// Weak or default passwords (postgres, root, admin) are real values and are
// deliberately not listed: they are registered like any other.
var sampleWords = func() [][]byte {
	var out [][]byte
	// Template text and null words only. Weak real passwords (`password`, `secret`, `changeme`) are
	// values like any other and are redacted.
	for _, w := range []string{"true", "false", "null", "none", "undefined", "placeholder", "redacted",
		"your-token", "your_token", "your-key", "your_api_key"} {
		out = append(out, []byte(w))
	}
	return out
}()
