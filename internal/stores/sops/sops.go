// SPDX-License-Identifier: AGPL-3.0-only

// Package sops is the SOPS file store adapter: secrets kept in
// SOPS-encrypted files, either every file under one configured root
// directory, addressed as `<instance>://<path under root>[#key-path]`, or a
// configured list of files, each addressed by its name
// (`<instance>://<name>[#key-path]`).
//
// The store declares read, list, watch and glob. With `writable: true` it
// declares write too: a write sets fields in a file, keeping every other
// value, comment and the order, re-encrypts the MAC and replaces the file
// (write.go). Without it a write is refused with stores.ErrUnsupported
// before anything is touched.
//
// Files are YAML, JSON, dotenv or INI documents as sops writes them (a
// binary file is a JSON document with one `data` key). They are decrypted
// with the age identities named by the `age-identity` option, resolved
// through stores.Instance.Resolve on first use, never from sops' ambient
// locations. Decryption is implemented here, compatible with sops 3: the
// data key is opened with filippo.io/age, every encrypted value with
// AES-256-GCM bound to its key path, and the file's MAC (SHA-512 over every
// value, encrypted with the data key) is verified before any value is
// returned, so a file whose values or MAC were changed is refused. The
// getsops library itself is not used: it links every cloud KMS client.
//
// A field is the key path of an encrypted leaf: map keys and list indices
// joined by '/', with '~' and '/' inside a key escaped as "~0" and "~1"
// (RFC 6901). Leaves sops left unencrypted (unencrypted_suffix and the
// other rules) are covered by the MAC but are not fields. Comments are
// neither.
//
// sops metadata is plaintext, so List and ReadMetadata report field names
// and native labels (sops.*) without decrypting anything.
//
// Under a root, every access goes through an os.Root opened on it, as in
// the file source. Watch polls, comparing each file's size, modification
// time and a keyed digest of its bytes; the digest key is random per process
// and the digest never leaves the adapter.
package sops

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"filippo.io/age"

	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/secret"
	"github.com/heliopsy/scrim/internal/stores"
	"github.com/heliopsy/scrim/internal/stores/internal/options"
	"github.com/heliopsy/scrim/internal/stores/storeconfig"
)

// Kind is the adapter kind this package registers.
const Kind = "sops"

const readOnly = "sops source is read-only (set writable: true to write to it)"

// Defaults.
const (
	DefaultMaxSize       = 1 << 20
	DefaultWatchInterval = 10 * time.Second
)

// Native label attributes (sops.<attr>).
const (
	labelRoot         = "root"
	labelPath         = "path"
	labelFormat       = "format"
	labelVersion      = "version"
	labelLastModified = "lastmodified"
	labelMACOnly      = "mac-only-encrypted"
	labelKeyType      = "key-type"
	labelAgeRecipient = "age-recipient"
	labelPGP          = "pgp-fingerprint"
	labelKeyGroups    = "key-groups"
	labelShamir       = "shamir-threshold"
)

func init() {
	stores.Register(Kind, func(_ context.Context, inst stores.Instance) (stores.Adapter, error) {
		cfg, err := ParseOptions(inst.Name, inst.Options)
		if err != nil {
			return nil, err
		}
		return New(inst.Name, cfg, inst.Resolve)
	})
	stores.DeclareMulti(Kind, labelKeyType, labelAgeRecipient, labelPGP)
	storeconfig.RegisterSessionHidden(Kind, SessionHidden)
}

// Config is the SOPS source's configuration.
type Config struct {
	// Root is the absolute directory every reference is resolved under
	// (option `root`). Exactly one of Root and Files is set.
	Root string
	// Files are the files of a store defined by a list (option `files`).
	Files []FileEntry
	// Writable declares write (option `writable`, default false).
	Writable bool
	// Recipients are the age X25519 recipients a writable store encrypts
	// to (option `recipients`, required with writable). A new file is
	// encrypted to exactly these; a file encrypted to anyone else is not
	// written to. They come from scrim's configuration, never from a
	// `.sops.yaml` or a file a session could change.
	Recipients []string
	// Format is the document format (option `format`, default auto).
	Format Format
	// AgeIdentity names the age identities, in age's identity file format,
	// by reference (option `age-identity`, required): `file:/path`,
	// `env:NAME`, `cred:NAME` or a reference into another store.
	AgeIdentity config.SecretRef
	// MaxSize refuses larger files (option `max-size`, default 1 MiB).
	MaxSize int64
	// WatchInterval is the polling interval (option `watch.interval`).
	WatchInterval time.Duration
	// SessionFiles is what `scrim run` sessions see of the store's files
	// (option `session-files`, default encrypted; see [SessionHidden]).
	SessionFiles string
}

// ParseOptions decodes and validates instance options strictly.
func ParseOptions(store string, raw map[string]any) (Config, error) {
	d := options.New(store, raw)
	cfg := Config{
		Root:          d.String("root", ""),
		Writable:      d.Bool("writable", false),
		Recipients:    d.Strings("recipients"),
		Format:        Format(d.String("format", string(FormatAuto))),
		AgeIdentity:   d.SecretRef("age-identity"),
		MaxSize:       d.Size("max-size", DefaultMaxSize),
		WatchInterval: d.Duration("watch.interval", DefaultWatchInterval),
		SessionFiles:  d.String("session-files", SessionFilesEncrypted),
	}
	if cfg.SessionFiles != SessionFilesEncrypted && cfg.SessionFiles != SessionFilesHidden {
		d.Errorf("option session-files must be encrypted or hidden")
	}
	files, hasFiles := d.Raw("files")
	switch {
	case cfg.Root != "" && hasFiles:
		d.Errorf("options root and files exclude each other")
	case hasFiles:
		cfg.Files = parseFiles(d, files)
	case cfg.Root == "":
		d.Errorf("option root or files is required")
	case !filepath.IsAbs(cfg.Root):
		d.Errorf("option root must be an absolute path")
	}
	switch cfg.Format {
	case FormatAuto, FormatYAML, FormatJSON, FormatDotenv, FormatINI:
	default:
		d.Errorf("option format must be auto, yaml, json, dotenv or ini")
	}
	if cfg.AgeIdentity == "" {
		d.Errorf("option age-identity is required (a reference such as file:/path or env:NAME)")
	}
	if err := checkRecipients(cfg.Writable, cfg.Recipients); err != nil {
		d.Errorf("%s", err)
	}
	for i, r := range cfg.Recipients {
		if x, err := age.ParseX25519Recipient(r); err == nil {
			cfg.Recipients[i] = x.String()
		}
	}
	if cfg.MaxSize <= 0 {
		d.Errorf("option max-size must be positive")
	}
	if cfg.WatchInterval <= 0 {
		d.Errorf("option watch.interval must be positive")
	}
	return cfg, d.Finish()
}

// parseFiles reads the `files` option: a list whose items are a path or a
// map with `path` and an optional `name`, or a comma-separated string of
// paths (an environment variable). A path is absolute or starts with `~/`.
// A file's name is its base name unless the item names it; names must be
// unique.
func parseFiles(d *options.Decoder, raw any) []FileEntry {
	var items []any
	switch x := raw.(type) {
	case string:
		for p := range strings.SplitSeq(x, ",") {
			if p = strings.TrimSpace(p); p != "" {
				items = append(items, p)
			}
		}
	case []string:
		for _, p := range x {
			items = append(items, p)
		}
	case []any:
		items = x
	default:
		d.Errorf("option files must be a list of paths")
		return nil
	}
	if len(items) == 0 {
		d.Errorf("option files must name at least one file")
		return nil
	}
	var out []FileEntry
	seen := map[string]string{}
	for i, it := range items {
		var e FileEntry
		switch x := it.(type) {
		case string:
			e.Path = x
		case map[string]any:
			for k := range x {
				if k != "path" && k != "name" {
					d.Errorf("option files item %d: unknown key %s (path or name)", i, k)
				}
			}
			e.Path, _ = x["path"].(string)
			e.Name, _ = x["name"].(string)
		default:
			d.Errorf("option files item %d must be a path or a map with path and name", i)
			continue
		}
		p, err := config.ExpandHome(e.Path)
		switch {
		case e.Path == "":
			d.Errorf("option files item %d has no path", i)
			continue
		case err != nil:
			d.Errorf("option files item %d: the home directory is not known", i)
			continue
		case !filepath.IsAbs(p):
			d.Errorf("option files item %d must be an absolute path or start with ~/", i)
			continue
		}
		e.Path = filepath.Clean(p)
		if e.Name == "" {
			e.Name = filepath.Base(e.Path)
		}
		if c, ok := clean(e.Name); !ok || c == "." || strings.Contains(e.Name, "*") {
			d.Errorf("option files item %d: name %q must be a relative reference path without .., * or empty segments", i, e.Name)
			continue
		}
		if prev, dup := seen[e.Name]; dup {
			d.Errorf("option files: %s and %s are both named %s; give one a name (- {path: ..., name: ...})", prev, e.Path, e.Name)
			continue
		}
		seen[e.Name] = e.Path
		out = append(out, e)
	}
	return out
}

// checkRecipients requires the recipients a writable store encrypts to, as
// age X25519 recipients.
func checkRecipients(writable bool, recipients []string) error {
	if writable && len(recipients) == 0 {
		return errors.New("option recipients is required with writable: true: the age recipients scrim encrypts the store's files to")
	}
	for i, r := range recipients {
		if _, err := age.ParseX25519Recipient(strings.TrimSpace(r)); err != nil {
			return fmt.Errorf("option recipients item %d is not an age X25519 recipient (age1...)", i)
		}
	}
	return nil
}

// Resolver resolves the age identity reference (stores.Instance.Resolve).
type Resolver func(ctx context.Context, ref config.SecretRef) (secret.Value, error)

// Adapter is the SOPS source.
type Adapter struct {
	name    string
	cfg     Config
	b       backend
	key     []byte // digest key for change detection, never exposed
	resolve Resolver

	// writeMu serialises scrim's own writes, so two writes to one file
	// never read the same version.
	writeMu sync.Mutex
	// beforeReplace, set by tests, runs between building a write and
	// checking the file did not change meanwhile.
	beforeReplace func()

	idMu sync.Mutex
	ids  []age.Identity
	// keys are the AGE-SECRET-KEY lines of the identity, kept to report
	// as credentials (stores.CredentialHolder) and wiped on Close.
	keys []secret.Value

	closeOnce sync.Once
	mu        sync.RWMutex
	closed    bool
}

// New opens the root, or checks the listed files' directories, and returns
// a SOPS source. A missing or unreadable root or directory fails here, at
// start-up; a listed file may be missing until it is written. The age
// identity is resolved on first use.
func New(name string, cfg Config, resolve Resolver) (*Adapter, error) {
	if cfg.Format == "" {
		cfg.Format = FormatAuto
	}
	if cfg.MaxSize <= 0 {
		cfg.MaxSize = DefaultMaxSize
	}
	if cfg.WatchInterval <= 0 {
		cfg.WatchInterval = DefaultWatchInterval
	}
	if err := checkRecipients(cfg.Writable, cfg.Recipients); err != nil {
		return nil, fmt.Errorf("store %s: %w", name, err)
	}
	var b backend
	if len(cfg.Files) > 0 {
		if cfg.Root != "" {
			return nil, fmt.Errorf("store %s: options root and files exclude each other", name)
		}
		fb := newFilesBackend(cfg.Files)
		if err := fb.health(); err != nil {
			return nil, fmt.Errorf("store %s: %w", name, err)
		}
		b = fb
	} else {
		if !filepath.IsAbs(cfg.Root) {
			return nil, fmt.Errorf("store %s: option root must be an absolute path", name)
		}
		root, err := os.OpenRoot(cfg.Root)
		if err != nil {
			return nil, fmt.Errorf("store %s: open root: %w", name, err)
		}
		b = &rootBackend{dir: cfg.Root, root: root}
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		_ = b.close()
		return nil, err
	}
	return &Adapter{name: name, cfg: cfg, b: b, key: key, resolve: resolve}, nil
}

// Name implements stores.Adapter.
func (a *Adapter) Name() string { return a.name }

// Capabilities implements stores.Adapter: read, list, watch and glob, and
// write when the instance is writable.
func (a *Adapter) Capabilities() stores.Capabilities {
	c := stores.CapRead | stores.CapList | stores.CapWatch | stores.CapGlob
	if a.cfg.Writable {
		c |= stores.CapWrite
	}
	return c
}

func (a *Adapter) err(op stores.Op, ref stores.Ref, kind error, detail string, cause error) error {
	e := stores.NewError(a.name, op, ref, kind, cause)
	e.Detail = detail
	return e
}

func (a *Adapter) isClosed() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.closed
}

// identities resolves and parses the age identity once. The resolved bytes
// are wiped once parsed; the secret key lines are kept as credentials.
func (a *Adapter) identities(ctx context.Context, op stores.Op, ref stores.Ref) ([]age.Identity, error) {
	a.idMu.Lock()
	defer a.idMu.Unlock()
	if a.ids != nil {
		return a.ids, nil
	}
	if a.resolve == nil {
		return nil, a.err(op, ref, stores.ErrLocked, "age identity not configured", nil)
	}
	v, err := a.resolve(ctx, a.cfg.AgeIdentity)
	if err != nil {
		// The resolver names the reference, never its value.
		return nil, a.err(op, ref, stores.ErrLocked, "age identity could not be resolved", err)
	}
	defer v.Wipe()
	var ids []age.Identity
	var keys []secret.Value
	perr := v.Expose(func(b []byte) error {
		var err error
		// age's own parser keeps the keys it parses in its identity
		// values, which scrim cannot wipe; this is the one copy kept.
		ids, err = age.ParseIdentities(bytes.NewReader(b))
		if err != nil {
			return err
		}
		for line := range bytes.SplitSeq(b, []byte("\n")) {
			line = bytes.TrimSpace(line)
			if bytes.HasPrefix(line, []byte("AGE-SECRET-KEY-")) {
				keys = append(keys, secret.New(line))
			}
		}
		return nil
	})
	if perr != nil || len(ids) == 0 {
		// age's parse error is not passed on: it may quote the key.
		return nil, a.err(op, ref, stores.ErrLocked, "age identity does not parse as an age identity file", nil)
	}
	a.ids, a.keys = ids, keys
	return ids, nil
}

// Credentials implements stores.CredentialHolder: copies of the age secret
// keys, once resolved, so scrim redacts them.
func (a *Adapter) Credentials() []secret.Value {
	a.idMu.Lock()
	defer a.idMu.Unlock()
	out := make([]secret.Value, 0, len(a.keys))
	for _, k := range a.keys {
		_ = k.Expose(func(b []byte) error {
			out = append(out, secret.New(b))
			return nil
		})
	}
	return out
}

// clean validates a reference path and returns it in os.Root form.
func clean(p string) (string, bool) {
	if p == "" {
		return ".", true
	}
	if strings.HasPrefix(p, "/") || strings.ContainsRune(p, 0) || strings.Contains(p, `\`) {
		return "", false
	}
	for seg := range strings.SplitSeq(p, "/") {
		if seg == ".." || seg == "" {
			return "", false
		}
	}
	return p, true
}

// classify maps a filesystem error to a store error kind.
func (a *Adapter) classify(op stores.Op, ref stores.Ref, err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return a.err(op, ref, stores.ErrNotFound, "", nil)
	case errors.Is(err, fs.ErrPermission):
		return a.err(op, ref, stores.ErrPermission, "", err)
	case strings.Contains(err.Error(), "escapes from parent"), strings.Contains(err.Error(), "not a directory"):
		return a.err(op, ref, stores.ErrPermission, "path leaves the store root", nil)
	}
	return a.err(op, ref, stores.ErrUnavailable, "", err)
}

// classifyDoc maps a parse, metadata or decryption error to a store error.
// None of these errors carries a value: parse errors name a line or offset,
// decryption errors a field (a key path) at most.
func (a *Adapter) classifyDoc(op stores.Op, ref stores.Ref, err error) error {
	var unsup errUnsupported
	switch {
	case errors.As(err, &unsup):
		return a.err(op, ref, stores.ErrUnsupported, err.Error(), nil)
	case errors.Is(err, errNoKey):
		return a.err(op, ref, stores.ErrPermission, errNoKey.Error(), nil)
	case errors.Is(err, errIntegrity):
		return a.err(op, ref, stores.ErrPermission, err.Error()+"; the file was modified or the MAC does not match, refused", nil)
	}
	return a.err(op, ref, stores.ErrInvalidRef, err.Error(), nil)
}

// format is the format of the file p names, detected from its file name
// (not its reference name) under auto.
func (a *Adapter) format(p string) Format {
	if a.cfg.Format == FormatAuto {
		return detect(filepath.ToSlash(a.b.abs(p)))
	}
	return a.cfg.Format
}

// baseLabels are the labels every file gets: sops.root (under a root),
// sops.path (the absolute path) and sops.format.
func (a *Adapter) baseLabels(p string) map[string]string {
	l := map[string]string{}
	stores.SetNative(l, Kind, labelRoot, a.cfg.Root)
	stores.SetNative(l, Kind, labelPath, a.b.abs(p))
	stores.SetNative(l, Kind, labelFormat, string(a.format(p)))
	return l
}

// labels adds what the file's sops metadata says: version, lastmodified,
// key types, age recipients, PGP fingerprints, key groups and the
// encryption rule. All of it is plaintext metadata.
func (a *Adapter) labels(p string, md *metadata) map[string]string {
	l := a.baseLabels(p)
	stores.SetNative(l, Kind, labelVersion, md.version)
	stores.SetNative(l, Kind, labelLastModified, md.lastModRaw)
	if md.macOnly {
		stores.SetNative(l, Kind, labelMACOnly, "true")
	}
	stores.SetNative(l, Kind, labelKeyType, md.keyTypes...)
	recips := make([]string, 0, len(md.age))
	for _, k := range md.age {
		recips = append(recips, k.recipient)
	}
	stores.SetNative(l, Kind, labelAgeRecipient, recips...)
	stores.SetNative(l, Kind, labelPGP, md.pgp...)
	if md.groups > 1 {
		stores.SetNative(l, Kind, labelKeyGroups, fmt.Sprint(md.groups))
		if md.shamir > 0 {
			stores.SetNative(l, Kind, labelShamir, fmt.Sprint(md.shamir))
		}
	}
	stores.SetNative(l, Kind, "unencrypted-suffix", md.unencSuffix)
	stores.SetNative(l, Kind, "encrypted-suffix", md.encSuffix)
	stores.SetNative(l, Kind, "unencrypted-regex", md.unencRegex)
	stores.SetNative(l, Kind, "encrypted-regex", md.encRegex)
	return l
}

func version(fi fs.FileInfo) string {
	return fmt.Sprintf("%d-%d", fi.ModTime().UnixNano(), fi.Size())
}

// readFile opens the file p names and reads it whole. The caller wipes the
// returned buffer (a SOPS file can hold unencrypted leaves).
func (a *Adapter) readFile(op stores.Op, ref stores.Ref, p string) ([]byte, fs.FileInfo, error) {
	f, err := a.b.open(p)
	if err != nil {
		return nil, nil, a.classify(op, ref, err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, a.classify(op, ref, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, nil, a.err(op, ref, stores.ErrNotFound, "not a regular file", nil)
	}
	tooBig := a.err(op, ref, stores.ErrPermission, "file larger than max-size", nil)
	if fi.Size() > a.cfg.MaxSize {
		return nil, nil, tooBig
	}
	buf := make([]byte, 0, fi.Size()+1)
	for {
		if len(buf) == cap(buf) {
			if int64(len(buf)) > a.cfg.MaxSize {
				secret.WipeBytes(buf)
				return nil, nil, tooBig
			}
			nb := make([]byte, len(buf), 2*cap(buf)+512)
			copy(nb, buf)
			secret.WipeBytes(buf)
			buf = nb
		}
		n, err := f.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			secret.WipeBytes(buf)
			return nil, nil, a.classify(op, ref, err)
		}
	}
	if int64(len(buf)) > a.cfg.MaxSize {
		secret.WipeBytes(buf)
		return nil, nil, tooBig
	}
	return buf, fi, nil
}

// load reads and parses the file a reference names, without decrypting.
func (a *Adapter) load(op stores.Op, ref stores.Ref) (string, *node, *metadata, fs.FileInfo, error) {
	if a.isClosed() {
		return "", nil, nil, nil, a.err(op, ref, stores.ErrUnavailable, "closed", nil)
	}
	if ref.Selectors != "" {
		return "", nil, nil, nil, a.err(op, ref, stores.ErrInvalidRef, "the sops source has no version selectors", nil)
	}
	p, err := a.filePath(op, ref)
	if err != nil {
		return "", nil, nil, nil, err
	}
	buf, fi, err := a.readFile(op, ref, p)
	if err != nil {
		return "", nil, nil, nil, err
	}
	data, meta, err := parseDoc(a.format(p), buf)
	secret.WipeBytes(buf)
	if err != nil {
		return "", nil, nil, nil, a.classifyDoc(op, ref, err)
	}
	md, err := parseMetadata(meta)
	if err != nil {
		return "", nil, nil, nil, a.classifyDoc(op, ref, err)
	}
	return p, data, &md, fi, nil
}

// Read implements stores.Adapter: it decrypts the file, verifies its MAC
// and returns its fields, or only ref.Field.
func (a *Adapter) Read(ctx context.Context, ref stores.Ref) (stores.Secret, error) {
	p, data, md, fi, err := a.load(stores.OpRead, ref)
	if err != nil {
		return stores.Secret{}, err
	}
	ids, err := a.identities(ctx, stores.OpRead, ref)
	if err != nil {
		return stores.Secret{}, err
	}
	key, err := dataKey(md, ids)
	if err != nil {
		return stores.Secret{}, a.classifyDoc(stores.OpRead, ref, err)
	}
	fields, err := decrypt(data, md, key, ref.Field)
	secret.WipeBytes(key)
	if err != nil {
		return stores.Secret{}, a.classifyDoc(stores.OpRead, ref, err)
	}
	if ref.Field != "" {
		if _, ok := fields[ref.Field]; !ok {
			for _, v := range fields {
				v.Wipe()
			}
			return stores.Secret{}, a.err(stores.OpRead, ref, stores.ErrNotFound, "no such field", nil)
		}
	}
	names := make([]string, 0, len(fields))
	for k := range fields {
		names = append(names, k)
	}
	slices.Sort(names)
	return stores.Secret{
		Meta: stores.Metadata{
			Ref:       ref.Secret(),
			Fields:    names,
			Version:   version(fi),
			UpdatedAt: fi.ModTime().UTC(),
			Labels:    a.labels(p, md),
		},
		Fields: fields,
	}, nil
}

// ReadMetadata implements stores.MetadataReader: field names and labels
// from the plaintext sops metadata and keys, nothing decrypted.
func (a *Adapter) ReadMetadata(_ context.Context, ref stores.Ref) (stores.Metadata, error) {
	p, data, md, fi, err := a.load(stores.OpRead, ref.Secret())
	if err != nil {
		return stores.Metadata{}, err
	}
	names := fieldNames(data, md)
	slices.Sort(names)
	return stores.Metadata{
		Ref:       ref.Secret(),
		Fields:    names,
		Version:   version(fi),
		UpdatedAt: fi.ModTime().UTC(),
		Labels:    a.labels(p, md),
	}, nil
}

// filePath validates a reference's path: relative to the root without ..
// segments, or the name of a listed file (an unknown name is not found).
func (a *Adapter) filePath(op stores.Op, ref stores.Ref) (string, error) {
	if len(a.cfg.Files) > 0 {
		if !a.b.valid(ref.Path) {
			return "", a.err(op, ref, stores.ErrNotFound, "not one of the store's files", nil)
		}
		return ref.Path, nil
	}
	p, ok := clean(ref.Path)
	if !ok || p == "." {
		return "", a.err(op, ref, stores.ErrInvalidRef, "path must be relative to the store root without .. segments", nil)
	}
	return p, nil
}

type entry struct {
	path string
	fi   fs.FileInfo
}

// skipName is sops' own configuration file, which commonly sits next to
// the files it describes and is not encrypted.
func skipName(p string) bool {
	base := p[strings.LastIndexByte(p, '/')+1:]
	return base == ".sops.yaml" || base == ".sops.yml"
}

// scope is what a List or Watch prefix covers: everything walked from dir
// whose path starts with glob (empty: everything).
type scope struct{ dir, glob string }

func (s scope) match(p string) bool { return strings.HasPrefix(p, s.glob) }

// prefixPath turns a List or Watch prefix into a scope, as the file source
// does: `dir` and `dir/*` cover the folder, a trailing `*` after part of a
// name is a glob over paths under the root.
func (a *Adapter) prefixPath(op stores.Op, prefix stores.Ref) (scope, error) {
	if a.isClosed() {
		return scope{}, a.err(op, prefix, stores.ErrUnavailable, "closed", nil)
	}
	bad := a.err(op, prefix, stores.ErrInvalidRef, "path must be relative to the store root without .. segments", nil)
	p := prefix.Path
	if text, ok := strings.CutSuffix(p, "*"); ok && text != "" && !strings.HasSuffix(text, "/") {
		dir := "."
		if i := strings.LastIndexByte(text, '/'); i >= 0 {
			dir = text[:i]
		}
		d, ok := clean(dir)
		if !ok || strings.Contains(text, "*") {
			return scope{}, bad
		}
		if _, ok := clean(text); !ok {
			return scope{}, bad
		}
		return scope{dir: d, glob: text}, nil
	}
	d, ok := clean(strings.TrimSuffix(strings.TrimSuffix(p, "*"), "/"))
	if !ok {
		return scope{}, bad
	}
	return scope{dir: d}, nil
}

// List implements stores.Adapter. It reads each file's plaintext metadata
// for labels and field names; files that parse but carry no sops metadata
// are not SOPS files and are left out, while files that do not parse are
// listed with the base labels so reading them reports the error.
func (a *Adapter) List(_ context.Context, prefix stores.Ref) ([]stores.Metadata, error) {
	sc, err := a.prefixPath(stores.OpList, prefix)
	if err != nil {
		return nil, err
	}
	entries, err := a.b.entries(sc)
	if err != nil {
		return nil, a.classify(stores.OpList, prefix, err)
	}
	out := make([]stores.Metadata, 0, len(entries))
	for _, e := range entries {
		if !sc.match(e.path) {
			continue
		}
		ref := stores.Ref{Scheme: prefix.Scheme, Path: e.path}
		m := stores.Metadata{Ref: ref, Version: version(e.fi), UpdatedAt: e.fi.ModTime().UTC(), Labels: a.baseLabels(e.path)}
		if buf, _, err := a.readFile(stores.OpList, ref, e.path); err == nil {
			data, meta, perr := parseDoc(a.format(e.path), buf)
			secret.WipeBytes(buf)
			if errors.Is(perr, errNoMetadata) {
				continue
			}
			if perr == nil {
				if md, err := parseMetadata(meta); err == nil {
					m.Labels = a.labels(e.path, &md)
					m.Fields = fieldNames(data, &md)
					slices.Sort(m.Fields)
				}
			}
		}
		out = append(out, m)
	}
	return out, nil
}

type state struct {
	version string
	digest  [sha256.Size]byte
}

func (a *Adapter) snapshot(sc scope) (map[string]state, error) {
	entries, err := a.b.entries(sc)
	if err != nil {
		return nil, err
	}
	out := make(map[string]state, len(entries))
	for _, e := range entries {
		if !sc.match(e.path) {
			continue
		}
		st := state{version: version(e.fi)}
		if buf, _, err := a.readFile(stores.OpWatch, stores.Ref{}, e.path); err == nil {
			m := hmac.New(sha256.New, a.key)
			m.Write(buf)
			copy(st.digest[:], m.Sum(nil))
			secret.WipeBytes(buf)
		}
		out[e.path] = st
	}
	return out, nil
}

func jitter(d time.Duration) time.Duration {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(d/5)+1))
	if err != nil {
		return d
	}
	return d - d/10 + time.Duration(n.Int64())
}

// Watch implements stores.Adapter by polling, as the file source does. The
// baseline is taken before Watch returns; a failed poll reports nothing
// and keeps the previous baseline.
func (a *Adapter) Watch(ctx context.Context, prefix stores.Ref) (<-chan stores.Change, error) {
	sc, err := a.prefixPath(stores.OpWatch, prefix)
	if err != nil {
		return nil, err
	}
	prev, err := a.snapshot(sc)
	if err != nil {
		return nil, a.classify(stores.OpWatch, prefix, err)
	}
	ch := make(chan stores.Change, 64)
	go func() {
		defer close(ch)
		timer := time.NewTimer(jitter(a.cfg.WatchInterval))
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}
			if a.isClosed() {
				return
			}
			cur, err := a.snapshot(sc)
			if err == nil {
				for _, c := range diff(prefix.Scheme, prev, cur) {
					select {
					case ch <- c:
					case <-ctx.Done():
						return
					}
				}
				prev = cur
			}
			timer.Reset(jitter(a.cfg.WatchInterval))
		}
	}()
	return ch, nil
}

func diff(scheme string, prev, cur map[string]state) []stores.Change {
	var out []stores.Change
	for p, s := range cur {
		if old, ok := prev[p]; !ok || old != s {
			out = append(out, stores.Change{Ref: stores.Ref{Scheme: scheme, Path: p}, Kind: stores.Changed})
		}
	}
	for p := range prev {
		if _, ok := cur[p]; !ok {
			out = append(out, stores.Change{Ref: stores.Ref{Scheme: scheme, Path: p}, Kind: stores.Deleted})
		}
	}
	slices.SortFunc(out, func(x, y stores.Change) int { return strings.Compare(x.Ref.Path, y.Ref.Path) })
	return out
}

// Health implements stores.Adapter: the root must still be a readable
// directory (the listed files' directories must exist) and the age
// identity must resolve and parse.
func (a *Adapter) Health(ctx context.Context) error {
	if a.isClosed() {
		return a.err(stores.OpHealth, stores.Ref{}, stores.ErrUnavailable, "closed", nil)
	}
	if err := a.b.health(); err != nil {
		return a.err(stores.OpHealth, stores.Ref{}, stores.ErrUnavailable, "store files not reachable", err)
	}
	_, err := a.identities(ctx, stores.OpHealth, stores.Ref{})
	return err
}

// Close implements stores.Adapter. Watches end on their next poll. The age
// secret keys are wiped and the parsed identities dropped.
func (a *Adapter) Close() error {
	var err error
	a.closeOnce.Do(func() {
		a.mu.Lock()
		a.closed = true
		a.mu.Unlock()
		a.idMu.Lock()
		for _, k := range a.keys {
			k.Wipe()
		}
		a.keys, a.ids = nil, nil
		a.idMu.Unlock()
		err = a.b.close()
	})
	return err
}

var (
	_ stores.Adapter          = (*Adapter)(nil)
	_ stores.MetadataReader   = (*Adapter)(nil)
	_ stores.CredentialHolder = (*Adapter)(nil)
)
