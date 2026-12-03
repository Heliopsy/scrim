// SPDX-License-Identifier: AGPL-3.0-only

package sops

// Writing. A write sets one or more fields of one file and keeps the rest
// of it: every other value, the comments, the order and the recipients.
//
// Only the store's configured recipients may read what scrim writes. The
// files and the `.sops.yaml` next to them may be writable by a session
// scrim keeps secrets from, which could otherwise add a recipient of its
// own, or plant a file whose data key it knows, before scrim writes a
// secret into it. So:
//
//   - an existing file encrypted to any key that is not one of the store's
//     recipients is refused;
//   - every write encrypts the whole file under a new data key, so a data
//     key someone else made never protects a value scrim writes;
//   - a new file is encrypted to exactly the store's recipients, and a
//     `.sops.yaml` rule that names any other key is refused.
//
// An existing file is decrypted first: sops keeps one data key per file,
// encrypted to each recipient, and the MAC covers every value. The file's
// MAC is verified before anything changes (a file someone tampered with is
// refused, not re-signed). Every encrypted value and comment is then
// encrypted again under a fresh data key, with the same additional data,
// as `sops edit` re-encrypts every value; the new values are added, the
// MAC is computed again and the new data key is encrypted to the file's
// recipients.
//
// A new file gets a fresh data key, encrypted to the store's recipients,
// and the encryption rule of the `.sops.yaml` creation rule sops would
// apply to it (creation.go), or sops' default rule when there is none.
// scrim's own age key must be one of the recipients, or scrim could not
// read the file back.
//
// The new file is decrypted again and checked before it replaces the old
// one. Just before the replacement the file is read again: if it changed
// since it was read (a person saved it), the write starts over on the new
// content, so their change is kept and the field is set on top of it.

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"
	"go.yaml.in/yaml/v4"

	"github.com/heliopsy/scrim/internal/secret"
	"github.com/heliopsy/scrim/internal/stores"
)

// writeAttempts bounds how often a write starts over because the file
// changed under it.
const writeAttempts = 3

// errRaced: the file changed between reading and replacing it.
var errRaced = errors.New("the file changed while scrim was writing it")

// errRecipients: the file or its creation rule names a key that is not one
// of the store's recipients.
type errRecipients struct{ what string }

func (e errRecipients) Error() string { return e.what }

// errField: a field cannot be written to this file.
type errField struct{ what string }

func (e errField) Error() string { return e.what }

// Write implements stores.Adapter. It sets fields in the file ref names,
// creating the file when it does not exist, and keeps every other value.
// With opts.CreateOnly it fails with stores.ErrConflict when any of the
// fields already exists. Values are encrypted as strings. Labels are not
// stored: a SOPS file has no place for them.
func (a *Adapter) Write(ctx context.Context, ref stores.Ref, fields map[string]secret.Value, opts stores.WriteOptions) (stores.Metadata, error) {
	ref = ref.Secret()
	if !a.cfg.Writable {
		return stores.Metadata{}, a.err(stores.OpWrite, ref, stores.ErrUnsupported, readOnly, nil)
	}
	if a.isClosed() {
		return stores.Metadata{}, a.err(stores.OpWrite, ref, stores.ErrUnavailable, "closed", nil)
	}
	if ref.Selectors != "" {
		return stores.Metadata{}, a.err(stores.OpWrite, ref, stores.ErrInvalidRef, "a write takes no selector", nil)
	}
	if len(fields) == 0 {
		return stores.Metadata{}, a.err(stores.OpWrite, ref, stores.ErrInvalidRef, "nothing to write", nil)
	}
	p, err := a.filePath(stores.OpWrite, ref)
	if err != nil {
		if errors.Is(err, stores.ErrNotFound) {
			return stores.Metadata{}, a.err(stores.OpWrite, ref, stores.ErrPermission, "not one of the store's files; add it to files", nil)
		}
		return stores.Metadata{}, err
	}
	f := a.format(p)
	names := slices.Sorted(func(yield func(string) bool) {
		for k := range fields {
			if !yield(k) {
				return
			}
		}
	})
	segs := make(map[string][]string, len(fields))
	for _, n := range names {
		s, err := fieldSegments(f, n)
		if err != nil {
			return stores.Metadata{}, a.err(stores.OpWrite, ref.WithField(n), stores.ErrInvalidRef, err.Error(), nil)
		}
		if fields[n].Len() == 0 {
			return stores.Metadata{}, a.err(stores.OpWrite, ref.WithField(n), stores.ErrInvalidRef, "an empty value is not a secret sops encrypts", nil)
		}
		segs[n] = s
	}
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	for range writeAttempts {
		m, err := a.writeOnce(ctx, ref, p, f, names, segs, fields, opts)
		if !errors.Is(err, errRaced) {
			return m, err
		}
	}
	return stores.Metadata{}, a.err(stores.OpWrite, ref, stores.ErrConflict, "the file kept changing while scrim wrote it; try again", nil)
}

// fieldSegments splits a field name into its unescaped key path and checks
// the format can hold it.
func fieldSegments(f Format, field string) ([]string, error) {
	var segs []string
	for s := range strings.SplitSeq(field, "/") {
		if s == "" {
			return nil, errors.New("a field has an empty segment")
		}
		segs = append(segs, strings.NewReplacer("~1", "/", "~0", "~").Replace(s))
	}
	switch f {
	case FormatDotenv:
		k := segs[0]
		switch {
		case len(segs) != 1:
			return nil, errors.New("a dotenv field is one key, without /")
		case strings.ContainsAny(k, "=\n\r") || k[0] == '#':
			return nil, errors.New("a dotenv key cannot contain = or a line break or start with #")
		case strings.HasPrefix(k, metadataKey+"_"):
			return nil, errors.New("dotenv keys starting with sops_ are sops' metadata")
		}
	case FormatINI:
		if len(segs) != 2 {
			return nil, errors.New("an INI field is section/key (DEFAULT/key before the first section)")
		}
		sec, k := segs[0], segs[1]
		switch {
		case sec == metadataKey:
			return nil, errors.New("the INI section sops is sops' metadata")
		case strings.ContainsAny(sec, "[]\n\r") || strings.TrimSpace(sec) != sec:
			return nil, errors.New("an INI section name cannot contain brackets, line breaks or surrounding spaces")
		case strings.ContainsAny(k, "=:#;[]\n\r") || strings.TrimSpace(k) != k:
			return nil, errors.New("an INI key cannot contain = : # ; brackets, line breaks or surrounding spaces")
		}
	default:
		if segs[0] == metadataKey {
			return nil, errors.New("the top-level key sops is sops' metadata")
		}
	}
	return segs, nil
}

// writeOnce is one read, change and replace of the file.
func (a *Adapter) writeOnce(ctx context.Context, ref stores.Ref, p string, f Format, names []string,
	segs map[string][]string, fields map[string]secret.Value, opts stores.WriteOptions) (stores.Metadata, error) {
	op := stores.OpWrite
	buf, fi, err := a.readFile(op, ref, p)
	exists := err == nil
	if err != nil && !errors.Is(err, stores.ErrNotFound) {
		return stores.Metadata{}, err
	}
	defer secret.WipeBytes(buf)
	ids, err := a.identities(ctx, op, ref)
	if err != nil {
		return stores.Metadata{}, err
	}
	var (
		ed  editor
		md  metadata
		key []byte
	)
	defer func() { secret.WipeBytes(key) }()
	if exists {
		data, meta, err := parseDoc(f, buf)
		if errors.Is(err, errNoMetadata) {
			return stores.Metadata{}, a.err(op, ref, stores.ErrPermission, "the file is not a SOPS file; scrim does not overwrite it", nil)
		}
		if err != nil {
			return stores.Metadata{}, a.classifyDoc(op, ref, err)
		}
		if md, err = parseMetadata(meta); err != nil {
			return stores.Metadata{}, a.classifyDoc(op, ref, err)
		}
		if err := a.onlyRecipients(&md); err != nil {
			return stores.Metadata{}, a.classifyNew(ref, err)
		}
		if key, err = dataKey(&md, ids); err != nil {
			return stores.Metadata{}, a.classifyDoc(op, ref, err)
		}
		// The file must authenticate before it is changed and signed again.
		sum, err := digest(data, &md, key, nil)
		if err == nil {
			err = verifyMAC(&md, key, sum)
		}
		if err != nil {
			return stores.Metadata{}, a.classifyDoc(op, ref, err)
		}
		if opts.CreateOnly {
			have := fieldNames(data, &md)
			for _, n := range names {
				if slices.Contains(have, n) {
					return stores.Metadata{}, a.err(op, ref.WithField(n), stores.ErrConflict, "the field exists", nil)
				}
			}
		}
		// A new data key for the whole file.
		fresh, rekeyed, newMD, err := a.rekey(f, buf, data, &md, key)
		if err != nil {
			return stores.Metadata{}, a.classifyDoc(op, ref, err)
		}
		defer secret.WipeBytes(rekeyed)
		secret.WipeBytes(key)
		key, md = fresh, newMD
		if data, meta, err = parseDoc(f, rekeyed); err != nil {
			return stores.Metadata{}, a.classifyDoc(op, ref, err)
		}
		if ed, err = openEditor(f, rekeyed, data, meta); err != nil {
			return stores.Metadata{}, a.classifyDoc(op, ref, err)
		}
		ed.replaceMeta(md.node)
	} else {
		if a.cfg.Format == FormatAuto {
			if _, known := detectKnown(filepath.ToSlash(a.b.abs(p))); !known && (len(names) != 1 || names[0] != "data") {
				return stores.Metadata{}, a.err(op, ref, stores.ErrInvalidRef,
					"sops reads a file without a .yaml, .json, .env or .ini name as binary, which holds the one field data; name the file by its format", nil)
			}
		}
		var meta *node
		key, meta, err = a.newFile(p, ids)
		if err != nil {
			return stores.Metadata{}, a.classifyNew(ref, err)
		}
		if md, err = parseMetadata(meta); err != nil {
			return stores.Metadata{}, a.classifyDoc(op, ref, err)
		}
		ed = newEditor(f, meta)
	}

	lastMod := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	for _, n := range names {
		path, assign, err := ed.prepare(segs[n])
		if err != nil {
			return stores.Metadata{}, a.err(op, ref.WithField(n), stores.ErrInvalidRef, err.Error(), nil)
		}
		if !md.encrypted(path) {
			return stores.Metadata{}, a.err(op, ref.WithField(n), stores.ErrInvalidRef,
				"the file's encryption rule leaves this key unencrypted; scrim does not write a secret in clear", nil)
		}
		var enc string
		err = fields[n].Expose(func(b []byte) error {
			var err error
			enc, err = seal(key, b, strings.Join(path, ":")+":", "str")
			return err
		})
		if err != nil {
			return stores.Metadata{}, a.err(op, ref, stores.ErrUnavailable, "encryption failed", nil)
		}
		assign(enc)
	}
	out, err := a.sign(ed, f, key, lastMod)
	if err != nil {
		return stores.Metadata{}, a.classifyDoc(op, ref, err)
	}
	defer secret.WipeBytes(out)
	all, md2, err := a.check(f, out, key, names, fields)
	if err != nil {
		return stores.Metadata{}, a.err(op, ref, stores.ErrUnavailable, "the file scrim wrote does not read back; nothing was replaced", err)
	}

	// A person may have saved the file meanwhile: start over on theirs.
	if a.beforeReplace != nil {
		a.beforeReplace()
	}
	now, _, err := a.readFile(op, ref, p)
	switch {
	case err == nil:
		same := exists && bytes.Equal(now, buf)
		secret.WipeBytes(now)
		if !same {
			return stores.Metadata{}, errRaced
		}
	case errors.Is(err, stores.ErrNotFound):
		if exists {
			return stores.Metadata{}, errRaced
		}
	default:
		return stores.Metadata{}, err
	}
	var cur fs.FileInfo
	if exists {
		cur = fi
	}
	if err := a.b.replace(p, out, cur); err != nil {
		if errors.Is(err, errAppeared) {
			return stores.Metadata{}, errRaced
		}
		if errors.Is(err, errSymlink) {
			return stores.Metadata{}, a.err(op, ref, stores.ErrUnsupported, errSymlink.Error(), nil)
		}
		return stores.Metadata{}, a.classify(op, ref, err)
	}
	m := stores.Metadata{Ref: ref, Fields: all, Labels: a.labels(p, md2)}
	if f, err := a.b.open(p); err == nil {
		if st, err := f.Stat(); err == nil {
			m.Version, m.UpdatedAt = version(st), st.ModTime().UTC()
		}
		_ = f.Close()
	}
	return m, nil
}

// newFile makes the data key and metadata of a new file: the store's
// recipients, and the encryption rule of the creation rule sops would apply
// to it, which may name no recipient but the store's.
func (a *Adapter) newFile(p string, ids []age.Identity) ([]byte, *node, error) {
	rule := encRule{name: "unencrypted_suffix", value: defaultUnencryptedSuffix}
	var noRule errNoRule
	cfg, rel, where, err := a.b.sopsConfig(p)
	switch {
	case errors.As(err, &noRule):
		// No .sops.yaml: sops' default encryption rule.
	case err != nil:
		return nil, nil, err
	default:
		recipients, r, err := creationFor(cfg, rel, where)
		switch {
		case errors.As(err, &noRule):
		case err != nil:
			return nil, nil, err
		default:
			for _, rc := range recipients {
				if !a.allowed(rc) {
					return nil, nil, errRecipients{fmt.Sprintf("the creation rule in %s for %s names the recipient %s, which is not one of the store's recipients; scrim encrypts only to those, so remove it from the rule or add it to the store's recipients", where, rel, rc)}
				}
			}
			rule = r
		}
	}
	parsed := make([]age.Recipient, 0, len(a.cfg.Recipients))
	names := make([]string, 0, len(a.cfg.Recipients))
	own := false
	for _, r := range a.cfg.Recipients {
		x, err := age.ParseX25519Recipient(strings.TrimSpace(r))
		if err != nil {
			return nil, nil, err
		}
		parsed, names = append(parsed, x), append(names, x.String())
		for _, id := range ids {
			if xi, ok := id.(*age.X25519Identity); ok && xi.Recipient().String() == x.String() {
				own = true
			}
		}
	}
	if !own {
		return nil, nil, errRecipients{"none of the store's recipients is scrim's age key; scrim could not read the file back"}
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, nil, err
	}
	encKeys, err := wrapAll(key, parsed)
	if err != nil {
		secret.WipeBytes(key)
		return nil, nil, err
	}
	lastMod := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	return key, newMeta(names, encKeys, lastMod, rule, writerVersion), nil
}

func wrapAll(key []byte, recipients []age.Recipient) ([]string, error) {
	out := make([]string, len(recipients))
	for i, r := range recipients {
		var err error
		if out[i], err = wrapKey(key, r); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// allowed reports whether r is one of the store's recipients.
func (a *Adapter) allowed(r string) bool {
	x, err := age.ParseX25519Recipient(strings.TrimSpace(r))
	if err != nil {
		return false
	}
	for _, c := range a.cfg.Recipients {
		if y, err := age.ParseX25519Recipient(strings.TrimSpace(c)); err == nil && y.String() == x.String() {
			return true
		}
	}
	return false
}

// onlyRecipients refuses a file encrypted to any key that is not one of the
// store's recipients: whoever holds it could read what scrim writes.
func (a *Adapter) onlyRecipients(md *metadata) error {
	for _, t := range md.keyTypes {
		if t != "age" {
			return errRecipients{fmt.Sprintf("the file is also encrypted to %s keys, which are not the store's recipients; scrim writes only to files encrypted to them", t)}
		}
	}
	if md.groups > 1 {
		return errUnsupported{"the file has several key groups (Shamir secret sharing), which scrim does not write"}
	}
	for _, k := range md.age {
		if !a.allowed(k.recipient) {
			return errRecipients{fmt.Sprintf("the file is encrypted to the recipient %s, which is not one of the store's recipients; scrim does not write a secret someone else could decrypt", k.recipient)}
		}
	}
	return nil
}

// encToken is one value or comment sops encrypted, in a document's text.
var encToken = regexp.MustCompile(`ENC\[AES256_GCM,data:[A-Za-z0-9+/=]*,iv:[A-Za-z0-9+/=]+,tag:[A-Za-z0-9+/=]+,type:[a-z]+\]`)

// rekey encrypts every value and comment of an existing file again under a
// new data key, with the additional data it had, and returns the key, the
// new text and the file's metadata for it (the new data key encrypted to
// the file's recipients; the MAC is set when the file is signed). A value's
// additional data is its key path; a comment's is the path of the map or
// list it is in, found by trying those paths.
func (a *Adapter) rekey(f Format, buf []byte, data *node, md *metadata, old []byte) ([]byte, []byte, metadata, error) {
	ads := map[string]string{}
	skip := map[string]bool{}
	var branches []string
	seen := map[string]bool{}
	branch := func(path []string) {
		ad := strings.Join(path, ":") + ":"
		if !seen[ad] {
			seen[ad] = true
			branches = append(branches, ad)
		}
	}
	var visit func(n *node, path []string)
	visit = func(n *node, path []string) {
		switch n.kind {
		case kindMap:
			branch(path)
			for i, k := range n.keys {
				visit(n.vals[i], slices.Concat(path, []string{k}))
			}
		case kindList:
			branch(path)
			for _, it := range n.items {
				visit(it, path)
			}
		}
	}
	visit(data, nil)
	err := walk(data, nil, "", func(n *node, path []string, _ string) error {
		if md.encrypted(path) {
			ads[n.text] = strings.Join(path, ":") + ":"
		} else {
			skip[n.text] = true
		}
		return nil
	})
	if err != nil {
		return nil, nil, metadata{}, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, nil, metadata{}, err
	}
	var failed error
	out := encToken.ReplaceAllFunc(buf, func(tok []byte) []byte {
		s := string(tok)
		if failed != nil || skip[s] || s == md.mac {
			return tok
		}
		ev, ok := parseEnc(s)
		if !ok {
			return tok
		}
		cands := branches
		if ad, ok := ads[s]; ok {
			cands = []string{ad}
		}
		for _, ad := range cands {
			pt, err := open(old, ev, ad)
			if err != nil {
				continue
			}
			enc, err := seal(key, pt, ad, ev.typ)
			secret.WipeBytes(pt)
			if err != nil {
				failed = err
				return tok
			}
			return []byte(enc)
		}
		failed = fmt.Errorf("%w: an encrypted value or comment does not decrypt with the file's data key", errIntegrity)
		return tok
	})
	fail := func(err error) ([]byte, []byte, metadata, error) {
		secret.WipeBytes(key)
		secret.WipeBytes(out)
		return nil, nil, metadata{}, err
	}
	if failed != nil {
		return fail(failed)
	}
	recipients := make([]age.Recipient, 0, len(md.age))
	names := make([]string, 0, len(md.age))
	for _, k := range md.age {
		x, err := age.ParseX25519Recipient(k.recipient)
		if err != nil {
			return fail(err)
		}
		recipients, names = append(recipients, x), append(names, x.String())
	}
	encKeys, err := wrapAll(key, recipients)
	if err != nil {
		return fail(err)
	}
	version := md.version
	if version == "" {
		version = writerVersion
	}
	m := newMeta(names, encKeys, md.lastModRaw, md.rule(), version)
	nmd, err := parseMetadata(m)
	if err != nil {
		return fail(err)
	}
	nmd.node = m
	return key, out, nmd, nil
}

func (a *Adapter) classifyNew(ref stores.Ref, err error) error {
	var noRule errNoRule
	var rcp errRecipients
	var out errOutside
	if errors.As(err, &noRule) || errors.As(err, &rcp) || errors.As(err, &out) {
		return a.err(stores.OpWrite, ref, stores.ErrPermission, err.Error(), nil)
	}
	return a.classifyDoc(stores.OpWrite, ref, err)
}

// sign emits the document, computes its MAC over the values as they will
// be read back, and emits it again with the MAC and lastmodified set.
func (a *Adapter) sign(ed editor, f Format, key []byte, lastMod string) ([]byte, error) {
	ed.setMeta(lastMod, "")
	draft, err := ed.bytes()
	if err != nil {
		return nil, err
	}
	data, meta, err := parseDoc(f, draft)
	secret.WipeBytes(draft)
	if err != nil {
		return nil, err
	}
	md, err := parseMetadata(meta)
	if err != nil {
		return nil, err
	}
	sum, err := digest(data, &md, key, nil)
	if err != nil {
		return nil, err
	}
	text := macHex(sum)
	mac, err := seal(key, text, lastMod, "str")
	if err != nil {
		return nil, err
	}
	ed.setMeta(lastMod, mac)
	return ed.bytes()
}

// check reads the new file back as Read would, and requires every written
// field to hold its value. It returns the file's field names and metadata.
func (a *Adapter) check(f Format, out, key []byte, names []string, fields map[string]secret.Value) ([]string, *metadata, error) {
	data, meta, err := parseDoc(f, out)
	if err != nil {
		return nil, nil, err
	}
	md, err := parseMetadata(meta)
	if err != nil {
		return nil, nil, err
	}
	got, err := decrypt(data, &md, key, "")
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		for _, v := range got {
			v.Wipe()
		}
	}()
	for _, n := range names {
		v, ok := got[n]
		if !ok || !v.Equal(fields[n]) {
			return nil, nil, fmt.Errorf("field %s does not read back", n)
		}
	}
	all := make([]string, 0, len(got))
	for k := range got {
		all = append(all, k)
	}
	slices.Sort(all)
	return all, &md, nil
}

// editor changes one document in its own format.
type editor interface {
	// prepare finds or plans the place of a field. It returns the field's
	// sops path (its map keys, the additional data of its value) and a
	// function that stores the encrypted value there.
	prepare(segs []string) (path []string, assign func(enc string), err error)
	// setMeta sets lastmodified and the encrypted MAC.
	setMeta(lastMod, mac string)
	// replaceMeta replaces the file's metadata.
	replaceMeta(meta *node)
	bytes() ([]byte, error)
}

func openEditor(f Format, buf []byte, data, meta *node) (editor, error) {
	switch f {
	case FormatYAML:
		var doc yaml.Node
		if err := yaml.Unmarshal(buf, &doc); err != nil {
			return nil, yamlError(err)
		}
		return newYAMLEditor(&doc)
	case FormatDotenv:
		return &lineEditor{f: f, lines: strings.Split(string(buf), "\n")}, nil
	case FormatINI:
		return &lineEditor{f: f, lines: strings.Split(string(buf), "\n")}, nil
	}
	return &jsonEditor{data: data, meta: meta}, nil
}

func newEditor(f Format, meta *node) editor {
	switch f {
	case FormatYAML:
		root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: metadataKey}, toYAML(meta))
		e, _ := newYAMLEditor(&yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{root}})
		return e
	case FormatDotenv:
		flat := flatten(meta, "")
		slices.SortFunc(flat, func(x, y [2]string) int { return strings.Compare(x[0], y[0]) })
		lines := make([]string, 0, len(flat)+1)
		for _, kv := range flat {
			lines = append(lines, metadataKey+"_"+kv[0]+"="+escapeNewlines(kv[1]))
		}
		return &lineEditor{f: f, lines: append(lines, "")}
	case FormatINI:
		lines := []string{"[" + metadataKey + "]"}
		for _, kv := range flatten(meta, "") {
			lines = append(lines, kv[0]+" = "+escapeNewlines(kv[1]))
		}
		return &lineEditor{f: f, lines: append(lines, "")}
	}
	return &jsonEditor{data: newMap(), meta: meta}
}

// listIndex parses a list position: decimal digits without a sign or
// leading zeros.
func listIndex(seg string) (int, bool) {
	if seg == "" || (len(seg) > 1 && seg[0] == '0') {
		return 0, false
	}
	for _, c := range seg {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	i, err := strconv.Atoi(seg)
	return i, err == nil
}

var (
	errNotLeaf   = errField{"the field names a map or a list, not a value"}
	errUnderLeaf = errField{"a value sits where the field expects a map or a list"}
	errNoItem    = errField{"the list has no item at that position; scrim does not add list items"}
	errAlias     = errField{"the field goes through a YAML alias, which scrim does not write"}
)

// yamlEditor edits the YAML node tree, so comments, order and styles
// survive and the document is emitted as sops emits it.
type yamlEditor struct {
	doc, root, meta *yaml.Node
}

func newYAMLEditor(doc *yaml.Node) (*yamlEditor, error) {
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, parseError("YAML", 0, "the document is not a mapping")
	}
	e := &yamlEditor{doc: doc, root: doc.Content[0]}
	if i := yamlKey(e.root, metadataKey); i >= 0 {
		e.meta = e.root.Content[i+1]
	}
	if e.meta == nil || e.meta.Kind != yaml.MappingNode {
		return nil, errors.New("sops metadata is not a mapping")
	}
	return e, nil
}

// yamlKey returns the index of key's key node in a mapping, or -1.
func yamlKey(m *yaml.Node, key string) int {
	for i := 0; i+1 < len(m.Content); i += 2 {
		k := m.Content[i]
		if k.Kind == yaml.AliasNode && k.Alias != nil {
			k = k.Alias
		}
		if k.Kind == yaml.ScalarNode && k.Value == key {
			return i
		}
	}
	return -1
}

// yamlIsComment reports whether a list item is an encrypted comment.
func yamlIsComment(n *yaml.Node) bool {
	return n.Kind == yaml.ScalarNode && isComment(&node{kind: kindLeaf, str: true, text: n.Value})
}

func setYAMLLeaf(n *yaml.Node, enc string) {
	n.Kind, n.Tag, n.Value, n.Style = yaml.ScalarNode, "!!str", enc, 0
	n.Content = nil
}

func (e *yamlEditor) prepare(segs []string) ([]string, func(string), error) {
	cur := e.root
	var path []string
	for i, seg := range segs {
		last := i == len(segs)-1
		var next *yaml.Node
		switch cur.Kind {
		case yaml.MappingNode:
			path = append(path, seg)
			k := yamlKey(cur, seg)
			if k < 0 {
				parent, rest := cur, segs[i+1:]
				path = append(path, rest...)
				return path, func(enc string) {
					v := &yaml.Node{}
					setYAMLLeaf(v, enc)
					for j := len(rest) - 1; j >= 0; j-- {
						v = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
							{Kind: yaml.ScalarNode, Tag: "!!str", Value: rest[j]}, v}}
					}
					at := len(parent.Content)
					if parent == e.root {
						at = yamlKey(parent, metadataKey)
					}
					pair := []*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!str", Value: seg}, v}
					parent.Content = slices.Insert(parent.Content, at, pair...)
				}, nil
			}
			next = cur.Content[k+1]
		case yaml.SequenceNode:
			idx, ok := listIndex(seg)
			if !ok {
				return nil, nil, errField{"a list position is not a number"}
			}
			n := 0
			for _, it := range cur.Content {
				if yamlIsComment(it) {
					continue
				}
				if n == idx {
					next = it
					break
				}
				n++
			}
			if next == nil {
				return nil, nil, errNoItem
			}
		default:
			return nil, nil, errUnderLeaf
		}
		if next.Kind == yaml.AliasNode || next.Anchor != "" {
			return nil, nil, errAlias
		}
		if last {
			if next.Kind != yaml.ScalarNode {
				return nil, nil, errNotLeaf
			}
			return path, func(enc string) { setYAMLLeaf(next, enc) }, nil
		}
		cur = next
	}
	return nil, nil, errField{"empty field"}
}

func (e *yamlEditor) setMeta(lastMod, mac string) {
	set := func(key, val string, style yaml.Style) {
		if i := yamlKey(e.meta, key); i >= 0 {
			v := e.meta.Content[i+1]
			v.Kind, v.Tag, v.Value, v.Style, v.Content = yaml.ScalarNode, "!!str", val, style, nil
			return
		}
		e.meta.Content = append(e.meta.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: val, Style: style})
	}
	// lastmodified is quoted, as sops writes it, so it stays a string.
	set("lastmodified", lastMod, yaml.DoubleQuotedStyle)
	set("mac", mac, 0)
}

func (e *yamlEditor) replaceMeta(meta *node) {
	y := toYAML(meta)
	e.root.Content[yamlKey(e.root, metadataKey)+1] = y
	e.meta = y
}

func (e *yamlEditor) bytes() ([]byte, error) { return encodeYAML(e.doc) }

// jsonEditor edits the parsed tree; JSON has no comments, and sops emits
// JSON in a fixed layout.
type jsonEditor struct {
	data, meta *node
}

func (e *jsonEditor) prepare(segs []string) ([]string, func(string), error) {
	cur := e.data
	var path []string
	for i, seg := range segs {
		last := i == len(segs)-1
		var next *node
		switch cur.kind {
		case kindMap:
			path = append(path, seg)
			next = cur.get(seg)
			if next == nil {
				parent, rest := cur, segs[i+1:]
				path = append(path, rest...)
				return path, func(enc string) {
					v := &node{kind: kindLeaf, str: true, text: enc}
					for j := len(rest) - 1; j >= 0; j-- {
						m := newMap()
						m.set(rest[j], v)
						v = m
					}
					parent.set(seg, v)
				}, nil
			}
		case kindList:
			idx, ok := listIndex(seg)
			if !ok {
				return nil, nil, errField{"a list position is not a number"}
			}
			n := 0
			for _, it := range cur.items {
				if isComment(it) {
					continue
				}
				if n == idx {
					next = it
					break
				}
				n++
			}
			if next == nil {
				return nil, nil, errNoItem
			}
		default:
			return nil, nil, errUnderLeaf
		}
		if last {
			if next.kind == kindMap || next.kind == kindList {
				return nil, nil, errNotLeaf
			}
			return path, func(enc string) { *next = node{kind: kindLeaf, str: true, text: enc} }, nil
		}
		cur = next
	}
	return nil, nil, errField{"empty field"}
}

func (e *jsonEditor) setMeta(lastMod, mac string) {
	for _, kv := range [][2]string{{"lastmodified", lastMod}, {"mac", mac}} {
		if n := e.meta.get(kv[0]); n != nil {
			*n = node{kind: kindLeaf, str: true, text: kv[1]}
		} else {
			e.meta.set(kv[0], &node{kind: kindLeaf, str: true, text: kv[1]})
		}
	}
}

func (e *jsonEditor) replaceMeta(meta *node) { e.meta = meta }

func (e *jsonEditor) bytes() ([]byte, error) { return encodeJSON(e.data, e.meta) }

// lineEditor edits dotenv and INI files line by line: a changed value
// replaces its line, a new key is a new line, and every other line, the
// encrypted comments included, stays as it was.
type lineEditor struct {
	f     Format
	lines []string
}

// iniKey returns the key of an INI key line, and false for blank lines,
// comments and section headers.
func iniKey(line string) (string, int, bool) {
	t := strings.TrimSpace(line)
	if t == "" || t[0] == '#' || t[0] == ';' || t[0] == '[' {
		return "", 0, false
	}
	pos := strings.IndexAny(line, "=:")
	if pos <= 0 {
		return "", 0, false
	}
	return strings.TrimSpace(line[:pos]), pos, true
}

// iniSection returns the name of a section header line.
func iniSection(line string) (string, bool) {
	t := strings.TrimSpace(line)
	if t == "" || t[0] != '[' {
		return "", false
	}
	end := strings.IndexByte(t, ']')
	if end < 0 {
		return "", false
	}
	return strings.TrimSpace(t[1:end]), true
}

func (e *lineEditor) prepare(segs []string) ([]string, func(string), error) {
	if e.f == FormatDotenv {
		key := segs[0]
		at := -1
		for i, l := range e.lines {
			if strings.HasPrefix(l, key+"=") {
				return segs, func(enc string) { e.lines[i] = key + "=" + enc }, nil
			}
			if at < 0 && strings.HasPrefix(l, metadataKey+"_") {
				at = i
			}
		}
		return segs, func(enc string) {
			pos := at
			if pos < 0 {
				pos = len(e.lines)
			}
			e.lines = slices.Insert(e.lines, pos, key+"="+enc)
		}, nil
	}
	sec, key := segs[0], segs[1]
	const def = "DEFAULT"
	cur := def
	found, lastKey, metaAt, firstHeader := false, -1, -1, -1
	for i, l := range e.lines {
		if s, ok := iniSection(l); ok {
			if firstHeader < 0 {
				firstHeader = i
			}
			cur = s
			if s == sec {
				found = true
			}
			if s == metadataKey && metaAt < 0 {
				metaAt = i
			}
			continue
		}
		if cur != sec {
			continue
		}
		k, pos, ok := iniKey(l)
		if !ok {
			continue
		}
		lastKey = i
		if k == key {
			return segs, func(enc string) { e.lines[i] = strings.TrimRight(l[:pos+1], " ") + " " + enc }, nil
		}
	}
	return segs, func(enc string) {
		line := key + " = " + enc
		switch {
		case lastKey >= 0:
			e.lines = slices.Insert(e.lines, lastKey+1, line)
		case sec == def && !found:
			pos := firstHeader
			if pos < 0 {
				pos = 0
			}
			e.lines = slices.Insert(e.lines, pos, line)
		case found:
			// An empty section: right after its header.
			for i, l := range e.lines {
				if s, ok := iniSection(l); ok && s == sec {
					e.lines = slices.Insert(e.lines, i+1, line)
					return
				}
			}
		default:
			pos := metaAt
			if pos < 0 {
				pos = len(e.lines)
			}
			e.lines = slices.Insert(e.lines, pos, "["+sec+"]", line, "")
		}
	}, nil
}

func (e *lineEditor) setMeta(lastMod, mac string) {
	vals := map[string]string{"lastmodified": lastMod, "mac": mac}
	if e.f == FormatDotenv {
		for k, v := range vals {
			p := metadataKey + "_" + k + "="
			i := slices.IndexFunc(e.lines, func(l string) bool { return strings.HasPrefix(l, p) })
			if i < 0 {
				i = len(e.lines)
				if i > 0 && e.lines[i-1] == "" {
					i--
				}
				e.lines = slices.Insert(e.lines, i, "")
			}
			e.lines[i] = p + v
		}
		return
	}
	in := false
	for i, l := range e.lines {
		if s, ok := iniSection(l); ok {
			in = s == metadataKey
			continue
		}
		if !in {
			continue
		}
		if k, pos, ok := iniKey(l); ok {
			if v, want := vals[k]; want {
				e.lines[i] = strings.TrimRight(l[:pos+1], " ") + " " + v
				delete(vals, k)
			}
		}
	}
	for _, k := range []string{"lastmodified", "mac"} {
		if v, missing := vals[k]; missing {
			e.lines = append(e.lines, k+" = "+v)
		}
	}
}

// replaceMeta puts the metadata lines where the old ones were: the sops_
// lines of a dotenv file, the [sops] section of an INI file.
func (e *lineEditor) replaceMeta(meta *node) {
	fresh := newEditor(e.f, meta).(*lineEditor).lines
	fresh = fresh[:len(fresh)-1] // newEditor ends with the final newline
	from, to := -1, -1
	if e.f == FormatDotenv {
		var kept []string
		for _, l := range e.lines {
			if strings.HasPrefix(l, metadataKey+"_") {
				if from < 0 {
					from = len(kept)
				}
				continue
			}
			kept = append(kept, l)
		}
		e.lines, to = kept, from
	} else {
		for i, l := range e.lines {
			s, ok := iniSection(l)
			switch {
			case ok && from >= 0 && to < 0:
				to = i
			case ok && s == metadataKey && from < 0:
				from = i
			}
		}
		if from >= 0 && to < 0 {
			to = len(e.lines)
		}
		for to > from && from >= 0 && e.lines[to-1] == "" {
			to--
		}
	}
	if from < 0 {
		from, to = len(e.lines), len(e.lines)
		if from > 0 && e.lines[from-1] == "" {
			from, to = from-1, from-1
		}
	}
	e.lines = slices.Concat(e.lines[:from], fresh, e.lines[to:])
}

func (e *lineEditor) bytes() ([]byte, error) { return []byte(strings.Join(e.lines, "\n")), nil }
