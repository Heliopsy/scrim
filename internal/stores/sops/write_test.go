// SPDX-License-Identifier: AGPL-3.0-only

package sops

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/heliopsy/scrim/internal/secret"
	"github.com/heliopsy/scrim/internal/stores"
	"github.com/heliopsy/scrim/internal/stores/storetest"
)

// sopsConfig writes a .sops.yaml in dir with one creation rule for the
// recipients.
func sopsConfig(t testing.TB, dir string, extra string, recipients ...string) {
	t.Helper()
	b := "creation_rules:\n  - age: " + strings.Join(recipients, ",") + "\n" + extra
	if err := os.WriteFile(filepath.Join(dir, ".sops.yaml"), []byte(b), 0o600); err != nil {
		t.Fatal(err)
	}
}

var encValues = regexp.MustCompile(`ENC\[AES256_GCM,[^\]]*\]`)

func writable(t *testing.T, f Format, id *age.X25519Identity) (*Adapter, string) {
	t.Helper()
	a, root := newAdapter(t, Config{Format: f, Writable: true}, id)
	sopsConfig(t, root, "", id.Recipient().String())
	return a, root
}

func write(t *testing.T, a *Adapter, path string, kv ...string) (stores.Metadata, error) {
	t.Helper()
	fields := map[string]secret.Value{}
	for i := 0; i+1 < len(kv); i += 2 {
		fields[kv[i]] = secret.FromString(kv[i+1])
	}
	return a.Write(t.Context(), ref(path), fields, stores.WriteOptions{})
}

func mustWrite(t *testing.T, a *Adapter, path string, kv ...string) stores.Metadata {
	t.Helper()
	m, err := write(t, a, path, kv...)
	if err != nil {
		t.Fatalf("Write %s: %v", path, err)
	}
	return m
}

func writableHarness(t *testing.T, f Format, single string) storetest.Factory {
	return func(storetest.TB) storetest.Harness {
		id := identity(t)
		root := t.TempDir()
		sopsConfig(t, root, "", id.Recipient().String())
		a, err := New("sops", Config{Root: root, Format: f, Writable: true, Recipients: []string{id.Recipient().String()}, AgeIdentity: "env:X", WatchInterval: 50 * time.Millisecond}, resolverFor(id))
		if err != nil {
			t.Fatal(err)
		}
		return storetest.Harness{
			Adapter:     a,
			SingleField: single,
			Delete: func(t storetest.TB, ref stores.Ref) {
				if err := os.Remove(filepath.Join(root, ref.Path)); err != nil {
					t.Fatalf("delete: %v", err)
				}
			},
			Reject: func(storetest.TB) stores.Ref {
				// A path the store's files leave unencrypted is refused
				// for writes, as is a file that is not a SOPS file.
				plain := map[Format]string{FormatYAML: "k: v\n", FormatJSON: `{"k":"v"}`, FormatDotenv: "K=v\n", FormatINI: "[a]\nk = v\n"}[f]
				if err := os.WriteFile(filepath.Join(root, "plain"), []byte(plain), 0o600); err != nil {
					t.Fatal(err)
				}
				return stores.Ref{Scheme: "sops", Path: "plain"}
			},
			WatchTimeout: 3 * time.Second,
		}
	}
}

// The writable store passes the conformance suite through its own writes:
// no harness Seed, so every secret the suite reads was written by Write.
func TestConformanceWritableYAML(t *testing.T) {
	storetest.Run(t, writableHarness(t, FormatYAML, ""))
}
func TestConformanceWritableJSON(t *testing.T) {
	storetest.Run(t, writableHarness(t, FormatJSON, ""))
}
func TestConformanceWritableDotenv(t *testing.T) {
	storetest.Run(t, writableHarness(t, FormatDotenv, ""))
}
func TestConformanceWritableINI(t *testing.T) {
	storetest.Run(t, writableHarness(t, FormatINI, "DEFAULT/value"))
}

// A write sets the named fields and keeps every other value, the order and
// the recipients, under a new data key.
func TestWriteKeepsTheRest(t *testing.T) {
	for _, f := range []Format{FormatYAML, FormatJSON, FormatDotenv, FormatINI} {
		t.Run(string(f), func(t *testing.T) {
			id, other := identity(t), identity(t)
			a, root := newAdapter(t, Config{Format: f, Writable: true, Recipients: []string{id.Recipient().String(), other.Recipient().String()}}, id)
			var doc *node
			var want map[string]string
			var newField, setField string
			switch f {
			case FormatYAML, FormatJSON:
				doc, want = nested(t)
				newField, setField = "db/new/deep", "servers/1/token"
			case FormatDotenv:
				want = map[string]string{"A": gen(t), "B": gen(t)}
				doc = flatDoc(want)
				newField, setField = "C", "A"
			case FormatINI:
				want = map[string]string{"app/a": gen(t), "app/b": gen(t)}
				doc = newMap()
				doc.set("DEFAULT", newMap())
				doc.set("app", flatDoc(map[string]string{"a": want["app/a"], "b": want["app/b"]}))
				newField, setField = "other/c", "app/a"
			}
			name := "f." + string(f)
			put(t, root, name, encryptFile(t, f, doc, encOptions{recipients: []*age.X25519Recipient{id.Recipient(), other.Recipient()}}))
			before, _ := os.ReadFile(filepath.Join(root, name))

			nv, sv := gen(t), gen(t)
			m := mustWrite(t, a, name, newField, nv, setField, sv)
			want[newField], want[setField] = nv, sv
			equalFields(t, "after write", readAll(t, a, name), want)
			if !slices.Contains(m.Fields, newField) || len(m.Fields) != len(want) {
				t.Errorf("metadata fields = %v", m.Fields)
			}
			assertNoLeak(t, m, nv, sv)

			after, _ := os.ReadFile(filepath.Join(root, name))
			// Both recipients still open the file.
			b, _ := newAdapter(t, Config{Format: f, Root: root}, other)
			equalFields(t, "other recipient", readAll(t, b, name), want)
			// Every value is encrypted again, under a new data key.
			for _, e := range encValues.FindAllString(string(before), -1) {
				if bytes.Contains(after, []byte(e)) {
					t.Errorf("a value kept its ciphertext: the data key was not replaced")
				}
			}
			if oldKey, newKey := fileKey(t, f, before, id), fileKey(t, f, after, id); bytes.Equal(oldKey, newKey) {
				t.Error("the data key was kept")
			}
			if bytes.Contains(after, []byte(nv)) || bytes.Contains(after, []byte(sv)) {
				t.Error("a written value is in clear in the file")
			}
		})
	}
}

func TestWriteCreatesFromCreationRule(t *testing.T) {
	id, other, stranger := identity(t), identity(t), identity(t)
	a, root := newAdapter(t, Config{Writable: true, Recipients: []string{id.Recipient().String(), other.Recipient().String()}}, id)
	if err := os.MkdirAll(filepath.Join(root, "prod"), 0o700); err != nil {
		t.Fatal(err)
	}
	// The first rule whose path_regex matches the path relative to the
	// config's directory applies, as in sops.
	cfg := "creation_rules:\n" +
		"  - path_regex: ^dev/.*\n    age: " + stranger.Recipient().String() + "\n" +
		"  - path_regex: ^ops/.*\n    age: " + other.Recipient().String() + "\n" +
		"  - path_regex: ^prod/.*\\.yaml$\n    encrypted_regex: ^(password|token)$\n    mac_only_encrypted: true\n    key_groups:\n      - age:\n          - " + id.Recipient().String() + "\n          - " + other.Recipient().String() + "\n" +
		"  - age: " + id.Recipient().String() + "\n"
	if err := os.WriteFile(filepath.Join(root, ".sops.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	v := gen(t)
	m := mustWrite(t, a, "prod/new/app.yaml", "db/password", v)
	if got := m.Labels["sops.encrypted-regex"]; got != "^(password|token)$" {
		t.Errorf("encryption rule label = %q", got)
	}
	if m.Labels["sops.mac-only-encrypted"] != "true" || m.Labels["sops.version"] != writerVersion {
		t.Errorf("labels = %v", m.Labels)
	}
	for _, r := range []*age.X25519Identity{id, other} {
		if _, ok := m.Labels["sops.age-recipient."+r.Recipient().String()]; !ok {
			t.Errorf("recipient %s missing", r.Recipient())
		}
	}
	equalFields(t, "created", readAll(t, a, "prod/new/app.yaml"), map[string]string{"db/password": v})
	fi, err := os.Stat(filepath.Join(root, "prod/new/app.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 && runtime.GOOS != "windows" {
		t.Errorf("new file mode %v, want 0600", fi.Mode())
	}

	// The rule leaves `user` unencrypted: scrim never writes it.
	_, err = write(t, a, "prod/new/app.yaml", "db/user", gen(t))
	if !errors.Is(err, stores.ErrInvalidRef) || !strings.Contains(err.Error(), "unencrypted") {
		t.Errorf("write to an unencrypted key: %v", err)
	}

	// A rule naming a subset of the store's recipients picks the rule; the
	// file is encrypted to all of the store's recipients.
	m = mustWrite(t, a, "ops/app.yaml", "k", v)
	for _, r := range []*age.X25519Identity{id, other} {
		if _, ok := m.Labels["sops.age-recipient."+r.Recipient().String()]; !ok {
			t.Errorf("ops: recipient %s missing", r.Recipient())
		}
	}

	// dev/ files go to a recipient the store does not have: refused.
	_, err = write(t, a, "dev/app.yaml", "k", gen(t))
	if !errors.Is(err, stores.ErrPermission) || !strings.Contains(err.Error(), "not one of the store's recipients") {
		t.Errorf("rule with another recipient: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "dev")); !os.IsNotExist(err) {
		t.Error("a refused write created something")
	}

	// A store whose recipients leave out scrim's key could not read its
	// files back.
	b, broot := newAdapter(t, Config{Writable: true, Recipients: []string{other.Recipient().String()}}, id)
	_, err = write(t, b, "x.yaml", "k", gen(t))
	if !errors.Is(err, stores.ErrPermission) || !strings.Contains(err.Error(), "could not read the file back") {
		t.Errorf("recipients without scrim's key: %v", err)
	}
	if _, err := os.Stat(filepath.Join(broot, "x.yaml")); !os.IsNotExist(err) {
		t.Error("a refused write created the file")
	}
}

// Without a .sops.yaml, or without a rule for the file, a new file gets the
// store's recipients and sops' default encryption rule.
func TestWriteCreatesWithoutCreationRule(t *testing.T) {
	id := identity(t)
	for name, cfg := range map[string]string{
		"no config": "",
		"no rules":  "destination_rules: []\n",
		"no match":  "creation_rules:\n  - path_regex: ^other/\n    age: " + id.Recipient().String() + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			a, root := newAdapter(t, Config{Writable: true}, id)
			if cfg != "" {
				put(t, root, ".sops.yaml", []byte(cfg))
			}
			v := gen(t)
			m := mustWrite(t, a, "x.yaml", "k", v)
			if m.Labels["sops.unencrypted-suffix"] != defaultUnencryptedSuffix {
				t.Errorf("labels = %v", m.Labels)
			}
			equalFields(t, "created", readAll(t, a, "x.yaml"), map[string]string{"k": v})
		})
	}
}

func TestWriteCreationRuleProblems(t *testing.T) {
	id := identity(t)
	for _, c := range []struct {
		name, cfg string
		kind      error
		want      string
	}{
		{"pgp", "creation_rules:\n  - age: RCP\n    pgp: 85D77543B3D624B63CEA9E6DBC17301B491B3F21\n", stores.ErrUnsupported, "other than age"},
		{"shamir", "creation_rules:\n  - key_groups:\n      - age: [RCP]\n      - age: [RCP]\n", stores.ErrUnsupported, "several key groups"},
		{"not age", "creation_rules:\n  - age: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n", stores.ErrPermission, "not one of the store's recipients"},
		{"comment rule", "creation_rules:\n  - age: RCP\n    encrypted_comment_regex: x\n", stores.ErrUnsupported, "comment_regex"},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, root := newAdapter(t, Config{Writable: true}, id)
			if c.cfg != "" {
				if err := os.WriteFile(filepath.Join(root, ".sops.yaml"), []byte(strings.ReplaceAll(c.cfg, "RCP", id.Recipient().String())), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			v := gen(t)
			_, err := write(t, a, "x.yaml", "k", v)
			if !errors.Is(err, c.kind) || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want %v with %q", err, c.kind, c.want)
			}
			assertNoLeak(t, err, v)
			if _, err := os.Stat(filepath.Join(root, "x.yaml")); !os.IsNotExist(err) {
				t.Error("a refused write created the file")
			}
		})
	}
}

func TestWriteRefusals(t *testing.T) {
	id := identity(t)
	a, root := writable(t, FormatAuto, id)
	doc, _ := nested(t)
	put(t, root, "app.yaml", encryptFile(t, FormatYAML, doc, encOptions{recipients: []*age.X25519Recipient{id.Recipient()}}))
	put(t, root, "tampered.yaml", encryptFile(t, FormatYAML, flatDoc(map[string]string{"k": gen(t)}), encOptions{recipients: []*age.X25519Recipient{id.Recipient()}, tamperMAC: true}))
	put(t, root, "plain.yaml", []byte("k: v\n"))
	put(t, root, "foreign.yaml", encryptFile(t, FormatYAML, flatDoc(map[string]string{"k": gen(t)}), encOptions{recipients: []*age.X25519Recipient{identity(t).Recipient()}}))
	v := gen(t)
	for _, c := range []struct {
		path, field string
		kind        error
		want        string
	}{
		{"tampered.yaml", "k", stores.ErrPermission, "integrity"},
		{"plain.yaml", "k", stores.ErrPermission, "not a SOPS file"},
		{"foreign.yaml", "k", stores.ErrPermission, "not one of the store's recipients"},
		{"app.yaml", "db/host_unencrypted", stores.ErrInvalidRef, "unencrypted"},
		{"app.yaml", "db", stores.ErrInvalidRef, "names a map or a list"},
		{"app.yaml", "db/password/x", stores.ErrInvalidRef, "a value sits where"},
		{"app.yaml", "servers/5", stores.ErrInvalidRef, "does not add list items"},
		{"app.yaml", "servers/01", stores.ErrInvalidRef, "not a number"},
		{"app.yaml", "sops/mac", stores.ErrInvalidRef, "metadata"},
		{"app.yaml", "a//b", stores.ErrInvalidRef, "empty segment"},
		{"token", "value", stores.ErrInvalidRef, "binary"},
		{"../x.yaml", "k", stores.ErrInvalidRef, "relative"},
	} {
		before, _ := os.ReadFile(filepath.Join(root, c.path))
		_, err := write(t, a, c.path, c.field, v)
		if !errors.Is(err, c.kind) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("write %s#%s: %v, want %v with %q", c.path, c.field, err, c.kind, c.want)
		}
		assertNoLeak(t, err, v)
		if after, _ := os.ReadFile(filepath.Join(root, c.path)); !bytes.Equal(before, after) {
			t.Errorf("write %s#%s changed the file", c.path, c.field)
		}
	}
	// Binary files hold the one field data.
	mustWrite(t, a, "cert.pem", "data", v)
	equalFields(t, "binary", readAll(t, a, "cert.pem"), map[string]string{"data": v})
	// An empty value and a selector are refused.
	if _, err := write(t, a, "app.yaml", "k", ""); !errors.Is(err, stores.ErrInvalidRef) {
		t.Errorf("empty value: %v", err)
	}
	if _, err := a.Write(t.Context(), ref("app.yaml?version=1"), map[string]secret.Value{"k": secret.FromString(v)}, stores.WriteOptions{}); !errors.Is(err, stores.ErrInvalidRef) {
		t.Errorf("selector: %v", err)
	}
	// A symlink under root is not replaced by a rename.
	if runtime.GOOS != "windows" {
		if err := os.Symlink("app.yaml", filepath.Join(root, "link.yaml")); err != nil {
			t.Fatal(err)
		}
		if _, err := write(t, a, "link.yaml", "db/password", v); !errors.Is(err, stores.ErrUnsupported) || !strings.Contains(err.Error(), "symlink") {
			t.Errorf("symlink: %v", err)
		}
	}
}

func TestWriteCreateOnlyIsPerField(t *testing.T) {
	id := identity(t)
	a, _ := writable(t, FormatYAML, id)
	v1, v2 := gen(t), gen(t)
	mustWrite(t, a, "app.yaml", "a", v1)
	if _, err := a.Write(t.Context(), ref("app.yaml"), map[string]secret.Value{"b": secret.FromString(v2)}, stores.WriteOptions{CreateOnly: true}); err != nil {
		t.Fatalf("create-only write of a new field in an existing file: %v", err)
	}
	_, err := a.Write(t.Context(), ref("app.yaml"), map[string]secret.Value{"a": secret.FromString(v2)}, stores.WriteOptions{CreateOnly: true})
	if !errors.Is(err, stores.ErrConflict) {
		t.Errorf("create-only write of an existing field: %v", err)
	}
	equalFields(t, "after", readAll(t, a, "app.yaml"), map[string]string{"a": v1, "b": v2})
}

// A person saving the file between scrim's read and its replace is not
// overwritten: the write starts over on their version.
func TestWriteStartsOverWhenTheFileChanges(t *testing.T) {
	id := identity(t)
	a, root := writable(t, FormatYAML, id)
	mustWrite(t, a, "app.yaml", "a", gen(t))
	human := gen(t)
	once := false
	a.beforeReplace = func() {
		if once {
			return
		}
		once = true
		// A person re-encrypts the file with a field of their own.
		put(t, root, "app.yaml", encryptFile(t, FormatYAML, flatDoc(map[string]string{"human": human}),
			encOptions{recipients: []*age.X25519Recipient{id.Recipient()}}))
	}
	v := gen(t)
	mustWrite(t, a, "app.yaml", "b", v)
	equalFields(t, "merged", readAll(t, a, "app.yaml"), map[string]string{"human": human, "b": v})

	// A file that keeps changing is refused, not overwritten.
	a.beforeReplace = func() {
		put(t, root, "app.yaml", encryptFile(t, FormatYAML, flatDoc(map[string]string{"human": human}),
			encOptions{recipients: []*age.X25519Recipient{id.Recipient()}}))
	}
	if _, err := write(t, a, "app.yaml", "c", gen(t)); !errors.Is(err, stores.ErrConflict) {
		t.Errorf("a file that keeps changing: %v", err)
	}
	a.beforeReplace = nil
	equalFields(t, "kept", readAll(t, a, "app.yaml"), map[string]string{"human": human})
}

func TestConcurrentWritesToOneFile(t *testing.T) {
	id := identity(t)
	a, _ := writable(t, FormatYAML, id)
	want := map[string]string{}
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i := range 8 {
		k, v := fmt.Sprintf("k%d", i), gen(t)
		want[k] = v
		wg.Go(func() {
			if _, err := write(t, a, "app.yaml", k, v); err != nil {
				mu.Lock()
				t.Errorf("write %s: %v", k, err)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	equalFields(t, "all writes kept", readAll(t, a, "app.yaml"), want)
}

func TestNotWritableByDefault(t *testing.T) {
	id := identity(t)
	a, root := newAdapter(t, Config{}, id)
	sopsConfig(t, root, "", id.Recipient().String())
	if a.Capabilities().Has(stores.CapWrite) {
		t.Fatal("write declared without writable: true")
	}
	_, err := write(t, a, "x.yaml", "k", gen(t))
	if !errors.Is(err, stores.ErrUnsupported) || !strings.Contains(err.Error(), "writable: true") {
		t.Errorf("write: %v", err)
	}
}

// filesStore configures a store from a list of files in separate
// directories, next to files that are not part of it.
func filesStore(t *testing.T, id *age.X25519Identity, writable bool) (*Adapter, map[string]string) {
	t.Helper()
	d1, d2 := t.TempDir(), t.TempDir()
	rcp := encOptions{recipients: []*age.X25519Recipient{id.Recipient()}}
	paths := map[string]string{
		"app.enc.env": filepath.Join(d1, "app.enc.env"),
		"creds":       filepath.Join(d2, "creds.yaml"),
		"other.yaml":  filepath.Join(d1, "other.yaml"),
	}
	for _, p := range []string{paths["app.enc.env"], paths["creds"]} {
		f := detect(p)
		doc := flatDoc(map[string]string{"K": gen(t)})
		if err := os.WriteFile(p, encryptFile(t, f, doc, rcp), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A SOPS file next to a listed one that is not in the list.
	if err := os.WriteFile(filepath.Join(d1, "unlisted.yaml"), encryptFile(t, FormatYAML, flatDoc(map[string]string{"K": gen(t)}), rcp), 0o600); err != nil {
		t.Fatal(err)
	}
	sopsConfig(t, d1, "", id.Recipient().String())
	opts := map[string]any{
		"age-identity": "env:X", "writable": writable, "watch": map[string]any{"interval": "20ms"},
		"files": []any{paths["app.enc.env"], map[string]any{"path": paths["creds"], "name": "creds"}, paths["other.yaml"]},
	}
	if writable {
		opts["recipients"] = []any{id.Recipient().String()}
	}
	cfg, err := ParseOptions("vault-files", opts)
	if err != nil {
		t.Fatal(err)
	}
	a, err := New("vault-files", cfg, resolverFor(id))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a, paths
}

func TestFilesStore(t *testing.T) {
	id := identity(t)
	a, paths := filesStore(t, id, true)
	ctx := t.Context()

	// List names exactly the listed files that exist.
	ms, err := a.List(ctx, stores.Ref{Scheme: "vault-files"})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, m := range ms {
		names = append(names, m.Ref.Path)
		if m.Labels["sops.path"] != paths[m.Ref.Path] {
			t.Errorf("%s: sops.path = %q", m.Ref.Path, m.Labels["sops.path"])
		}
		if _, ok := m.Labels["sops.root"]; ok {
			t.Errorf("%s: sops.root set for a files store", m.Ref.Path)
		}
	}
	if !slices.Equal(names, []string{"app.enc.env", "creds"}) {
		t.Errorf("List = %v", names)
	}
	if ms, _ := a.List(ctx, stores.Ref{Scheme: "vault-files", Path: "cr*"}); len(ms) != 1 || ms[0].Ref.Path != "creds" {
		t.Errorf("glob List = %v", ms)
	}
	// The format comes from the file's name, not the reference name.
	if s := readAll(t, a, "creds"); len(s) != 1 {
		t.Errorf("creds = %v", s)
	}
	for _, p := range []string{"unlisted.yaml", "creds.yaml", "x/../creds"} {
		if _, err := a.Read(ctx, ref(p)); !errors.Is(err, stores.ErrNotFound) && !errors.Is(err, stores.ErrInvalidRef) {
			t.Errorf("Read %s: %v", p, err)
		}
	}

	// Watch reports each file on its own.
	wctx, cancel := t.Context(), func() {}
	defer cancel()
	ch, err := a.Watch(wctx, stores.Ref{Scheme: "vault-files"})
	if err != nil {
		t.Fatal(err)
	}

	// An update rewrites the file in place: same inode, so a session's
	// mount over it keeps hiding it.
	before, _ := os.Stat(paths["app.enc.env"])
	v := gen(t)
	mustWrite(t, a, "app.enc.env", "NEW", v)
	after, _ := os.Stat(paths["app.enc.env"])
	if !os.SameFile(before, after) {
		t.Error("an update replaced the file instead of rewriting it in place")
	}
	if got := readAll(t, a, "app.enc.env"); got["NEW"] != v {
		t.Error("written value not read back")
	}
	entries, _ := os.ReadDir(filepath.Dir(paths["app.enc.env"]))
	for _, e := range entries {
		if strings.Contains(e.Name(), ".scrim-") {
			t.Errorf("staged copy %s left behind", e.Name())
		}
	}
	select {
	case c := <-ch:
		if c.Ref.Path != "app.enc.env" || c.Kind != stores.Changed {
			t.Errorf("change = %+v", c)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("write not reported by watch")
	}

	// A listed file that does not exist yet is created from .sops.yaml.
	mustWrite(t, a, "other.yaml", "k", v)
	if got := readAll(t, a, "other.yaml"); got["k"] != v {
		t.Error("created file not read back")
	}
	// A name that is not listed is refused.
	if _, err := write(t, a, "unlisted.yaml", "k", v); !errors.Is(err, stores.ErrPermission) {
		t.Errorf("write to an unlisted file: %v", err)
	}
}

func TestFilesHomeAndEnvironment(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	cfg, err := ParseOptions("s", map[string]any{"age-identity": "env:X", "files": "~/secrets/app.enc.env, " + filepath.Join(home, "b.yaml")})
	if err != nil {
		t.Fatal(err)
	}
	want := []FileEntry{{Name: "app.enc.env", Path: filepath.Join(home, "secrets", "app.enc.env")}, {Name: "b.yaml", Path: filepath.Join(home, "b.yaml")}}
	if !slices.Equal(cfg.Files, want) {
		t.Errorf("Files = %+v, want %+v", cfg.Files, want)
	}
	// A listed file's directory must exist at start-up.
	if _, err := New("s", cfg, nil); err == nil || !strings.Contains(err.Error(), "app.enc.env") {
		t.Errorf("missing directory: %v", err)
	}
}

// fileKey is the data key of a SOPS file, as one of its recipients opens it.
func fileKey(t *testing.T, f Format, b []byte, id *age.X25519Identity) []byte {
	t.Helper()
	_, meta, err := parseDoc(f, b)
	if err != nil {
		t.Fatal(err)
	}
	md, err := parseMetadata(meta)
	if err != nil {
		t.Fatal(err)
	}
	k, err := dataKey(&md, []age.Identity{id})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// noneReadable fails when the identity reads the value from any file under
// dir, or a file holds it in clear.
func noneReadable(t *testing.T, dir string, id *age.X25519Identity, v string) {
	t.Helper()
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, _ := os.ReadFile(p)
		if bytes.Contains(b, []byte(v)) {
			t.Errorf("%s holds the value in clear", p)
		}
		for _, k := range readsValue(b, detect(p), id, v) {
			t.Errorf("%s#%s: the extra key reads the value", p, k)
		}
		return nil
	})
}

// readsValue returns the fields of a SOPS file the identity opens that hold
// v; a file it cannot open gives none.
func readsValue(b []byte, f Format, id *age.X25519Identity, v string) []string {
	data, meta, err := parseDoc(f, b)
	if err != nil {
		return nil
	}
	md, err := parseMetadata(meta)
	if err != nil {
		return nil
	}
	key, err := dataKey(&md, []age.Identity{id})
	if err != nil {
		return nil
	}
	fields, _ := decrypt(data, &md, key, "")
	var out []string
	for k, got := range fields {
		if got.Equal(secret.FromString(v)) {
			out = append(out, k)
		}
	}
	return out
}

// A session that can write a .sops.yaml or a store file must not get a
// secret scrim writes: scrim encrypts only to the store's recipients.
func TestWriteRefusesInjectedRecipients(t *testing.T) {
	id, attacker := identity(t), identity(t)
	both := id.Recipient().String() + "," + attacker.Recipient().String()
	store := func(t *testing.T) (*Adapter, string, string) {
		parent := t.TempDir()
		root := filepath.Join(parent, "store")
		if err := os.MkdirAll(filepath.Join(root, "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
		a, _ := newAdapter(t, Config{Root: root, Writable: true}, id)
		return a, parent, root
	}
	refused := func(t *testing.T, a *Adapter, dir, path string) {
		t.Helper()
		p := filepath.Join(dir, filepath.FromSlash(path))
		before, _ := os.ReadFile(p)
		v := gen(t)
		_, err := write(t, a, path, "k", v)
		if !errors.Is(err, stores.ErrPermission) || !strings.Contains(err.Error(), attacker.Recipient().String()) {
			t.Errorf("write %s: %v, want a permission error naming the extra recipient", path, err)
		}
		assertNoLeak(t, err, v)
		if after, _ := os.ReadFile(p); !bytes.Equal(before, after) {
			t.Errorf("write %s changed the file", path)
		}
		noneReadable(t, dir, attacker, v)
	}

	t.Run("recipient injected into .sops.yaml", func(t *testing.T) {
		a, parent, root := store(t)
		// The .sops.yaml above the root, which the session can write.
		sopsConfig(t, parent, "", both)
		refused(t, a, root, "new.yaml")
	})
	t.Run("closer .sops.yaml in a subdirectory", func(t *testing.T) {
		a, _, root := store(t)
		sopsConfig(t, root, "", id.Recipient().String())
		sopsConfig(t, filepath.Join(root, "sub"), "", both)
		mustWrite(t, a, "fine.yaml", "k", gen(t))
		refused(t, a, root, "sub/new.yaml")
	})
	t.Run("file planted with an extra recipient", func(t *testing.T) {
		a, _, root := store(t)
		put(t, root, "app.yaml", encryptFile(t, FormatYAML, flatDoc(map[string]string{"k": gen(t)}),
			encOptions{recipients: []*age.X25519Recipient{id.Recipient(), attacker.Recipient()}}))
		refused(t, a, root, "app.yaml")
	})
	t.Run("listed file created first by the session", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "later.env")
		cfg, err := ParseOptions("vault-files", map[string]any{
			"age-identity": "env:X", "writable": true, "files": []any{p},
			"recipients": []any{id.Recipient().String()},
		})
		if err != nil {
			t.Fatal(err)
		}
		a, err := New("vault-files", cfg, resolverFor(id))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = a.Close() })
		// The file did not exist when the session started, so it was not
		// hidden: the session creates it, encrypted to its own key too.
		put(t, dir, "later.env", encryptFile(t, FormatDotenv, flatDoc(map[string]string{"X": gen(t)}),
			encOptions{recipients: []*age.X25519Recipient{id.Recipient(), attacker.Recipient()}}))
		refused(t, a, dir, "later.env")
	})
}

// A file planted with only the store's recipients, but by someone who knows
// its data key, does not protect what scrim writes into it: every write
// encrypts the file under a new data key.
func TestWriteReplacesAPlantedDataKey(t *testing.T) {
	id := identity(t)
	for _, f := range []Format{FormatYAML, FormatJSON, FormatDotenv, FormatINI} {
		t.Run(string(f), func(t *testing.T) {
			a, root := writable(t, f, id)
			doc := flatDoc(map[string]string{"x": gen(t)})
			if f == FormatINI {
				doc = newMap()
				doc.set("DEFAULT", newMap())
				doc.set("app", flatDoc(map[string]string{"x": gen(t)}))
			}
			name := "planted." + string(f)
			put(t, root, name, encryptFile(t, f, doc, encOptions{recipients: []*age.X25519Recipient{id.Recipient()}}))
			before, _ := os.ReadFile(filepath.Join(root, name))
			known := fileKey(t, f, before, id) // the planter made it

			field := "token"
			if f == FormatINI {
				field = "app/token"
			}
			v := gen(t)
			mustWrite(t, a, name, field, v)
			after, _ := os.ReadFile(filepath.Join(root, name))
			if bytes.Equal(fileKey(t, f, after, id), known) {
				t.Fatal("the write kept the planted data key")
			}
			_, meta, _ := parseDoc(f, after)
			md, _ := parseMetadata(meta)
			data, _, _ := parseDoc(f, after)
			if got, err := decrypt(data, &md, known, ""); err == nil {
				t.Errorf("the planted data key opens the file: %d fields", len(got))
			}
			if got := readAll(t, a, name); got[field] != v || len(got) != 2 {
				t.Errorf("after the write: fields %v", sortedKeys(got))
			}
		})
	}
}

func TestRecipientsOption(t *testing.T) {
	id := identity(t)
	for _, c := range []struct {
		opts map[string]any
		want string
	}{
		{map[string]any{"writable": true}, "option recipients is required"},
		{map[string]any{"writable": true, "recipients": "ssh-ed25519 AAAA"}, "not an age X25519 recipient"},
	} {
		c.opts["age-identity"] = "env:X"
		c.opts["root"] = t.TempDir()
		if _, err := ParseOptions("s", c.opts); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.opts, err, c.want)
		}
	}
	cfg, err := ParseOptions("s", map[string]any{"age-identity": "env:X", "root": t.TempDir(), "writable": true,
		"recipients": " " + id.Recipient().String() + " ,"})
	if err != nil || !slices.Equal(cfg.Recipients, []string{id.Recipient().String()}) {
		t.Errorf("comma-separated recipients: %v %v", cfg.Recipients, err)
	}
	if _, err := New("s", Config{Root: t.TempDir(), Writable: true, AgeIdentity: "env:X"}, nil); err == nil {
		t.Error("New accepted a writable store without recipients")
	}
}

// A reference never reaches a file, or a .sops.yaml, outside the store: not
// with .. segments, not as an absolute path, not through a symlink that
// leaves the root.
func TestWriteStaysInsideTheStore(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	id := identity(t)
	a, root := writable(t, FormatAuto, id)
	outside := t.TempDir()
	// A .sops.yaml outside the root that must never be read: it does not
	// parse, so reading it would fail the write with its path.
	put(t, outside, ".sops.yaml", []byte("creation_rules: [unclosed\n"))
	planted := encryptFile(t, FormatYAML, flatDoc(map[string]string{"k": gen(t)}), encOptions{recipients: []*age.X25519Recipient{id.Recipient()}})
	put(t, outside, "planted.yaml", planted)
	if err := os.Symlink(outside, filepath.Join(root, "out")); err != nil {
		t.Fatal(err)
	}
	// A directory inside the root whose .sops.yaml links out of it.
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, ".sops.yaml"), filepath.Join(root, "sub", ".sops.yaml")); err != nil {
		t.Fatal(err)
	}
	snapshot := func() map[string]string {
		m := map[string]string{}
		entries, _ := os.ReadDir(outside)
		for _, e := range entries {
			b, _ := os.ReadFile(filepath.Join(outside, e.Name()))
			m[e.Name()] = string(b)
		}
		return m
	}
	before := snapshot()
	v := gen(t)
	for _, p := range []string{
		"../x.yaml", "a/../../x.yaml", filepath.ToSlash(filepath.Join(outside, "abs.yaml")),
		"out/new.yaml", "out/planted.yaml", "out/sub/new.yaml", "sub/new.yaml",
	} {
		// The reference as a caller may build it, not normalised by a parser.
		r := stores.Ref{Scheme: "vault-files", Path: p}
		_, err := a.Write(t.Context(), r, map[string]secret.Value{"k": secret.FromString(v)}, stores.WriteOptions{})
		if err == nil {
			t.Errorf("write %s: accepted", p)
			continue
		}
		if strings.Contains(err.Error(), "does not parse") {
			t.Errorf("write %s reached outside the root: %v", p, err)
		}
		assertNoLeak(t, err, v)
	}
	for _, p := range []string{"../x.yaml", filepath.ToSlash(filepath.Join(outside, "planted.yaml")), "out/planted.yaml"} {
		if _, err := a.Read(t.Context(), stores.Ref{Scheme: "vault-files", Path: p}); err == nil {
			t.Errorf("read %s: accepted", p)
		}
	}
	if after := snapshot(); !maps.Equal(before, after) {
		t.Errorf("files outside the root changed: %v", slices.Sorted(maps.Keys(after)))
	}
}
