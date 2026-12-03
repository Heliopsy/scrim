// SPDX-License-Identifier: AGPL-3.0-only

package config_test

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/config"
)

// abs turns a slash path into an absolute path of this platform: itself on
// Unix, on drive C: on Windows.
func abs(p string) string {
	if runtime.GOOS == "windows" {
		return `C:` + filepath.FromSlash(p)
	}
	return p
}

func TestExpandPath(t *testing.T) {
	env := map[string]string{
		"HOME":            abs("/home/u"),
		"PROJ":            abs("/srv/proj"),
		"EMPTY":           "",
		"REL":             "rel/dir",
		"XDG_STATE_HOME":  "relative/state",
		"XDG_DATA_HOME":   abs("/data"),
		"XDG_RUNTIME_DIR": abs("/run/user/1000"),
	}
	ok := []struct{ in, want string }{
		{"~", "/home/u"},
		{"~/.config/scrim/secrets", "/home/u/.config/scrim/secrets"},
		{"${HOME}/x", "/home/u/x"},
		{"${PROJ}/a//b/", "/srv/proj/a/b"},
		{"${XDG_CONFIG_HOME}/sops/age/keys.txt", "/home/u/.config/sops/age/keys.txt"}, // unset: default
		{"${XDG_STATE_HOME}/scrim", "/home/u/.local/state/scrim"},                     // relative: default
		{"${XDG_DATA_HOME}/scrim", "/data/scrim"},
		{"${XDG_CACHE_HOME}", "/home/u/.cache"},
		{"${XDG_RUNTIME_DIR}/scrim/api.sock", "/run/user/1000/scrim/api.sock"},
	}
	for _, tc := range ok {
		got, changed, err := config.ExpandPath(tc.in, env)
		want := filepath.Clean(abs(tc.want))
		if err != nil || got != want || !changed {
			t.Errorf("ExpandPath(%q) = %q, %v, %v; want %q, true, nil", tc.in, got, changed, err, want)
		}
	}
	unchanged := []string{"/etc/scrim/x", "relative/x", "/a/$HOME/b", "/a/$/b", "~user/x", "/a/~/b", ""}
	for _, in := range unchanged {
		got, changed, err := config.ExpandPath(in, env)
		if err != nil || got != in || changed {
			t.Errorf("ExpandPath(%q) = %q, %v, %v; want it unchanged", in, got, changed, err)
		}
	}
	bad := []struct{ in, msg string }{
		{"${NOPE}/x", "${NOPE} is not set"},
		{"${EMPTY}/x", "${EMPTY} is empty"},
		{"${REL}/x", "not an absolute path"},
		{"${env:PROJ}/x", "write ${PROJ}"},
		{"${1BAD}/x", "not a valid environment variable name"},
		{"${PROJ/x", "without a closing }"},
	}
	for _, tc := range bad {
		got, _, err := config.ExpandPath(tc.in, env)
		if err == nil || !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("ExpandPath(%q) = %q, %v; want an error containing %q", tc.in, got, err, tc.msg)
		}
	}
	for _, in := range []string{"~/x", "${XDG_CONFIG_HOME}/x"} {
		if _, _, err := config.ExpandPath(in, map[string]string{}); err == nil || !strings.Contains(err.Error(), "HOME") {
			t.Errorf("ExpandPath(%q) without HOME: %v, want an error naming HOME", in, err)
		}
	}
	if _, _, err := config.ExpandPath("${XDG_RUNTIME_DIR}/x", map[string]string{"HOME": abs("/home/u")}); err == nil {
		t.Error("an unset XDG_RUNTIME_DIR expanded; it has no default")
	}
}

// pathWorld registers path settings and a store-like collection next to the
// standard world.
type pathWorld struct {
	*world
	root     config.Key[string]
	files    config.Key[[]string]
	keyFile  config.Key[string]
	adminURL config.Key[string]
	plain    config.Key[string]
	ref      config.Key[config.SecretRef]
	stores   config.Collection
}

func newPathWorld(t *testing.T) *pathWorld {
	t.Helper()
	w := &pathWorld{world: newWorld(t)}
	r := w.reg
	w.root = config.MustRegisterIn(r, config.Spec[string]{
		Key: "policy.rules-file", Path: true, Flag: true, Description: "Rules file.",
		Validate: func(s string) error {
			if s != "" && !filepath.IsAbs(s) {
				return errors.New("must be an absolute path")
			}
			return nil
		},
	})
	w.files = config.MustRegisterIn(r, config.Spec[[]string]{
		Key: "catalog.files", Path: true, Description: "Catalog files.",
	})
	w.keyFile = config.MustRegisterIn(r, config.Spec[string]{
		Key: "nats.credentials-file", KeyMaterial: true, Description: "Credentials file.",
	})
	w.adminURL = config.MustRegisterIn(r, config.Spec[string]{
		Key: "admin.url", Path: true, PathPrefix: "unix:", Description: "Admin address.",
	})
	w.plain = config.MustRegisterIn(r, config.Spec[string]{
		Key: "audit.label", Description: "Not a path.",
	})
	w.ref = config.MustRegisterIn(r, config.Spec[config.SecretRef]{
		Key: "admin.token", Description: "Admin token.",
	})
	var err error
	w.stores, err = config.RegisterCollectionIn(r, config.CollectionSpec{
		Key: "vaults", Description: "Vaults.", RequiredFields: []string{"kind"},
		SecretFields:      []string{"age-identity", "token"},
		KeyMaterialFields: []string{"root"},
		PathFields:        []string{"tls.ca-file", "listen", "dirs"},
		PathPrefixes:      map[string]string{"listen": "unix:"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *pathWorld) home() string { return filepath.Join(w.dir, "home") }

func TestBuildExpandsPathSettings(t *testing.T) {
	w := newPathWorld(t)
	w.setenv("PROJ="+abs("/srv/proj"), "XDG_RUNTIME_DIR="+abs("/run/user/1000"))
	p := w.file("c.yaml", header+
		"policy.rules-file: ~/rules.yaml\n"+
		"catalog.files: ['${PROJ}/catalog.yaml', /etc/scrim/catalog.yaml]\n"+
		"nats.credentials-file: ${XDG_CONFIG_HOME}/nats/creds\n"+
		"admin.url: unix:${XDG_RUNTIME_DIR}/scrim/admin.sock\n"+
		"audit.label: ~/${HOME}\n")
	c := w.build(p)

	if got, want := w.root.Get(c), filepath.Join(w.home(), "rules.yaml"); got != want {
		t.Errorf("policy.rules-file = %q, want %q", got, want)
	}
	if got := w.files.Get(c); !slices.Equal(got, []string{abs("/srv/proj/catalog.yaml"), "/etc/scrim/catalog.yaml"}) {
		t.Errorf("catalog.files = %q", got)
	}
	if got, want := w.keyFile.Get(c), filepath.Join(w.home(), ".config/nats/creds"); got != want {
		t.Errorf("nats.credentials-file = %q, want %q", got, want)
	}
	if got := w.adminURL.Get(c); got != "unix:"+abs("/run/user/1000/scrim/admin.sock") {
		t.Errorf("admin.url = %q", got)
	}
	if got := w.plain.Get(c); got != "~/${HOME}" {
		t.Errorf("a setting that is not a path was expanded: %q", got)
	}
	if got := source(t, c, "policy.rules-file"); !strings.HasPrefix(got, "file:"+p) {
		t.Errorf("source = %q, want the file", got)
	}

	exp := c.ExpandedPaths()
	var keys []string
	for _, e := range exp {
		keys = append(keys, e.Key)
		if e.Key == "policy.rules-file" && (e.Written != "~/rules.yaml" || e.Value != filepath.Join(w.home(), "rules.yaml") || !strings.HasPrefix(e.Source, "file:")) {
			t.Errorf("expanded entry = %+v", e)
		}
	}
	if want := []string{"admin.url", "catalog.files", "nats.credentials-file", "policy.rules-file"}; !slices.Equal(keys, want) {
		t.Errorf("ExpandedPaths keys = %q, want %q", keys, want)
	}

	var own []string
	for _, o := range c.OwnPaths() {
		own = append(own, o.Path)
	}
	if want := filepath.Join(w.home(), ".config/nats/creds"); !slices.Contains(own, want) {
		t.Errorf("OwnPaths %q lack the expanded key-material path %q", own, want)
	}
}

func TestBuildExpandsPathsFromEnvAndFlags(t *testing.T) {
	w := newPathWorld(t)
	w.setenv("SCRIM_CATALOG_FILES=~/a.yaml,${HOME}/b.yaml")
	w.parseFlags("--policy-rules-file", "${HOME}/flag.yaml")
	c := w.build()
	if got, want := w.root.Get(c), filepath.Join(w.home(), "flag.yaml"); got != want {
		t.Errorf("flag value = %q, want %q", got, want)
	}
	if got := w.files.Get(c); !slices.Equal(got, []string{filepath.Join(w.home(), "a.yaml"), filepath.Join(w.home(), "b.yaml")}) {
		t.Errorf("env list = %q", got)
	}
}

func TestBuildPathExpansionErrorsNameTheSetting(t *testing.T) {
	w := newPathWorld(t)
	p := w.file("c.yaml", header+"policy.rules-file: ${SCRIM_TEST_UNSET}/rules.yaml\n")
	err := w.buildErr(p)
	mustContain(t, err.Error(), "policy.rules-file", "file:"+p+":3", "${SCRIM_TEST_UNSET} is not set")

	w = newPathWorld(t)
	w.setenv("SCRIM_VAULTS_LOCAL_ROOT=${SCRIM_TEST_UNSET}")
	p = w.file("c.yaml", header+"vaults:\n  local:\n    kind: file\n    root: /srv/secrets\n")
	err = w.buildErr(p)
	mustContain(t, err.Error(), "vaults.local.root", "env:SCRIM_VAULTS_LOCAL_ROOT", "${SCRIM_TEST_UNSET} is not set")

	w = newPathWorld(t)
	w.setenv("REL=relative")
	p = w.file("c.yaml", header+"catalog.files: ['${REL}/c.yaml']\n")
	mustContain(t, w.buildErr(p).Error(), "catalog.files", "item 1", "not an absolute path")
}

func TestBuildExpandsCollectionPathFields(t *testing.T) {
	w := newPathWorld(t)
	w.setenv("XDG_RUNTIME_DIR="+abs("/run/user/1000"), "SCRIM_VAULTS_SOPS_ROOT=${HOME}/env-root")
	keyPath := w.file("home/.config/sops/age/keys.txt", "test-identity-generated-at-runtime\n")
	p := w.file("c.yaml", header+
		"vaults:\n"+
		"  sops:\n"+
		"    kind: sops\n"+
		"    root: ~/file-root\n"+
		"    age-identity: file:${XDG_CONFIG_HOME}/sops/age/keys.txt\n"+
		"    token: env:HOME\n"+
		"    tls: {ca-file: '~/ca.pem'}\n"+
		"    listen: unix:${XDG_RUNTIME_DIR}/db.sock\n"+
		"    dirs: ['~/a', /b]\n"+
		"    note: ~/not-a-path\n"+
		"  tcp:\n"+
		"    kind: db\n"+
		"    listen: 127.0.0.1:5432\n")
	c := w.build(p)
	insts := w.stores.Get(c)
	if len(insts) != 2 {
		t.Fatalf("instances = %d", len(insts))
	}
	sops, tcp := insts[0], insts[1]
	checks := map[string]string{
		"root":         filepath.Join(w.home(), "env-root"), // the environment overrides the file, then expands
		"age-identity": "file:" + keyPath,
		"token":        "env:HOME",
		"tls.ca-file":  filepath.Join(w.home(), "ca.pem"),
		"listen":       "unix:" + abs("/run/user/1000/db.sock"),
		"note":         "~/not-a-path",
	}
	for f, want := range checks {
		if got := sops.String(f); got != want {
			t.Errorf("vaults.sops.%s = %q, want %q", f, got, want)
		}
	}
	if got, _ := sops.Field("dirs"); !slices.Equal(got.([]any), []any{filepath.Join(w.home(), "a"), "/b"}) {
		t.Errorf("vaults.sops.dirs = %v", got)
	}
	if got := tcp.String("listen"); got != "127.0.0.1:5432" {
		t.Errorf("a host:port listen changed: %q", got)
	}
	if v, ok := c.SecretAt("vaults.sops.age-identity"); !ok || v.IsZero() {
		t.Error("the expanded file: reference did not resolve")
	}
	var own []string
	for _, o := range c.OwnPaths() {
		own = append(own, o.Path)
	}
	for _, want := range []string{filepath.Join(w.home(), "env-root"), keyPath} {
		if !slices.Contains(own, want) {
			t.Errorf("OwnPaths %q lack %q", own, want)
		}
	}
}

func TestBuildExpandsOnlyTheFilePathOfSecretReferences(t *testing.T) {
	w := newPathWorld(t)
	tokPath := w.file("home/tok", "generated-token-value-0123456789\n")
	w.setenv("SCRIM_TEST_TOKEN=${HOME}")
	p := w.file("c.yaml", header+"admin.token: file:~/tok\nstores.openbao.token: env:SCRIM_TEST_TOKEN\nstores.infisical.client-secret: ~/literal-${HOME}\n")
	c := w.build(p)
	if e, _ := c.Entry("admin.token"); e.Value.(config.SecretRef) != config.SecretRef("file:"+tokPath) {
		t.Errorf("admin.token = %v, want file:%s", e.Value, tokPath)
	}
	if v, ok := c.Secret(w.ref); !ok || v.IsZero() {
		t.Error("admin.token did not resolve from the expanded path")
	}
	// An env: reference keeps its syntax and its value is never expanded.
	v, ok := c.Secret(w.token)
	if !ok {
		t.Fatal("stores.openbao.token not resolved")
	}
	_ = v.Expose(func(b []byte) error {
		if string(b) != "${HOME}" {
			t.Error("the value of an env: reference was expanded")
		}
		return nil
	})
	// A literal is a value, not a path.
	if e, _ := c.Entry("stores.infisical.client-secret"); e.Value.(config.SecretRef) != "~/literal-${HOME}" {
		t.Error("a literal secret was expanded")
	}
	// ResolveRef expands a file: path the same way.
	if v, err := c.ResolveRef(context.Background(), "file:${HOME}/tok"); err != nil || v.IsZero() {
		t.Errorf("ResolveRef(file:${HOME}/tok) = %v", err)
	}
	if _, err := c.ResolveRef(context.Background(), "file:${SCRIM_TEST_UNSET}/tok"); err == nil {
		t.Error("ResolveRef with an unset variable succeeded")
	}
}

func TestPathExpansionUsesTheEnvironmentTheManagerStartedWith(t *testing.T) {
	w := newPathWorld(t)
	first := filepath.Join(w.dir, "first")
	t.Setenv("HOME", first)
	p := w.file("c.yaml", header+"policy.rules-file: ~/rules.yaml\n")
	opts := w.opts(p)
	opts.Environ = nil // the Manager freezes os.Environ()
	m, err := config.NewManager(opts, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", filepath.Join(w.dir, "second"))
	w.file("c.yaml", header+"policy.rules-file: ~/other.yaml\n")
	if res := m.Reload(context.Background(), "test"); !res.Applied {
		t.Fatalf("reload: %+v", res)
	}
	if got, want := w.root.Get(m.Current()), filepath.Join(first, "other.yaml"); got != want {
		t.Errorf("after reload policy.rules-file = %q, want %q (the start-up HOME)", got, want)
	}
	if st := m.Status(); len(st.ExpandedPaths) != 1 || st.ExpandedPaths[0].Value != filepath.Join(first, "other.yaml") {
		t.Errorf("status expanded paths = %+v", st.ExpandedPaths)
	}
}

func TestPathRegistrationRules(t *testing.T) {
	r := config.NewRegistry()
	if _, err := config.RegisterIn(r, config.Spec[int]{Key: "a.n", Path: true, Description: "x"}); err == nil {
		t.Error("Path on an int setting was accepted")
	}
	if _, err := config.RegisterIn(r, config.Spec[string]{Key: "a.s", PathPrefix: "unix:", Description: "x"}); err == nil {
		t.Error("PathPrefix without Path was accepted")
	}
	if _, err := config.RegisterCollectionIn(r, config.CollectionSpec{Key: "c1", Description: "x",
		SecretFields: []string{"key"}, PathFields: []string{"key"}}); err == nil {
		t.Error("a field that is both secret and a path was accepted")
	}
	if _, err := config.RegisterCollectionIn(r, config.CollectionSpec{Key: "c2", Description: "x",
		PathPrefixes: map[string]string{"listen": "unix:"}}); err == nil {
		t.Error("a path prefix for a field that is not a path field was accepted")
	}
	k := config.MustRegisterIn(r, config.Spec[string]{Key: "a.km", KeyMaterial: true, Description: "x"})
	if !k.Setting().Path {
		t.Error("a KeyMaterial setting is not a path")
	}
}
