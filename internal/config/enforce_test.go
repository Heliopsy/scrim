// SPDX-License-Identifier: AGPL-3.0-only

package config_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/config"
)

// enforceWorld is a registry with the settings the enforce tests lock: a
// policy section and a stores collection, plus a repository with a .git.
type enforceWorld struct {
	*world
	def    config.Key[string]
	rules  config.Key[string]
	stores config.Collection
	repo   string
}

func newEnforceWorld(t *testing.T) *enforceWorld {
	t.Helper()
	r := config.NewRegistry()
	config.RegisterBuiltins(r)
	dir := t.TempDir()
	w := &enforceWorld{world: &world{t: t, reg: r, dir: dir, sysDir: filepath.Join(dir, "etc"),
		environ: []string{"HOME=" + filepath.Join(dir, "home")}}}
	w.level = config.MustRegisterIn(r, config.Spec[string]{Key: "log.level", Default: "info",
		Enum: []string{"debug", "info", "warn", "error"}, Description: "Minimum level of log records."})
	w.def = config.MustRegisterIn(r, config.Spec[string]{Key: "policy.default", Default: "deny",
		Enum: []string{"deny", "ask", "allow"}, Weakening: true, Description: "Default decision."})
	w.rules = config.MustRegisterIn(r, config.Spec[string]{Key: "policy.rules-file", Description: "Rules file."})
	var err error
	if w.stores, err = config.RegisterCollectionIn(r, config.CollectionSpec{Key: "stores", Description: "Stores.",
		RequiredFields: []string{"kind"}}); err != nil {
		t.Fatal(err)
	}
	w.repo = filepath.Join(dir, "repo")
	if err := os.MkdirAll(filepath.Join(w.repo, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	return w
}

// session builds the configuration of a session started in the
// repository, as scrim run and the daemon do.
func (w *enforceWorld) session() (*config.Config, error) {
	w.t.Helper()
	s, err := config.ResolveSession(nil, envOf(w.environ), w.repo, w.sysDir)
	if err != nil {
		w.t.Fatal(err)
	}
	return config.Build(s.Options(w.opts()))
}

func (w *enforceWorld) mustSession() *config.Config {
	w.t.Helper()
	c, err := w.session()
	if err != nil {
		w.t.Fatal(err)
	}
	return c
}

func lockWarning(c *config.Config, key, by string) bool {
	return slices.ContainsFunc(c.Warnings(), func(x config.Warning) bool {
		return x.Key == key && strings.Contains(x.Message, "enforces") && strings.Contains(x.Message, by)
	})
}

func storeNames(k config.Collection, c *config.Config) []string {
	var out []string
	for _, i := range k.Get(c) {
		out = append(out, i.Name)
	}
	return out
}

// Scenario "Repository configuration wins by default".
func TestEnforceDefaultRepositoryWins(t *testing.T) {
	w := newEnforceWorld(t)
	w.file("home/.config/scrim/config.yaml", header+"policy:\n  default: ask\n")
	w.file("repo/.scrim.yaml", header+"policy:\n  default: allow\n")
	c := w.mustSession()
	if got := w.def.Get(c); got != "allow" {
		t.Fatalf("policy.default %s, want the repository's allow", got)
	}
	if len(c.Warnings()) != 0 {
		t.Fatalf("warnings without enforce: %v", c.Warnings())
	}
}

// Scenario "User configuration locks policy.default" and "Repository
// attempt warns".
func TestEnforceUserLocksPolicyDefault(t *testing.T) {
	w := newEnforceWorld(t)
	user := w.file("home/.config/scrim/config.yaml", header+"enforce: [policy.default]\npolicy:\n  default: ask\n")
	w.file("repo/.scrim.yaml", header+"policy:\n  default: allow\nlog:\n  level: debug\n")
	c := w.mustSession()
	if got := w.def.Get(c); got != "ask" {
		t.Fatalf("policy.default %s, want the user's locked ask", got)
	}
	if !lockWarning(c, "policy.default", user) {
		t.Fatalf("no warning naming policy.default and %s: %v", user, c.Warnings())
	}
	if got := w.level.Get(c); got != "debug" {
		t.Errorf("log.level %s: an unlocked setting stays the repository's", got)
	}
	// A lock without a value pins the default.
	w.file("home/.config/scrim/config.yaml", header+"enforce: [policy.default]\n")
	if got := w.def.Get(w.mustSession()); got != "deny" {
		t.Errorf("policy.default %s, want the built-in deny the user locked", got)
	}
}

// Locking a section or a collection covers everything below it: the
// repository's rules file and stores are ignored.
func TestEnforceSectionsAndCollections(t *testing.T) {
	w := newEnforceWorld(t)
	user := w.file("home/.config/scrim/config.yaml", header+"enforce: [policy, stores.vault]\n"+
		"stores:\n  vault:\n    kind: openbao\n")
	w.file("repo/.scrim.yaml", header+"policy:\n  rules-file: /repo/allow-all.yaml\n  default: allow\n"+
		"stores:\n  vault:\n    kind: file\n  repo:\n    kind: file\n")
	c := w.mustSession()
	if w.rules.Get(c) != "" || w.def.Get(c) != "deny" {
		t.Fatalf("policy from the repository: rules-file %q, default %s", w.rules.Get(c), w.def.Get(c))
	}
	for _, k := range []string{"policy.rules-file", "policy.default", "stores.vault.kind"} {
		if !lockWarning(c, k, user) {
			t.Errorf("no warning for %s: %v", k, c.Warnings())
		}
	}
	got := map[string]string{}
	for _, i := range w.stores.Get(c) {
		got[i.Name], _ = i.Fields["kind"].(string)
	}
	if got["vault"] != "openbao" || got["repo"] != "file" {
		t.Fatalf("stores %v: want the user's vault kept and the repository's own store added", got)
	}
	// Locking the collection keeps every store of the repository out.
	w.file("home/.config/scrim/config.yaml", header+"enforce: [stores]\n")
	if names := storeNames(w.stores, w.mustSession()); len(names) != 0 {
		t.Fatalf("stores %v with the collection locked", names)
	}
}

// A lower layer cannot unlock: its own enforce list only binds the layers
// below it.
func TestEnforceCannotBeUnlocked(t *testing.T) {
	w := newEnforceWorld(t)
	w.file("home/.config/scrim/config.yaml", header+"enforce: [policy.default]\npolicy:\n  default: ask\n")
	w.file("repo/.scrim.yaml", header+"enforce: []\npolicy:\n  default: allow\n")
	w.file("repo/.scrim.local.yaml", header+"enforce: [log.level]\npolicy:\n  default: allow\n")
	if got := w.def.Get(w.mustSession()); got != "ask" {
		t.Fatalf("policy.default %s, want the user's ask", got)
	}
}

// Scenario "System lock beats the user configuration": the system file is
// read for its enforce list even while a user file shadows it, and only
// the settings it locks apply from it.
func TestEnforceSystemBeatsUser(t *testing.T) {
	w := newEnforceWorld(t)
	sys := w.file("etc/config.yaml", header+"enforce: [policy.default]\npolicy:\n  default: deny\nlog:\n  level: error\n")
	w.file("home/.config/scrim/config.yaml", header+"policy:\n  default: allow\n")
	c := w.build()
	if got := w.def.Get(c); got != "deny" {
		t.Fatalf("policy.default %s, want the system's locked deny", got)
	}
	if !lockWarning(c, "policy.default", sys) {
		t.Fatalf("no warning naming the system file: %v", c.Warnings())
	}
	if got := w.level.Get(c); got != "info" {
		t.Errorf("log.level %s: the shadowed system file's unlocked settings must not apply", got)
	}
	// The user cannot loosen it for a repository either.
	w.file("repo/.scrim.yaml", header+"policy:\n  default: allow\n")
	if got := w.def.Get(w.mustSession()); got != "deny" {
		t.Errorf("policy.default %s in a session, want the system's deny", got)
	}
	// Nor the user's own lock.
	w.file("home/.config/scrim/config.yaml", header+"enforce: [policy.default]\npolicy:\n  default: allow\n")
	if got := w.def.Get(w.build()); got != "deny" {
		t.Errorf("policy.default %s, want the system's deny over the user's lock", got)
	}
}

// A shadowed system file without enforce changes nothing, broken or not.
func TestEnforceShadowedSystemFileWithoutEnforce(t *testing.T) {
	w := newEnforceWorld(t)
	w.file("etc/config.yaml", header+"policy:\n  default: allow\nnot-a-setting: 1\n")
	user := w.file("home/.config/scrim/config.yaml", header+"log:\n  level: warn\n")
	c := w.build()
	if w.def.Get(c) != "deny" || !slices.Equal(c.Files(), []string{user}) {
		t.Fatalf("default %s, files %v: the shadowed system file must not be read", w.def.Get(c), c.Files())
	}
}

func TestEnforceRejectsUnknownKeys(t *testing.T) {
	w := newEnforceWorld(t)
	w.file("home/.config/scrim/config.yaml", header+"enforce: [policy.defualt, policy, stores.vault.token, \"\"]\n")
	_, err := w.session()
	if err == nil || !strings.Contains(err.Error(), "policy.defualt names no setting") {
		t.Fatalf("unknown enforce key: %v", err)
	}
	if strings.Contains(err.Error(), "stores.vault.token names") || strings.Contains(err.Error(), "policy names") {
		t.Fatalf("a valid entry was refused: %v", err)
	}
	w.file("home/.config/scrim/config.yaml", header+"enforce: policy\n")
	if _, err := w.session(); err == nil || !strings.Contains(err.Error(), "must be a list") {
		t.Fatalf("enforce as a string: %v", err)
	}
}
