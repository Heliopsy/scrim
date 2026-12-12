// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/heliopsy/scrim/internal/agentapi"
	"github.com/heliopsy/scrim/internal/catalog"
	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/fsperm"
	"github.com/heliopsy/scrim/internal/identity"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/mcpbroker"
	"github.com/heliopsy/scrim/internal/obs"
	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/secret"
	"github.com/heliopsy/scrim/internal/state"
	"github.com/heliopsy/scrim/internal/status"
	"github.com/heliopsy/scrim/internal/stores"
	"github.com/heliopsy/scrim/internal/stores/refresh"
	"github.com/heliopsy/scrim/internal/stores/storeconfig"
)

// Per-session configuration (docs/run.md, "Configuration per repository").
//
// One daemon serves `scrim run` sessions started from many repositories.
// The daemon itself runs on the user/global configuration; a session that
// names its repository's config files at mint gets a profile: that
// configuration layered over the daemon's, built by the daemon from the
// files themselves and cached by their content hash.
//
// What a profile changes, and how the single data plane snapshot carries it:
//
//   - Stores the repository adds are opened for the profile; their values
//     join the snapshot, so every session redacts them (redacting more is
//     safe), bound with the profile's catalog while the profile has
//     sessions.
//   - Catalog entries the repository adds bind its stores' secrets, and the
//     daemon's, under the profile's names and placeholders.
//   - Policy is per session. The profile's own rules (policy.rules-file,
//     policy.default) apply to its sessions only, the daemon's rules to the
//     others, and a guard denies the injection or restore of the profile's
//     secrets to any other session. Rules that name agent.session are
//     decided by the control plane, which verifies the session.
//   - Brokered MCP servers (mcp.servers) and the provider chain
//     (proxy.chain.*) of the profile serve its sessions.
//   - Its own paths are hidden from every session (GET /v1/own-paths).
//
// A profile outlives its sessions: once the daemon has seen a repository's
// configuration it keeps the profile loaded, hides its files and redacts
// its stores' values for every session, and stores the paths in state so a
// restarted daemon reloads it before any session starts. A profile without
// sessions (idle) binds nothing: its values are sent under a store name of
// their own that a guard denies every injection and restore. A profile is
// rebuilt when its files change and dropped when they go away.
//
// Everything else is daemon-wide: a profile that sets it to another value
// gets a warning at session start, and the daemon keeps its own value.

// profileFirstLoad bounds the wait for a profile's stores to load at mint.
const profileFirstLoad = 30 * time.Second

// profileGuardOps are the operations that use a value of the snapshot for
// a caller: only the sessions of the profile that holds the value may.
var profileGuardOps = []string{string(policy.ActionInject), string(policy.ActionRestore)}

// sessionProfiles holds the profiles the daemon knows.
type sessionProfiles struct {
	d *Daemon

	mu        sync.Mutex
	byHash    map[string]*sessionProfile
	bySession map[string]*sessionProfile
	// latest is the current profile (by hash) of each set of files (by
	// state.SessionConfigKey). A profile that is no set's latest is dropped
	// with its last session.
	latest map[string]string
}

type sessionProfile struct {
	id    string // short, from the hash; names rules and status rows
	hash  string
	key   string // state.SessionConfigKey(files)
	files []string
	cfg   *config.Config
	// own are the files the configuration reads secrets from, hidden from
	// every session.
	own []localapi.OwnPath

	// owned are the stores the profile adds, with their definitions.
	owned  map[string]map[string]any
	opened *storeconfig.Opened
	cancel context.CancelFunc

	cat *catalog.Catalog
	// names are the catalog entries the profile adds.
	names map[string]catalog.Binding
	// rules are the profile's own rules; nil when it has the daemon's.
	rules *policy.Config
	// chain says the profile sets proxy.chain.* differently.
	chain bool
	mcp   *mcpbroker.Broker

	warnings []string
	created  time.Time

	sessions map[string]bool
	pending  int
}

func newSessionProfiles(d *Daemon) *sessionProfiles {
	return &sessionProfiles{d: d, byHash: map[string]*sessionProfile{}, bySession: map[string]*sessionProfile{}, latest: map[string]string{}}
}

// Store implements ValueSource; the snapshot builder reads the profiles
// through eachSource.
func (sp *sessionProfiles) Store() string { return "scrim-session-profiles" }

// EachValue implements ValueSource. It emits nothing: see eachSource.
func (sp *sessionProfiles) EachValue(func(src refresh.Source, v secret.Value)) {}

// eachSource calls fn for every value source of every profile, with the
// catalog that binds it: for a profile in use its own stores, and the
// daemon's stores for the values its catalog names (keep); for an idle
// profile its own stores under a store name of their own, unbound, so their
// values are redacted and never used.
func (sp *sessionProfiles) eachSource(fn func(src ValueSource, cat *catalog.Catalog, keep func(catalog.Binding) bool)) {
	sp.mu.Lock()
	profiles := sp.inUseLocked()
	idle := sp.idleLocked()
	sp.mu.Unlock()
	for _, p := range idle {
		for _, r := range p.opened.Refreshers {
			fn(idleSource{ValueSource: r, store: idleStore(p)}, nil, nil)
		}
	}
	for _, p := range profiles {
		for _, r := range p.opened.Refreshers {
			fn(r, p.cat, nil)
		}
		if len(p.names) == 0 {
			continue
		}
		keep := func(bd catalog.Binding) bool { _, ok := p.names[bd.Name]; return ok && bd.Name != "" }
		for _, r := range sp.d.app.Refreshers {
			fn(r, p.cat, keep)
		}
	}
}

// inUseLocked lists the profiles with a session or a mint in progress, in
// a stable order.
func (sp *sessionProfiles) inUseLocked() []*sessionProfile {
	return sp.listLocked(func(p *sessionProfile) bool { return p.inUse() })
}

// idleLocked lists the profiles without a session, in a stable order.
func (sp *sessionProfiles) idleLocked() []*sessionProfile {
	return sp.listLocked(func(p *sessionProfile) bool { return !p.inUse() })
}

func (sp *sessionProfiles) listLocked(keep func(*sessionProfile) bool) []*sessionProfile {
	out := make([]*sessionProfile, 0, len(sp.byHash))
	for _, p := range sp.byHash {
		if keep(p) {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b *sessionProfile) int { return strings.Compare(a.id, b.id) })
	return out
}

func (p *sessionProfile) inUse() bool { return p.pending > 0 || len(p.sessions) > 0 }

// idleStore is the store name an idle profile's values are sent under: one
// no rule of the daemon or of a profile names, which a guard denies every
// use (overlayPolicy).
func idleStore(p *sessionProfile) string { return "scrim-session-config-" + p.id }

// idleSource is a value source of an idle profile under its store name.
type idleSource struct {
	ValueSource
	store string
}

func (s idleSource) Store() string { return s.store }

// Prepare implements localapi.SessionConfigs.
func (sp *sessionProfiles) Prepare(ctx context.Context, files []string) (localapi.PreparedConfig, error) {
	files, err := checkSessionFiles(files)
	if err != nil {
		return localapi.PreparedConfig{}, err
	}
	hash, err := config.SessionHash(files)
	if err != nil {
		return localapi.PreparedConfig{}, err
	}
	sp.remember(ctx, files)
	sp.mu.Lock()
	p, ok := sp.byHash[hash]
	if ok {
		if !p.inUse() {
			if err := sp.conflictsLocked(p); err != nil {
				sp.mu.Unlock()
				return localapi.PreparedConfig{}, err
			}
		}
		p.pending++
	}
	sp.mu.Unlock()
	if !ok {
		built, err := sp.build(ctx, files, hash)
		if err != nil {
			return localapi.PreparedConfig{}, err
		}
		sp.mu.Lock()
		if have, ok := sp.byHash[hash]; ok {
			// Another mint built the same profile meanwhile: use it.
			p = have
		} else {
			if err := sp.conflictsLocked(built); err != nil {
				sp.mu.Unlock()
				built.close()
				return localapi.PreparedConfig{}, err
			}
			p = built
			built = nil
			sp.addLocked(p)
		}
		p.pending++
		sp.mu.Unlock()
		if built != nil {
			built.close()
		}
	}
	if p.empty() {
		// The files change nothing the daemon serves per session: the
		// session uses the daemon's configuration, with the warnings.
		w := p.warnings
		sp.release(p, false)
		return localapi.PreparedConfig{MintedConfig: localapi.MintedConfig{Warnings: w}}, nil
	}
	var once sync.Once
	return localapi.PreparedConfig{
		MintedConfig: localapi.MintedConfig{Profile: p.id, Warnings: slices.Clone(p.warnings)},
		Bind: func(ctx context.Context, sessionID string) error {
			var err error
			once.Do(func() { err = sp.bind(ctx, p, sessionID) })
			return err
		},
		Cancel: func() { once.Do(func() { sp.release(p, true) }) },
	}, nil
}

// KnownOwnPaths implements localapi.SessionConfigs: the own paths of every
// profile the daemon knows, hidden from every session.
func (sp *sessionProfiles) KnownOwnPaths() []localapi.OwnPath {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	var out []localapi.OwnPath
	for _, p := range sp.listLocked(func(*sessionProfile) bool { return true }) {
		out = localapi.MergeOwnPaths(out, p.own)
	}
	return out
}

// OwnPaths implements localapi.SessionConfigs: the own paths of the
// configuration of files, read without opening its stores.
func (sp *sessionProfiles) OwnPaths(ctx context.Context, files []string) ([]localapi.OwnPath, error) {
	files, err := checkSessionFiles(files)
	if err != nil {
		return nil, err
	}
	cfg, err := sp.buildConfig(ctx, files)
	if err != nil {
		return nil, err
	}
	defer cfg.Wipe()
	return ownPathsOf(cfg), nil
}

func ownPathsOf(cfg *config.Config) []localapi.OwnPath {
	own := cfg.OwnPaths()
	out := make([]localapi.OwnPath, 0, len(own))
	for _, p := range own {
		out = append(out, localapi.OwnPath{Path: p.Path, Origin: p.Origin, ReadOnly: p.ReadOnly})
	}
	return out
}

// bind attaches a session to p and returns once its rules and values are
// in force.
func (sp *sessionProfiles) bind(ctx context.Context, p *sessionProfile, sessionID string) error {
	sp.mu.Lock()
	p.pending--
	p.sessions[sessionID] = true
	sp.bySession[sessionID] = p
	sp.mu.Unlock()
	if err := sp.d.app.ReloadPolicy(); err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	return sp.d.pushNow(ctx)
}

// release drops a pending mint of p.
func (sp *sessionProfiles) release(p *sessionProfile, apply bool) {
	sp.mu.Lock()
	p.pending--
	closed := sp.dropIfUnusedLocked(p)
	sp.mu.Unlock()
	if closed && apply {
		sp.changed()
	}
}

// end detaches a session from its profile, closing the profile when it
// was the last one.
func (sp *sessionProfiles) end(sessionID string) {
	sp.mu.Lock()
	p, ok := sp.bySession[sessionID]
	if ok {
		delete(sp.bySession, sessionID)
		delete(p.sessions, sessionID)
		sp.dropIfUnusedLocked(p)
	}
	sp.mu.Unlock()
	if ok {
		if p.mcp != nil {
			p.mcp.SessionEnded(sessionID)
		}
		sp.changed()
	}
}

// prune ends the sessions active no longer reports.
func (sp *sessionProfiles) prune(active func(id string) bool) {
	sp.mu.Lock()
	var gone []string
	for id := range sp.bySession {
		if !active(id) {
			gone = append(gone, id)
		}
	}
	sp.mu.Unlock()
	for _, id := range gone {
		sp.end(id)
	}
}

// dropIfUnusedLocked drops p when it has no session and is no longer the
// latest profile of its files.
func (sp *sessionProfiles) dropIfUnusedLocked(p *sessionProfile) bool {
	if p.inUse() || sp.latest[p.key] == p.hash {
		return false
	}
	if sp.byHash[p.hash] == p {
		delete(sp.byHash, p.hash)
	}
	p.close()
	return true
}

// addLocked adds p as the latest profile of its files, dropping the one it
// replaces once that has no session left.
func (sp *sessionProfiles) addLocked(p *sessionProfile) {
	sp.byHash[p.hash] = p
	old := sp.byHash[sp.latest[p.key]]
	sp.latest[p.key] = p.hash
	if old != nil && old != p {
		sp.dropIfUnusedLocked(old)
	}
}

// forgetLocked forgets the files of key: their latest profile is dropped
// once it has no session left.
func (sp *sessionProfiles) forgetLocked(key string) {
	p := sp.byHash[sp.latest[key]]
	delete(sp.latest, key)
	if p != nil {
		sp.dropIfUnusedLocked(p)
	}
}

// remember stores the set of files in state, so a restarted daemon reloads
// it (restore).
func (sp *sessionProfiles) remember(ctx context.Context, files []string) {
	st := sp.d.app.State
	if st == nil {
		return
	}
	c := &state.SessionConfig{Key: state.SessionConfigKey(files), Files: files, SeenAt: time.Now().UTC()}
	if err := st.Update(ctx, func(tx state.Tx) error { return tx.PutSessionConfig(ctx, c) }); err != nil {
		sp.d.log.Warn("could not store a session configuration; a restarted daemon will not hide its files before its next session",
			"files", files, "err", err)
	}
}

// restore loads the profiles of the sets of files stored in state, before
// the daemon serves any session. A set whose files went away, or that a
// session could no longer name, is deleted.
func (sp *sessionProfiles) restore(ctx context.Context) {
	st := sp.d.app.State
	if st == nil {
		return
	}
	var known []state.SessionConfig
	if err := st.View(ctx, func(tx state.Tx) error {
		var err error
		known, err = tx.ListSessionConfigs(ctx)
		return err
	}); err != nil {
		sp.d.log.Warn("could not read the stored session configurations", "err", err)
		return
	}
	var wg sync.WaitGroup
	for _, c := range known {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sp.load(ctx, c.Files, "")
		}()
	}
	wg.Wait()
	sp.changed()
}

// rescan rebuilds the profiles whose files changed and forgets those whose
// files went away.
func (sp *sessionProfiles) rescan(ctx context.Context) {
	sp.mu.Lock()
	type set struct {
		files []string
		hash  string
	}
	sets := make([]set, 0, len(sp.latest))
	for _, h := range sp.latest {
		if p := sp.byHash[h]; p != nil {
			sets = append(sets, set{files: p.files, hash: h})
		}
	}
	sp.mu.Unlock()
	changed := false
	for _, s := range sets {
		if sp.load(ctx, s.files, s.hash) {
			changed = true
		}
	}
	if changed {
		sp.changed()
	}
}

// load (re)builds the profile of files unless its content hash is have,
// and reports whether the set of profiles changed. Files that went away,
// or that a session could no longer name, are forgotten and deleted from
// state; a profile that does not build keeps the previous one.
func (sp *sessionProfiles) load(ctx context.Context, files []string, have string) bool {
	key := state.SessionConfigKey(files)
	checked, err := checkSessionFiles(files)
	var hash string
	if err == nil {
		hash, err = config.SessionHash(checked)
	}
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			sp.d.log.Debug("forgetting a session configuration whose files went away", "files", files, "err", err)
		} else {
			sp.d.log.Warn("forgetting a session configuration a session could no longer use", "files", files, "err", err)
		}
		sp.mu.Lock()
		sp.forgetLocked(key)
		sp.mu.Unlock()
		if st := sp.d.app.State; st != nil {
			if err := st.Update(ctx, func(tx state.Tx) error { return tx.DeleteSessionConfig(ctx, key) }); err != nil {
				sp.d.log.Warn("could not delete a stored session configuration", "files", files, "err", err)
			}
		}
		return true
	}
	if hash == have {
		return false
	}
	sp.mu.Lock()
	_, ok := sp.byHash[hash]
	sp.mu.Unlock()
	if ok {
		return false
	}
	p, err := sp.build(ctx, checked, hash)
	if err != nil {
		sp.d.log.Warn("a session configuration does not build; its previous profile, if any, stays", "files", files, "err", err)
		return false
	}
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if _, ok := sp.byHash[hash]; ok {
		p.close()
		return false
	}
	sp.addLocked(p)
	return true
}

// changed recompiles the policy and pushes a snapshot after the set of
// profiles or their sessions changed.
func (sp *sessionProfiles) changed() {
	if err := sp.d.app.ReloadPolicy(); err != nil {
		sp.d.log.Error("policy reload after a session configuration change rejected; previous rules stay in force", "err", err)
	}
	if sp.d.pusher != nil {
		sp.d.pusher.Trigger()
	}
}

// forSession is the profile of a session, nil when it has none.
func (sp *sessionProfiles) forSession(id string) *sessionProfile {
	if id == "" {
		return nil
	}
	sp.mu.Lock()
	defer sp.mu.Unlock()
	return sp.bySession[id]
}

// configFor is the configuration of a session for the settings a profile
// sets per session (proxy.chain.*); nil means the daemon's.
func (sp *sessionProfiles) configFor(id string) *config.Config {
	if p := sp.forSession(id); p != nil && p.chain {
		return p.cfg
	}
	return nil
}

// chainAllowed reports whether a profile in use allows url as a chain.
func (sp *sessionProfiles) chainAllowed(url string) bool {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	for _, p := range sp.inUseLocked() {
		if p.chain && ChainAllowedURL(p.cfg, url) {
			return true
		}
	}
	return false
}

func (sp *sessionProfiles) close() {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	for h, p := range sp.byHash {
		p.close()
		delete(sp.byHash, h)
	}
	clear(sp.bySession)
}

// ProfileInfo describes one session configuration profile for `scrim
// status`. It holds no value.
type ProfileInfo = status.SessionProfile

func (sp *sessionProfiles) info() []ProfileInfo {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	var out []ProfileInfo
	for _, p := range sp.listLocked(func(*sessionProfile) bool { return true }) {
		pi := ProfileInfo{ID: p.id, Files: slices.Clone(p.files), Sessions: slices.Sorted(mapKeys(p.sessions)),
			Stores: slices.Sorted(mapKeys(p.owned)), Catalog: slices.Sorted(mapKeys(p.names)), Rules: p.rules != nil,
			MCP: p.mcp != nil, Chain: p.chain, Warnings: slices.Clone(p.warnings), Created: p.created}
		out = append(out, pi)
	}
	return out
}

func mapKeys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

func (p *sessionProfile) empty() bool {
	return len(p.owned) == 0 && len(p.names) == 0 && p.rules == nil && !p.chain && p.mcp == nil
}

func (p *sessionProfile) close() {
	if p.cancel != nil {
		p.cancel()
	}
	if p.mcp != nil {
		p.mcp.Close()
	}
	if p.opened != nil {
		_ = p.opened.Close()
	}
	if p.cfg != nil {
		p.cfg.Wipe()
	}
}

// checkSessionFiles checks the files a session names: absolute, regular
// files (through symbolic links), owned by the daemon's user and not
// writable by others, since the daemon runs with what they say.
func checkSessionFiles(files []string) ([]string, error) {
	out := make([]string, 0, len(files))
	for _, f := range files {
		if f == "" {
			continue
		}
		if !filepath.IsAbs(f) {
			return nil, fmt.Errorf("config file %s: not an absolute path", f)
		}
		f = filepath.Clean(f)
		fi, err := os.Stat(f)
		if err != nil {
			var pe *fs.PathError
			if errors.As(err, &pe) {
				err = pe.Err
			}
			return nil, fmt.Errorf("config file %s: %w", f, err)
		}
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("config file %s: not a regular file", f)
		}
		if err := fsperm.Owned(f, fi); err != nil {
			return nil, fmt.Errorf("config file %s: %w", f, err)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm()&0o022 != 0 {
			return nil, fmt.Errorf("config file %s: writable by other users (mode %04o); run `chmod go-w %s`", f, fi.Mode().Perm(), f)
		}
		out = append(out, f)
	}
	if len(out) == 0 {
		return nil, errors.New("no config files named")
	}
	return out, nil
}

// buildConfig builds the configuration of a session: the daemon's, with
// files layered over it.
func (sp *sessionProfiles) buildConfig(ctx context.Context, files []string) (*config.Config, error) {
	o := config.LayerOptions(sp.d.app.Config.Options(), files)
	o.Context = ctx
	res := &storeconfig.Resolver{}
	res.Use(sp.d.app.Stores)
	o.Stores = res
	cfg, err := config.Build(o)
	if err != nil {
		var msgs []string
		for _, p := range config.Problems(err) {
			msgs = append(msgs, p.Error())
		}
		if len(msgs) == 0 {
			msgs = []string{err.Error()}
		}
		return nil, errors.New(strings.Join(msgs, "; "))
	}
	return cfg, nil
}

// fileWarnings are the warnings about what files set, such as a setting a
// more general configuration enforces (docs/configuration.md, "Enforcing
// settings"), for scrim run to show at session start. Warnings about the
// daemon's own files are left to its log.
func fileWarnings(ws []config.Warning, files []string) []string {
	var out []string
	for _, w := range ws {
		for _, f := range files {
			if w.Source.Name == f || strings.HasPrefix(w.Source.Name, f+":") {
				out = append(out, w.String())
				break
			}
		}
	}
	return out
}

// perSessionKey reports whether a setting that differs from the daemon's
// is served per session, or read by `scrim run` itself.
func perSessionKey(key string) bool {
	switch {
	case strings.HasPrefix(key, storeconfig.Key+"."),
		strings.HasPrefix(key, "catalog."),
		strings.HasPrefix(key, "run."),
		strings.HasPrefix(key, "mcp."),
		strings.HasPrefix(key, "proxy.chain."),
		key == policy.RulesFile.Name(), key == policy.DefaultEffect.Name(),
		key == config.StrictKey.Name(), key == config.WatchKey.Name(),
		strings.HasPrefix(key, "log."):
		return true
	}
	return false
}

// build makes the profile of files.
func (sp *sessionProfiles) build(ctx context.Context, files []string, hash string) (_ *sessionProfile, err error) {
	d := sp.d
	cfg, err := sp.buildConfig(ctx, files)
	if err != nil {
		return nil, err
	}
	p := &sessionProfile{id: hash[:12], hash: hash, key: state.SessionConfigKey(files), files: files, cfg: cfg,
		own: ownPathsOf(cfg), owned: map[string]map[string]any{},
		names: map[string]catalog.Binding{}, created: time.Now().UTC(), sessions: map[string]bool{}}
	p.warnings = append(p.warnings, fileWarnings(cfg.Warnings(), files)...)
	defer func() {
		if err != nil {
			p.close()
		}
	}()
	base := d.app.Config.Current()
	baseStores := map[string]map[string]any{}
	for _, inst := range storeconfig.Collection.Get(base) {
		baseStores[inst.Name] = inst.Fields
	}
	var ownRules, ownMCP bool
	for _, key := range config.Changed(base, cfg) {
		switch {
		case strings.HasPrefix(key, storeconfig.Key+"."):
			name := strings.TrimPrefix(key, storeconfig.Key+".")
			if _, ok := baseStores[name]; ok {
				return nil, fmt.Errorf("store %s is defined differently from the daemon's own configuration; "+
					"a repository's configuration can add stores but not change the user configuration's: give it another name", name)
			}
			for _, inst := range storeconfig.Collection.Get(cfg) {
				if inst.Name == name {
					p.owned[name] = inst.Fields
				}
			}
		case key == policy.RulesFile.Name() || key == policy.DefaultEffect.Name():
			ownRules = true
		case strings.HasPrefix(key, "mcp."):
			ownMCP = true
		case strings.HasPrefix(key, "proxy.chain."):
			p.chain = true
		case perSessionKey(key):
		default:
			p.warnings = append(p.warnings, fmt.Sprintf("%s is set by this repository's configuration but applies to the whole daemon: "+
				"the daemon keeps its own value (set it in the user configuration to change it)", key))
		}
	}

	if len(p.owned) > 0 {
		pctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		p.cancel = cancel
		p.opened, err = storeconfig.OpenWith(ctx, cfg, stores.DefaultRegistry, storeconfig.Options{
			Only:     func(name string) bool { _, ok := p.owned[name]; return ok },
			OnChange: func(string) { d.pusher.Trigger() },
			Log:      obs.WithComponent(d.app.Log, "stores"),
		})
		if err != nil {
			return nil, err
		}
		for _, r := range p.opened.Refreshers {
			go r.Run(pctx)
		}
		wctx, wcancel := context.WithTimeout(ctx, profileFirstLoad)
		defer wcancel()
		for _, r := range p.opened.Refreshers {
			if err := r.FirstLoad(wctx); err != nil {
				if rerr := r.Ready(wctx); rerr != nil {
					err = rerr
				}
				return nil, fmt.Errorf("store %s did not load: %w", r.Store(), err)
			}
		}
	} else {
		p.opened = &storeconfig.Opened{Set: stores.NewSet()}
	}

	p.cat, err = catalog.Load(ctx, cfg, multiLister{p.opened.Set, d.app.Stores}, catalog.SelectionFrom(cfg))
	if err != nil {
		return nil, fmt.Errorf("catalog: %w", err)
	}
	baseCat := d.catalog.Current()
	for _, r := range p.cat.Entries() {
		if !r.OK {
			continue
		}
		bd := r.Binding
		if baseCat != nil {
			if have, err := baseCat.Name(bd.Name); err == nil {
				if !sameBinding(have, bd) {
					return nil, fmt.Errorf("catalog entry %s is defined differently from the daemon's own configuration; "+
						"a repository's configuration can add catalog entries but not change the user configuration's: give it another name", bd.Name)
				}
				continue
			}
			if bd.Placeholder != "" {
				if have, err := baseCat.Placeholder(bd.Placeholder); err == nil && have.Name != bd.Name {
					return nil, fmt.Errorf("catalog entry %s declares placeholder %s, which the daemon's entry %s declares", bd.Name, bd.Placeholder, have.Name)
				}
			}
		}
		p.names[bd.Name] = bd
	}

	if ownRules {
		var rc policy.Config
		if rf := policy.RulesFile.Get(cfg); rf != "" {
			if rc, err = policy.LoadFile(rf); err != nil {
				return nil, err
			}
		}
		if rc.Default == "" {
			rc.Default = policy.DefaultEffect.Get(cfg)
		}
		if _, err := policy.WithBuiltins(cfg, rc); err != nil {
			return nil, err
		}
		if _, err := policy.Compile(rc); err != nil {
			return nil, err
		}
		p.rules = &rc
		if bp, err := policy.FromConfig(base); err == nil {
			if w := loosensPolicy(bp, rc); w != "" {
				p.warnings = append(p.warnings, w)
			}
		}
	}

	if ownMCP {
		b, err := mcpbroker.New(mcpbroker.Deps{
			Config: func() *config.Config { return cfg },
			Resolve: func(ctx context.Context, ref config.SecretRef) (secret.Value, error) {
				if ref.Kind() == config.RefStore {
					if r, err := stores.ParseRef(string(ref)); err == nil {
						if a, err := p.opened.Set.Lookup(r); err == nil && a != nil {
							return p.opened.Set.ResolveSecret(ctx, string(ref))
						}
					}
					return d.resolveStoreRef(ctx, ref)
				}
				return cfg.ResolveRef(ctx, ref)
			},
			Register: d.mcpValues.set,
			Gate:     d.app.PolicyParts.Gate,
			Redact: func(ctx context.Context, text []byte) ([]byte, error) {
				r, err := d.redact(ctx, text)
				return r.Text, err
			},
			Auditor:   agentapi.Audit{State: d.app.State},
			Endpoints: d.agentEndpoints,
			Logger:    obs.WithComponent(d.app.Log, "mcp"),
		})
		if err != nil {
			return nil, fmt.Errorf("mcp.servers: %w", err)
		}
		p.mcp = b
	}
	d.log.Info("session configuration loaded", "profile", p.id, "files", files, "stores", len(p.owned),
		"catalog", len(p.names), "rules", p.rules != nil, "warnings", len(p.warnings))
	return p, nil
}

// conflictsLocked refuses a profile whose stores or catalog entries are
// defined differently by another profile in use: their values would share
// references and placeholders in the one snapshot. Idle profiles send
// their values under store names of their own and bind nothing.
func (sp *sessionProfiles) conflictsLocked(p *sessionProfile) error {
	for _, q := range sp.inUseLocked() {
		if q == p {
			continue
		}
		for name, f := range p.owned {
			if g, ok := q.owned[name]; ok && !reflect.DeepEqual(f, g) {
				return fmt.Errorf("store %s is defined differently by the configuration of a running session (%s); "+
					"give one of them another name, or end those sessions first", name, strings.Join(q.files, ", "))
			}
		}
		for name, bd := range p.names {
			if g, ok := q.names[name]; ok && !sameBinding(bd, g) {
				return fmt.Errorf("catalog entry %s is defined differently by the configuration of a running session (%s); "+
					"give one of them another name, or end those sessions first", name, strings.Join(q.files, ", "))
			}
			for qn, qb := range q.names {
				if qn != name && bd.Placeholder != "" && bd.Placeholder == qb.Placeholder {
					return fmt.Errorf("catalog entry %s declares placeholder %s, which entry %s of a running session's configuration (%s) declares",
						name, bd.Placeholder, qn, strings.Join(q.files, ", "))
				}
			}
		}
	}
	return nil
}

// sameBinding compares what two bindings inject, ignoring where they were
// defined.
func sameBinding(a, b catalog.Binding) bool {
	a.Source, b.Source = catalog.Source{}, catalog.Source{}
	a.Selected, b.Selected = "", ""
	return reflect.DeepEqual(a, b)
}

// multiLister lists from the first set that serves a prefix's scheme.
type multiLister []*stores.Set

func (m multiLister) List(ctx context.Context, prefix stores.Ref) ([]stores.Metadata, error) {
	var last error
	for _, s := range m {
		if s == nil {
			continue
		}
		if _, err := s.Lookup(prefix); err != nil {
			last = err
			continue
		}
		return s.List(ctx, prefix)
	}
	if last == nil {
		last = fmt.Errorf("no store serves %s", prefix.Scheme)
	}
	return nil, last
}

// loosensPolicy is the one-line notice scrim run shows when a repository's
// policy (repo) is looser than the user configuration's (base) for the
// repository's sessions: a looser default, rules that allow, or user rules
// that stop applying because the repository's replace them. Empty when it
// is not. Informational: the repository's configuration wins (docs/run.md,
// "Configuration per repository").
func loosensPolicy(base, repo policy.Config) string {
	var why []string
	if rank := map[string]int{"allow": 0, "ask": 1, "deny": 2}; rank[strings.ToLower(orDeny(repo.Default))] < rank[strings.ToLower(orDeny(base.Default))] {
		why = append(why, fmt.Sprintf("its default is %s where yours is %s", repo.Default, base.Default))
	}
	var allows, dropped []string
	for _, r := range repo.Rules {
		if strings.EqualFold(r.Decision, "allow") {
			allows = append(allows, r.Name)
		}
	}
	for _, r := range base.Rules {
		if !strings.HasPrefix(r.Name, policy.BuiltinPrefix) && !strings.EqualFold(r.Decision, "allow") {
			dropped = append(dropped, r.Name)
		}
	}
	if len(allows) > 0 {
		why = append(why, "it allows with rule "+strings.Join(allows, ", "))
	}
	if len(dropped) > 0 {
		why = append(why, "your rule "+strings.Join(dropped, ", ")+" does not apply")
	}
	if len(why) == 0 {
		return ""
	}
	return "this repository's policy replaces yours for its sessions and is looser: " + strings.Join(why, "; ") +
		" (anyone who can edit the repository's config files, an agent in a session included, can change this)"
}

func orDeny(s string) string {
	if s == "" {
		return "deny"
	}
	return s
}

// profilePolicy is what the policy overlay needs of one profile.
type profilePolicy struct {
	id       string
	sessions []string
	rules    *policy.Config
	stores   []string
	names    []string
}

// policyOverlay adds the profiles in use to base (policy.FromConfig of the
// daemon's configuration).
func (sp *sessionProfiles) policyOverlay(base policy.Config) policy.Config {
	sp.mu.Lock()
	var pps []profilePolicy
	for _, p := range sp.inUseLocked() {
		pps = append(pps, profilePolicy{id: p.id, sessions: slices.Sorted(mapKeys(p.sessions)), rules: p.rules,
			stores: slices.Sorted(mapKeys(p.owned)), names: slices.Sorted(mapKeys(p.names))})
	}
	var idle []string
	for _, p := range sp.idleLocked() {
		if len(p.owned) > 0 {
			idle = append(idle, idleStore(p))
		}
	}
	sp.mu.Unlock()
	return overlayPolicy(base, pps, idle)
}

// overlayPolicy composes the daemon's rules with the profiles':
//
//   - a guard per store and catalog entry a profile adds denies inject and
//     restore of its values to every session but those of the profiles
//     that add it;
//   - a profile with its own rules gets them, scoped to its sessions, with
//     its default as a rule that matches when none of them (nor a built-in
//     rule) does;
//   - the daemon's own rules (not the built-in ones) stop applying to the
//     sessions of profiles with their own rules;
//   - the values of idle profiles, under their own store names (idle), may
//     not be injected or restored at all.
func overlayPolicy(base policy.Config, pps []profilePolicy, idle []string) policy.Config {
	if len(pps) == 0 && len(idle) == 0 {
		return base
	}
	out := policy.Config{Default: base.Default}
	storeSessions := map[string][]string{}
	nameSessions := map[string][]string{}
	for _, p := range pps {
		for _, s := range p.stores {
			storeSessions[s] = append(storeSessions[s], p.sessions...)
		}
		for _, n := range p.names {
			nameSessions[n] = append(nameSessions[n], p.sessions...)
		}
	}
	guard := func(kind, field, name string, sessions []string) {
		out.Rules = append(out.Rules, policy.RuleSpec{
			Name:        ruleName("session-config.guard." + kind + "." + name),
			Description: "built for scrim run session configuration: only the sessions whose configuration defines it may use it",
			When: "op in " + celList(profileGuardOps) + " && " + field + " == " + strconv.Quote(name) +
				" && !(agent.session in " + celList(dedupe(sessions)) + ")",
			Decision: "deny",
			Reason:   "this secret belongs to another repository's scrim configuration",
		})
	}
	for _, s := range slices.Sorted(mapKeys(storeSessions)) {
		guard("store", "secret.store", s, storeSessions[s])
	}
	for _, n := range slices.Sorted(mapKeys(nameSessions)) {
		guard("name", "secret.name", n, nameSessions[n])
	}
	for _, s := range idle {
		out.Rules = append(out.Rules, policy.RuleSpec{
			Name:        ruleName("session-config.idle." + s),
			Description: "built for scrim run session configuration: a repository's secrets while none of its sessions runs",
			When:        "op in " + celList(profileGuardOps) + " && secret.store == " + strconv.Quote(s),
			Decision:    "deny",
			Reason:      "this secret belongs to a repository's scrim configuration none of whose sessions runs",
		})
	}

	var builtinWhens []string
	for _, r := range base.Rules {
		if strings.HasPrefix(r.Name, policy.BuiltinPrefix) {
			builtinWhens = append(builtinWhens, r.When)
		}
	}
	var scoped []string
	for _, p := range pps {
		if p.rules == nil {
			continue
		}
		scoped = append(scoped, p.sessions...)
		in := "agent.session in " + celList(p.sessions)
		var whens []string
		matchAll := false
		for _, r := range p.rules.Rules {
			r.Name = ruleName("session-config." + p.id + "." + r.Name)
			if r.When == "" {
				matchAll = true
				r.When = in
			} else {
				whens = append(whens, r.When)
				r.When = in + " && (" + r.When + ")"
			}
			out.Rules = append(out.Rules, r)
		}
		def := p.rules.Default
		if def == "" {
			def = "deny"
		}
		if !matchAll && !strings.EqualFold(def, base.Default) {
			none := in
			if all := append(slices.Clone(whens), builtinWhens...); len(all) > 0 {
				parts := make([]string, 0, len(all))
				for _, w := range all {
					if w == "" {
						parts = nil
						break
					}
					parts = append(parts, "("+w+")")
				}
				if parts == nil {
					continue
				}
				none += " && !(" + strings.Join(parts, " || ") + ")"
			}
			out.Rules = append(out.Rules, policy.RuleSpec{
				Name:        ruleName("session-config." + p.id + ".default"),
				Description: "built for scrim run session configuration: the default of this repository's policy",
				When:        none, Decision: def,
				Reason: "default decision of this repository's scrim policy",
			})
		}
	}
	for _, r := range base.Rules {
		if len(scoped) > 0 && !strings.HasPrefix(r.Name, policy.BuiltinPrefix) {
			not := "!(agent.session in " + celList(dedupe(scoped)) + ")"
			if r.When == "" {
				r.When = not
			} else {
				r.When = not + " && (" + r.When + ")"
			}
		}
		out.Rules = append(out.Rules, r)
	}
	return out
}

// ruleName keeps a composed rule name within the rule name syntax.
func ruleName(s string) string {
	s = strings.ToLower(s)
	b := []byte(s)
	for i, c := range b {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '_' && c != '-' {
			b[i] = '-'
		}
	}
	if len(b) > 128 {
		b = b[:128]
	}
	return string(b)
}

func celList(items []string) string {
	q := make([]string, 0, len(items))
	for _, s := range items {
		q = append(q, strconv.Quote(s))
	}
	return "[" + strings.Join(q, ", ") + "]"
}

func dedupe(s []string) []string {
	out := slices.Clone(s)
	sort.Strings(out)
	return slices.Compact(out)
}

// profileMCP routes brokered MCP calls of a session to its profile's
// broker when the profile has its own servers.
type profileMCP struct {
	base     localapi.MCPBroker
	profiles *sessionProfiles
}

func (m profileMCP) brokerFor(id identity.Identity) localapi.MCPBroker {
	if p := m.profiles.forSession(id.SessionID); p != nil && p.mcp != nil {
		return p.mcp
	}
	return m.base
}

func (m profileMCP) Session(ctx context.Context, id identity.Identity, display map[string]string) ([]localapi.MCPServerInfo, error) {
	return m.brokerFor(id).Session(ctx, id, display)
}

func (m profileMCP) Start(ctx context.Context, id identity.Identity, name string, token secret.Value) (localapi.MCPConn, error) {
	return m.brokerFor(id).Start(ctx, id, name, token)
}
