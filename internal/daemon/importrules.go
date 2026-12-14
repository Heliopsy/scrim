// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/heliopsy/scrim/internal/config"
	pb "github.com/heliopsy/scrim/internal/dataplane/dataplanev1"
	"github.com/heliopsy/scrim/internal/detectrules"
	"github.com/heliopsy/scrim/internal/status"
)

// Imported detection rules: gitleaks-format rule files the user points at
// (docs/detection.md). Off by default; off leaves redaction unchanged.
var (
	// RulesImportEnabled switches the import on.
	RulesImportEnabled = config.Register(config.Spec[bool]{
		Key: "redaction.rules.import.enabled",
		Description: "Also run the detection rules of the files redaction.rules.import.files names (gitleaks TOML format, " +
			"betterleaks files accepted) as fallback detectors, after the built-in rules. Off by default: imported rules " +
			"cost redaction time and their false positives become placeholders. Rules the data plane cannot run are skipped " +
			"and listed by scrim doctor. No effect while redaction.detectors.enabled is false.",
	})
	// RulesImportFiles lists the rule files.
	RulesImportFiles = config.Register(config.Spec[[]string]{
		Key:  "redaction.rules.import.files",
		Path: true,
		Description: "Rule files in gitleaks TOML format to import, read in order; a later rule with an id already loaded " +
			"is skipped. Read on every snapshot push and watched, so an edit applies without a restart.",
	})
	// RulesImportDisable turns imported rules off by id.
	RulesImportDisable = config.Register(config.Spec[[]string]{
		Key:         "redaction.rules.import.disable",
		Description: "Ids of imported rules to leave out, for a rule of a file you do not maintain that is too noisy.",
	})
)

// importOn reports whether imported rules run under cfg.
func importOn(cfg *config.Config) bool {
	return RulesImportEnabled.Get(cfg) && DetectorsEnabled.Get(cfg)
}

// importedRules loads the configured rule files, the disabled ids moved to
// the skipped list. Empty when the import is off: no file is read.
func importedRules(cfg *config.Config) detectrules.Result {
	if !importOn(cfg) {
		return detectrules.Result{}
	}
	r := detectrules.Load(RulesImportFiles.Get(cfg))
	if off := RulesImportDisable.Get(cfg); len(off) > 0 {
		kept := r.Rules[:0:0]
		for _, x := range r.Rules {
			if slices.Contains(off, x.ID) {
				r.Skipped = append(r.Skipped, detectrules.Skipped{ID: x.ID, File: x.File,
					Reason: "turned off (" + RulesImportDisable.Name() + ")"})
				continue
			}
			kept = append(kept, x)
		}
		r.Rules = kept
	}
	return r
}

func allowlistPB(a detectrules.Allowlist) *pb.RuleAllowlist {
	t := pb.AllowlistTarget_ALLOWLIST_TARGET_SECRET
	switch a.Target {
	case detectrules.TargetMatch:
		t = pb.AllowlistTarget_ALLOWLIST_TARGET_MATCH
	case detectrules.TargetLine:
		t = pb.AllowlistTarget_ALLOWLIST_TARGET_LINE
	}
	return &pb.RuleAllowlist{Regexes: slices.Clone(a.Regexes), Target: t, Stopwords: slices.Clone(a.Stopwords),
		MatchAll: a.MatchAll, Rules: slices.Clone(a.Rules)}
}

// importSettings adds the imported rules to rs.
func importSettings(cfg *config.Config, rs *pb.RedactionSettings) {
	r := importedRules(cfg)
	for _, x := range r.Rules {
		ir := &pb.ImportedRule{Id: x.ID, Regex: x.Regex, SecretGroup: uint32(x.SecretGroup), //nolint:gosec // checked against the regex's groups
			Entropy: x.Entropy, Keywords: slices.Clone(x.Keywords)}
		for _, a := range x.Allowlists {
			ir.Allowlists = append(ir.Allowlists, allowlistPB(a))
		}
		rs.ImportedRules = append(rs.ImportedRules, ir)
	}
	if len(rs.ImportedRules) == 0 {
		return
	}
	for _, a := range r.Global {
		rs.ImportedAllowlists = append(rs.ImportedAllowlists, allowlistPB(a))
	}
}

// importDetail is the imported rules part of the fallback detectors line,
// empty when the import is off so that line stays as it was.
func importDetail(cfg *config.Config) string {
	if !RulesImportEnabled.Get(cfg) {
		return ""
	}
	if !DetectorsEnabled.Get(cfg) {
		return "; imported rules off with the pattern rules"
	}
	return "; imported rules: " + importedRules(cfg).Summary()
}

// ImportedRulesFinding is the `redaction: imported rules` check of
// `scrim doctor`: counts, every skipped rule with its reason, partial rules
// and unreadable files. Rule ids and reasons only, never a pattern.
func ImportedRulesFinding(cfg *config.Config) status.Finding {
	if !RulesImportEnabled.Get(cfg) {
		return status.Finding{Outcome: status.Pass, Message: "imported detection rules off (" + RulesImportEnabled.Name() + ")"}
	}
	if !DetectorsEnabled.Get(cfg) {
		return status.Finding{Outcome: status.Warn, Message: "imported detection rules do not run: redaction.detectors.enabled is false",
			Fix: "set redaction.detectors.enabled: true, or turn " + RulesImportEnabled.Name() + " off"}
	}
	if len(RulesImportFiles.Get(cfg)) == 0 {
		return status.Finding{Outcome: status.Warn, Message: "imported detection rules on but no file is listed",
			Fix: "list gitleaks-format rule files in " + RulesImportFiles.Name()}
	}
	r := importedRules(cfg)
	var b strings.Builder
	b.WriteString("imported detection rules: " + r.Summary())
	for _, p := range r.Problems {
		b.WriteString("\n  file " + p)
	}
	for _, s := range r.Skipped {
		fmt.Fprintf(&b, "\n  skipped %s: %s", s.ID, s.Reason)
	}
	for _, x := range r.Rules {
		for _, p := range x.Partial {
			fmt.Fprintf(&b, "\n  partial %s: %s", x.ID, p)
		}
	}
	for _, n := range r.Notes {
		b.WriteString("\n  note " + n)
	}
	if len(r.Problems) > 0 || len(r.Skipped) > 0 || len(r.Rules) == 0 {
		return status.Finding{Outcome: status.Warn, Message: b.String(),
			Fix: "skipped rules do not run: rewrite them without lookaround or backreferences, or leave them out " +
				"with " + RulesImportDisable.Name() + " (docs/detection.md)"}
	}
	return status.Finding{Outcome: status.Pass, Message: b.String()}
}

// ruleWatcher pushes a new snapshot when a configured rule file changes: the
// snapshot builder reads the files on every push. It watches the files'
// directories, so an editor's write-and-rename is seen too.
type ruleWatcher struct {
	w        *fsnotify.Watcher
	trigger  func()
	debounce time.Duration

	mu    sync.Mutex
	files map[string]bool
	dirs  map[string]bool
}

func newRuleWatcher(trigger func(), debounce time.Duration) (*ruleWatcher, error) {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, err
	}
	return &ruleWatcher{w: w, trigger: trigger, debounce: debounce, files: map[string]bool{}, dirs: map[string]bool{}}, nil
}

// sync watches the rule files of cfg, none while the import is off.
func (r *ruleWatcher) sync(cfg *config.Config) {
	files, dirs := map[string]bool{}, map[string]bool{}
	if importOn(cfg) {
		for _, f := range RulesImportFiles.Get(cfg) {
			if a, err := filepath.Abs(f); err == nil {
				files[a] = true
				dirs[filepath.Dir(a)] = true
			}
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for d := range r.dirs {
		if !dirs[d] {
			_ = r.w.Remove(d)
		}
	}
	for d := range dirs {
		if !r.dirs[d] {
			// A directory that does not exist yet is picked up by the next
			// configuration change; the snapshot reports the missing file.
			if err := r.w.Add(d); err != nil {
				delete(dirs, d)
			}
		}
	}
	r.files, r.dirs = files, dirs
}

func (r *ruleWatcher) relevant(name string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.files[filepath.Clean(name)]
}

// run triggers a push, debounced, for each change to a watched file, until
// ctx is done.
func (r *ruleWatcher) run(ctx context.Context) {
	defer func() { _ = r.w.Close() }()
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-r.w.Events:
			if !ok {
				return
			}
			if r.relevant(ev.Name) {
				timer.Reset(r.debounce)
			}
		case _, ok := <-r.w.Errors:
			if !ok {
				return
			}
		case <-timer.C:
			r.trigger()
		}
	}
}
