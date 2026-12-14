// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/heliopsy/scrim/internal/catalog"
	"github.com/heliopsy/scrim/internal/fsview"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/projectscan"
)

// OverlayFile is one project file shown to the agent with placeholders.
type OverlayFile struct {
	// File is relative to the project directory.
	File string       `json:"file"`
	Keys []OverlayKey `json:"keys"`
}

// OverlayKey is one value in an overlaid file: its key and where its
// placeholder is injected. It never holds the value.
type OverlayKey struct {
	Key   string   `json:"key"`
	Line  int      `json:"line"`
	Hosts []string `json:"hosts,omitempty"`
	Via   string   `json:"via,omitempty"`
	// Unprotected is set for a value the data plane does not redact (an
	// older data plane refuses values shorter than 4 bytes): shown as
	// asterisks.
	Unprotected bool `json:"unprotected,omitempty"`
}

// String is the line scrim run prints for the key.
func (k OverlayKey) String() string {
	if k.Unprotected {
		return fmt.Sprintf("%s (line %d): NOT redacted, this data plane does not redact values shorter than 4 characters; shown as asterisks", k.Key, k.Line)
	}
	if len(k.Hosts) == 0 {
		return fmt.Sprintf("%s (line %d): unbound, injected nowhere", k.Key, k.Line)
	}
	return fmt.Sprintf("%s (line %d): injected toward %s (from %s)", k.Key, k.Line, strings.Join(k.Hosts, ", "), k.Via)
}

// scanProject scans the agent's working directory and, for a real run,
// registers what it found with scrim before the agent starts
// (specs/credential-injection "Secrets in project files"). A failed
// registration refuses the run: those values would reach the provider. With
// run.project-overlay it then writes each file's copy with placeholders,
// which the namespace view mounts over the real file.
func (p *Prepared) scanProject(ctx context.Context) error {
	dir := p.opts.Dir
	if dir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return refused("scanning the project: %v", err)
		}
		dir = wd
	}
	if home, err := os.UserHomeDir(); err == nil && sameDir(dir, home) || sameDir(dir, "/") {
		p.Plan.Warnings = append(p.Plan.Warnings, "project files are not scanned: the working directory is "+dir+", not a project")
		return nil
	}
	keep := p.opts.ProjectOverlay && !p.opts.dry() && p.client != nil
	res, err := projectscan.Scan(dir, projectscan.Options{KeepContent: keep, Extra: p.opts.ProjectFiles})
	if err != nil {
		return refused("scanning the project %s failed: %v (run.scan-project=false skips the scan)", dir, err)
	}
	for _, f := range res.Movable() {
		p.Plan.Project = append(p.Plan.Project, f.String())
	}
	for _, s := range res.Skipped {
		p.Plan.Warnings = append(p.Plan.Warnings, "project file not scanned: "+s)
	}
	for _, u := range res.Unparsed {
		p.Plan.Warnings = append(p.Plan.Warnings, fmt.Sprintf("%s could not be parsed confidently (%s): it is hidden from the session, not shown with placeholders", u.File, u.Reason))
	}
	if p.opts.dry() || p.client == nil {
		if p.opts.ProjectOverlay {
			o := newOverlaySet(p.Dir, res.Dir)
			files := res.FilesWithFindings()
			shown := o.leaveTracked(&files)
			p.Plan.Overlay = describe(res, nil, files)
			p.warnShownTracked(shown)
		}
		res.Wipe()
		return nil
	}
	if keep {
		p.overlay = newOverlaySet(p.Dir, res.Dir)
	}
	if len(res.Findings) == 0 {
		p.project = res // watched: values written later are registered then
		return nil
	}
	reg, env, err := p.register(ctx, res)
	if err != nil {
		res.Wipe()
		return refused("registering the secret values found in project files failed: %v (run.scan-project=false skips the scan%s)", err, p.envRefusal())
	}
	p.project, p.registered = res, reg
	p.applyEnv(env, true)
	if keep && reg == nil {
		p.Plan.Warnings = append(p.Plan.Warnings, "project files are not overlaid: this scrim does not return placeholders for them (an older version); restart it")
		p.overlay = nil
	}
	if p.overlay != nil {
		_, shown, err := p.overlay.update(res, reg)
		if err != nil {
			return refused("writing the copies of project files failed: %v (run.project-overlay=false turns the overlay off)", err)
		}
		p.Plan.Overlay = describe(res, reg, p.overlay.order)
		p.warnShownTracked(shown)
	}
	if n := len(p.Plan.Project); n > 0 {
		p.Plan.Warnings = append(p.Plan.Warnings, projectNotice(n))
	}
	if w := unprotectedWarning(res, reg); w != "" {
		p.Plan.Warnings = append(p.Plan.Warnings, w)
	}
	return nil
}

// unprotectedWarning names the findings the data plane holds but does not
// redact: an older data plane refuses values shorter than 4 bytes. Empty
// when there are none.
func unprotectedWarning(res *projectscan.Result, reg []localapi.RegisteredValue) string {
	var names []string
	for i, f := range res.Findings {
		if i < len(reg) && reg[i].Unprotected && !f.Decoded() {
			names = append(names, f.String())
		}
	}
	if len(names) == 0 {
		return ""
	}
	return notRedactedNotice(names)
}

// projectNotice is the start-up line counting the project values redacted
// for the session.
func projectNotice(n int) string {
	return fmt.Sprintf("%s in project files %s redacted for this session", count(n, "secret value", "secret values"), plural(n, "is", "are"))
}

// notRedactedNotice names the project values the data plane does not redact.
func notRedactedNotice(names []string) string {
	n := len(names)
	return fmt.Sprintf("%s in project files %s NOT redacted: this scrim's data plane does not redact values "+
		"shorter than 4 characters (%s); upgrade scrim", count(n, "secret value", "secret values"), plural(n, "is", "are"), strings.Join(names, ", "))
}

// register sends the session's whole set, which replaces the one registered
// before: the findings of res (nil without a project) with the hosts
// inferred for each, then the environment values (p.envVars), read again
// and wiped once sent. It returns what the daemon did with them, the
// findings' part in the findings' order and the environment's in
// p.envVars' order; nil from a daemon too old to say.
func (p *Prepared) register(ctx context.Context, res *projectscan.Result) (project, env []localapi.RegisteredValue, err error) {
	var fs []projectscan.Finding
	if res != nil {
		fs = res.Findings
	}
	values := make([]localapi.NamedValue, 0, len(fs)+len(p.envVars))
	for _, f := range fs {
		hosts, via := hintHosts(res, f)
		values = append(values, localapi.NamedValue{Name: f.Name(), Value: f.Value, Hosts: hosts, Via: via})
	}
	ev := p.envValues()
	defer func() {
		for _, v := range ev {
			v.Value.Wipe()
		}
	}()
	values = append(values, ev...)
	out, err := p.client.RegisterValues(ctx, values)
	if err != nil {
		return nil, nil, err
	}
	if len(out.Values) != len(values) {
		return nil, nil, nil
	}
	return out.Values[:len(fs):len(fs)], out.Values[len(fs):], nil
}

// hintHosts infers the host a finding's value is sent to, as `scrim catalog
// suggest` does: the host of the URL a password is part of, the host of a
// URL setting with the same prefix in the same file, or the API host of a
// known provider named in the key. The daemon uses it only when no catalog
// entry binds the value.
func hintHosts(res *projectscan.Result, f projectscan.Finding) ([]string, string) {
	if f.InURL() {
		key := strings.TrimSuffix(f.Key, ".password")
		for _, u := range res.URLs {
			if u.File == f.File && u.Key == key {
				return []string{u.Host}, "the URL it is part of"
			}
		}
		return nil, ""
	}
	urls := map[string]string{}
	for _, u := range res.URLs {
		if u.File != f.File {
			continue
		}
		if pfx, ok := catalog.URLPrefix(projectscan.NormKey(u.Key)); ok {
			urls[pfx] = u.Host
		}
	}
	if h, via := catalog.InferHost(projectscan.NormKey(f.Key), urls); h != "" {
		return []string{h}, via + " (" + f.File + ")"
	}
	return nil, ""
}

// warnShownTracked tells the user which project files the overlay leaves
// as they are because git tracks them unchanged.
func (p *Prepared) warnShownTracked(shown []string) {
	if len(shown) == 0 {
		return
	}
	p.Plan.Warnings = append(p.Plan.Warnings, fmt.Sprintf("run.project-overlay: %s %s tracked by git and unchanged: shown as %s, "+
		"not with placeholders (the repository holds the same content, and a read-only copy would break git); its values are redacted",
		strings.Join(shown, ", "), plural(len(shown), "is", "are"), plural(len(shown), "it is", "they are")))
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// count is n followed by the noun that agrees with it: "1 file", "2 files".
func count(n int, one, many string) string {
	return fmt.Sprintf("%d %s", n, plural(n, one, many))
}

// describe lists the overlaid files among files with their findings and
// each key's binding; reg is nil in a dry run.
func describe(res *projectscan.Result, reg []localapi.RegisteredValue, files []string) []OverlayFile {
	var out []OverlayFile
	for i, f := range res.Findings {
		if f.Decoded() || !slices.Contains(files, f.File) ||
			slices.ContainsFunc(res.Unparsed, func(u projectscan.Unparsed) bool { return u.File == f.File }) {
			continue
		}
		if len(out) == 0 || out[len(out)-1].File != f.File {
			out = append(out, OverlayFile{File: f.File})
		}
		k := OverlayKey{Key: f.Key, Line: f.Line}
		if i < len(reg) {
			k.Hosts, k.Via, k.Unprotected = reg[i].Hosts, reg[i].Via, reg[i].Unprotected
		}
		last := &out[len(out)-1]
		last.Keys = append(last.Keys, k)
	}
	return out
}

// watchProject rescans the project every ScanInterval while the agent runs
// and registers the new set when anything changed. With a namespace view it
// also checks twice a second whether a covered path was replaced outside
// the session (an editor's save renames a new file over it, which removes
// the view's mount there) or a new project file appeared, and has the
// view's keeper cover it again.
func (p *Prepared) watchProject(ctx context.Context, view *viewWatch) {
	interval := p.opts.ScanInterval
	scanning := p.project != nil && interval > 0 && p.client != nil
	if !scanning && view == nil {
		return
	}
	tick := interval
	if view != nil {
		tick = viewTick
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	last := time.Now()
	first := true
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		var changed []string
		if view != nil {
			changed = view.changed()
		}
		due := scanning && time.Since(last) >= interval
		if p.project != nil && p.client != nil && (len(changed) > 0 || view != nil && (first || view.newProjectFiles(p.project))) {
			// The first check rescans too: a file changed between the
			// scan and the start would otherwise keep a stale copy.
			due = true
		}
		first = false
		if due {
			last = time.Now()
			p.rescan(ctx, view)
		}
		if view != nil {
			view.ensure(changed)
		}
	}
}

// rescan scans the project again; when its values changed it registers
// them. With the overlay it rewrites every copy and covers files that hold
// values for the first time.
func (p *Prepared) rescan(ctx context.Context, view *viewWatch) {
	res, err := projectscan.Scan(p.project.Dir, projectscan.Options{KeepContent: p.overlay != nil, Extra: p.opts.ProjectFiles})
	if err != nil {
		return
	}
	reg := p.registered
	if !res.Same(p.project) {
		r, _, err := p.register(ctx, res)
		if err != nil {
			res.Wipe()
			p.opts.say("WARNING: project files changed but their values could not be registered for redaction: %v", err)
			return
		}
		reg = r
		if w := unprotectedWarning(res, reg); w != "" {
			p.opts.say("WARNING: %s", w)
		}
		if p.opts.Log != nil {
			p.opts.Log.Info("project files changed; their secret values were registered again", "values", len(res.Findings))
		}
	}
	if p.overlay != nil && reg != nil {
		added, shown, err := p.overlay.update(res, reg)
		if err != nil {
			p.opts.say("WARNING: the copies of project files could not be rewritten: %v", err)
		}
		for _, f := range shown {
			p.opts.say("%s now holds secret values and is tracked by git unchanged: the session sees it as it is; its values are redacted", f)
		}
		for _, f := range added {
			p.opts.say("%s now holds secret values: the session sees it with placeholders, read-only", f)
		}
		if view != nil && len(added) > 0 {
			view.add(p.overlay.entries(added))
		}
		if view != nil {
			// A file the scan cannot parse now is hidden, also over its
			// earlier copy: no copy of it is trusted to hold no value.
			var hide []fsview.Entry
			for _, u := range res.Unparsed {
				t := fileIn(res.Dir, u.File)
				if view.hidden(t) || fsview.TrackedUnchanged(p.overlay.roots, []string{t})[t] {
					continue
				}
				hide = append(hide, fsview.Entry{Target: t, Origin: fsview.UnparsedOrigin})
				p.opts.say("%s could not be parsed confidently (%s): it is hidden from the session", u.File, u.Reason)
			}
			view.add(hide)
		}
	}
	p.registered = reg
	p.project.Wipe()
	p.project = res
}

func sameDir(a, b string) bool {
	sa, err1 := os.Stat(a)
	sb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(sa, sb)
}

// fileIn returns the absolute path of a project-relative file.
func fileIn(dir, rel string) string { return filepath.Join(dir, filepath.FromSlash(rel)) }
