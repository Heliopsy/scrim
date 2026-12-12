// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/fsview"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/projectscan"
)

// ProjectOverlay turns the project file overlay on or off.
var ProjectOverlay = config.Register(config.Spec[bool]{
	Key: "run.project-overlay",
	Description: "The stricter mode: show the agent each project file holding secret values (the files " +
		"run.scan-project reads) as a read-only copy in which every value is replaced by its placeholder, so programs " +
		"in the session never read the real value; they send the placeholder, and scrim's forward proxy injects the " +
		"value toward the hosts it is bound to. A file git tracks unchanged against HEAD is left as it is: the repository " +
		"holds the same content, and a copy would break git. Needs the namespace filesystem view (Linux). Off (the default), programs " +
		"read the real files: the values are redacted from provider traffic and watched on egress, and a request " +
		"carrying one toward a host its binding does not name is asked about. Read when scrim run starts. See docs/run.md.",
	Flag: true,
})

// ProjectFiles adds project files to the scan.
var ProjectFiles = config.Register(config.Spec[[]string]{
	Key: "run.project-files",
	Description: "More project files run.scan-project reads and run.project-overlay shows with placeholders, on top of " +
		"the built-in names: project-relative glob patterns where ** matches any number of directories, for example " +
		"config/*.secrets or **/.env.shared. An entry starting with all-keys: treats every value in matching files as " +
		"secret whatever its key's name (all-keys:**/.envrc). As an environment variable: a JSON array or a " +
		"comma-separated list. Read when scrim run starts. See docs/run.md.",
	Validate: func(v []string) error {
		for _, e := range v {
			if _, err := projectscan.ParsePattern(e); err != nil {
				return fmt.Errorf("%q: %w", e, err)
			}
		}
		return nil
	},
})

// ParseProjectFiles turns run.project-files into scan patterns; entries are
// validated with the setting.
func ParseProjectFiles(v []string) []projectscan.Pattern {
	out := make([]projectscan.Pattern, 0, len(v))
	for _, e := range v {
		if p, err := projectscan.ParsePattern(e); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// overlayDir holds the copies, inside the view's directory so the view's
// keeper may mount them again.
const overlayDir = "fsview/overlay"

// overlaySet is the session's copies of project files, by project-relative
// path. A copy is rewritten in place (its inode is what the view mounts)
// whenever the file's scanned content changes.
type overlaySet struct {
	dir, project string
	files        map[string]*overlayCopy
	order        []string
	// roots are the working trees of the project's git repository, and
	// shown the files the overlay leaves alone because git tracked them
	// unchanged against HEAD when they first held values: the repository
	// holds their content, and a read-only copy would break git (status,
	// add and commit would see the placeholders, stash and checkout could
	// not write the file). They stay shown as they are for the session.
	roots []string
	shown map[string]bool
}

type overlayCopy struct {
	source string
	sum    [sha256.Size]byte
}

func newOverlaySet(sessionDir, project string) *overlaySet {
	return &overlaySet{dir: filepath.Join(sessionDir, filepath.FromSlash(overlayDir)), project: project, files: map[string]*overlayCopy{},
		roots: fsview.ProjectRoots(project), shown: map[string]bool{}}
}

// update writes the copy of every scanned file that holds values or was
// overlaid before, and returns the files overlaid for the first time and
// those left shown as they are for the first time (tracked by git,
// unchanged).
func (o *overlaySet) update(res *projectscan.Result, reg []localapi.RegisteredValue) (added, shown []string, err error) {
	if err := os.MkdirAll(o.dir, 0o700); err != nil {
		return nil, nil, err
	}
	place := placer(res, reg)
	unparsed := map[string]bool{}
	for _, u := range res.Unparsed {
		unparsed[u.File] = true
	}
	files := res.FilesWithFindings()
	for _, rel := range o.order {
		if !slices.Contains(files, rel) && slices.Contains(res.Files, rel) && !unparsed[rel] {
			files = append(files, rel)
		}
	}
	shown = o.leaveTracked(&files)
	var errs []error
	for _, rel := range files {
		out, err := res.Render(rel, place)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		sum := sha256.Sum256(out)
		c, ok := o.files[rel]
		if ok && c.sum == sum {
			continue
		}
		if !ok {
			c = &overlayCopy{source: filepath.Join(o.dir, strconv.Itoa(len(o.order))+".copy")}
		}
		if err := writeInPlace(c.source, out); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", rel, err))
			continue
		}
		c.sum = sum
		if !ok {
			o.files[rel] = c
			o.order = append(o.order, rel)
			added = append(added, rel)
		}
	}
	return added, shown, errors.Join(errs...)
}

// leaveTracked takes out of files those shown as they are: files not
// overlaid yet that git tracks unchanged now are added to them. It returns
// the ones added.
func (o *overlaySet) leaveTracked(files *[]string) []string {
	var cands []string
	for _, rel := range *files {
		if o.files[rel] == nil && !o.shown[rel] {
			cands = append(cands, fileIn(o.project, rel))
		}
	}
	var added []string
	if len(cands) > 0 {
		tracked := fsview.TrackedUnchanged(o.roots, cands)
		for _, rel := range *files {
			if o.files[rel] == nil && !o.shown[rel] && tracked[fileIn(o.project, rel)] {
				o.shown[rel] = true
				added = append(added, rel)
			}
		}
	}
	*files = slices.DeleteFunc(*files, func(rel string) bool { return o.shown[rel] })
	return added
}

// writeInPlace replaces a file's content without replacing the file: the
// view's mount shows the file's inode, which must stay the same.
func writeInPlace(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) //nolint:gosec // a file in the session directory
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// placer picks each finding's placeholder from its registration: the
// catalog's declared placeholder, else the shaped one, else the bracket one,
// in the form the finding's place in the file can hold (projectscan.Fit).
func placer(res *projectscan.Result, reg []localapi.RegisteredValue) func(projectscan.Finding) (string, error) {
	type id struct {
		file, key string
		line      int
		decoded   bool
	}
	idx := map[id]int{}
	for i, f := range res.Findings {
		idx[id{f.File, f.Key, f.Line, f.Decoded()}] = i
	}
	return func(f projectscan.Finding) (string, error) {
		i, ok := idx[id{f.File, f.Key, f.Line, f.Decoded()}]
		if !ok || i >= len(reg) || reg[i].Placeholder == "" {
			return "", errors.New("no placeholder was registered for the value")
		}
		rv := reg[i]
		if rv.Unprotected {
			// The data plane does not redact it, so no placeholder stands
			// for it: the copy hides it without suggesting otherwise.
			return strings.Repeat("*", f.Value.Len()), nil
		}
		preferred := rv.Declared
		if preferred == "" {
			preferred = rv.Shaped
		}
		return projectscan.Fit(f, preferred, rv.Placeholder), nil
	}
}

// overlays are the copies for the view.
func (o *overlaySet) overlays() []fsview.Overlay {
	if o == nil {
		return nil
	}
	out := make([]fsview.Overlay, 0, len(o.order))
	for _, rel := range o.order {
		out = append(out, fsview.Overlay{Target: fileIn(o.project, rel), Source: o.files[rel].source})
	}
	return out
}

// entries are the view entries of the named copies.
func (o *overlaySet) entries(rels []string) []fsview.Entry {
	out := make([]fsview.Entry, 0, len(rels))
	for _, rel := range rels {
		if c, ok := o.files[rel]; ok {
			out = append(out, fsview.Entry{Target: fileIn(o.project, rel), Source: c.source, Origin: fsview.OverlayOrigin, ReadOnly: true})
		}
	}
	return out
}

// viewTick is how often the view's covered paths are checked.
const viewTick = 500 * time.Millisecond

// viewWatch keeps a running namespace view whole: it notices a covered path
// replaced, removed or created outside the session and asks the view's
// keeper to cover it again. If the keeper cannot, the agent is stopped: it
// could read the real file otherwise.
type viewWatch struct {
	launch  *fsview.Launch
	project string
	say     func(format string, a ...any)
	stop    func()
	log     *slog.Logger

	mu      sync.Mutex
	entries map[string]fsview.Entry
	seen    map[string]os.FileInfo
	pending []string
	stopped bool
}

// newViewWatch watches entries; seen are their files as they were when the
// view was planned, so a replacement before the agent started is caught at
// the first check.
func newViewWatch(l *fsview.Launch, entries []fsview.Entry, seen map[string]os.FileInfo, project string,
	say func(string, ...any), stop func()) *viewWatch {
	w := &viewWatch{launch: l, project: project, say: say, stop: stop,
		entries: map[string]fsview.Entry{}, seen: map[string]os.FileInfo{}}
	for _, e := range entries {
		w.entries[e.Target] = e
		if fi, ok := seen[e.Target]; ok {
			w.seen[e.Target] = fi
		} else {
			w.seen[e.Target], _ = os.Stat(e.Target)
		}
	}
	return w
}

// statEntries records the files the view's entries cover now.
func statEntries(entries []fsview.Entry) map[string]os.FileInfo {
	out := make(map[string]os.FileInfo, len(entries))
	for _, e := range entries {
		out[e.Target], _ = os.Stat(e.Target)
	}
	return out
}

// changed returns the covered paths whose file is not the one seen last.
func (w *viewWatch) changed() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	for t := range w.entries {
		cur, _ := os.Stat(t)
		prev := w.seen[t]
		if (prev == nil) != (cur == nil) || prev != nil && !os.SameFile(prev, cur) {
			out = append(out, t)
		}
		w.seen[t] = cur
	}
	slices.Sort(out)
	return out
}

// add covers new entries; the next ensure mounts them.
func (w *viewWatch) add(es []fsview.Entry) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, e := range es {
		w.entries[e.Target] = e
		w.seen[e.Target], _ = os.Stat(e.Target)
		w.pending = append(w.pending, e.Target)
	}
}

// hidden reports whether target is covered by a hidden entry.
func (w *viewWatch) hidden(target string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	e, ok := w.entries[target]
	return ok && e.Hidden()
}

// ensure has the keeper cover the changed and pending paths.
func (w *viewWatch) ensure(changed []string) {
	w.mu.Lock()
	targets := append(slices.Clone(w.pending), changed...)
	w.pending = nil
	var es []fsview.Entry
	for _, t := range targets {
		if e, ok := w.entries[t]; ok && !slices.ContainsFunc(es, func(x fsview.Entry) bool { return x.Target == t }) {
			es = append(es, e)
		}
	}
	stopped := w.stopped
	w.mu.Unlock()
	if len(es) == 0 || stopped {
		return
	}
	if err := w.launch.Ensure(es); err != nil {
		w.mu.Lock()
		w.stopped = true
		w.mu.Unlock()
		w.say("WARNING: a covered file changed outside the session and the filesystem view could not cover it again (%v); stopping the agent", err)
		w.stop()
		return
	}
	logVanished(w.log, w.launch.Skipped())
}

// newProjectFiles reports whether a project file the scan would read
// appeared in the project directory or a directory holding a scanned file
// since the last scan.
func (w *viewWatch) newProjectFiles(res *projectscan.Result) bool {
	dirs := map[string]bool{".": true}
	for _, f := range res.Files {
		dirs[filepath.ToSlash(filepath.Dir(filepath.FromSlash(f)))] = true
	}
	for d := range dirs {
		des, err := os.ReadDir(fileIn(w.project, d))
		if err != nil {
			continue
		}
		for _, de := range des {
			if !de.Type().IsRegular() {
				continue
			}
			rel := de.Name()
			if d != "." {
				rel = d + "/" + rel
			}
			if projectscan.Matches(rel) && !slices.Contains(res.Files, rel) &&
				!slices.ContainsFunc(res.Skipped, func(s string) bool { return strings.HasPrefix(s, rel+":") }) {
				return true
			}
		}
	}
	return false
}
