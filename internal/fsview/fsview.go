// SPDX-License-Identifier: AGPL-3.0-only

// Package fsview builds the session filesystem view of `scrim run`
// (specs/credential-injection, "Session filesystem view for fixed paths" and
// "Filesystem view fallback without namespaces"; tasks 10a.7, 10a.8).
//
// Some tools read credentials from a fixed path in the home directory and
// have no variable to point them elsewhere (doctl's config.yaml), or find
// the home directory through the password database instead of HOME. The
// view covers those paths for the agent's process tree:
//
//   - namespace (Linux): the agent starts in an unprivileged user and mount
//     namespace that maps only the caller's own uid and gid. Each covered
//     path that exists, in $HOME and in the password-database home, has the
//     generated placeholder file bind-mounted over it, or an empty,
//     unreadable, read-only file or directory when it is hidden. The rest
//     of the filesystem is unchanged. The agent runs without capabilities,
//     so it cannot unmount them, and the kernel locks the mounts against a
//     nested namespace. The real files are not readable from the session.
//   - seatbelt (macOS): the agent starts under sandbox-exec with a generated
//     Seatbelt profile that denies reading, writing and connecting to the
//     covered paths wherever they are, for the agent's whole process tree
//     (seatbelt.go). It cannot show a replacement at a path, so a replaced
//     path is hidden too.
//   - home (fallback, hosts without either): HOME points
//     at a session home that mirrors the real one with symbolic links,
//     except the covered paths, which link to the generated file or are
//     left out. Tools that bypass HOME still reach the real files; [Gaps]
//     names them and `scrim status` lists them.
//
// Covered paths are the fixed paths of the applied tool profiles
// (profiles.Rendered.Paths), the patterns in run.fs-view-hide, and scrim's
// own files ([OwnPath]: the daemon's config files, the targets of its file:
// references, its key and state directories) that the agent's user can
// read. Own files are absolute paths: the namespace view hides them
// wherever they are, the home mirror only under $HOME, and a readable one
// it cannot hide refuses the view unless run.fs-view-allow-readable-own-files
// says otherwise.
//
// The namespace is set up by the scrim executable itself, started again
// under the name [HelperName] by [Wrap]: Go cannot run code between fork and
// exec, so the mounts happen in that helper, which then executes the agent
// in place with every capability dropped. Programs that embed this package
// call [Main] first thing in main (and in TestMain), or the helper never
// runs and every wrapped start is refused.
package fsview

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/heliopsy/scrim/internal/config"
)

// Modes of run.fs-view and of a built [Plan].
const (
	// ModeAuto uses a namespace where the host allows one and the home
	// mirror elsewhere.
	ModeAuto = "auto"
	// ModeNamespace requires the namespace view: scrim run refuses to start
	// the agent when the host has no unprivileged user namespaces.
	ModeNamespace = "namespace"
	// ModeHome always uses the home mirror.
	ModeHome = "home"
	// ModeOff leaves the home directory as it is.
	ModeOff = "off"
)

// Settings owned by the filesystem view.
var (
	// Setting picks the view.
	Setting = config.Register(config.Spec[string]{
		Key:     "run.fs-view",
		Default: ModeAuto,
		Enum:    []string{ModeAuto, ModeNamespace, ModeSeatbelt, ModeHome, ModeOff},
		Description: "Session filesystem view for credential files at fixed home paths and scrim's own secret files: auto (a user and mount namespace " +
			"where the host allows it, a Seatbelt profile on macOS, the home mirror elsewhere), namespace (refuse to start the agent without one), " +
			"seatbelt (macOS: refuse to start the agent without sandbox-exec), " +
			"home (HOME points at a mirror of the home directory without the real credential files) or off. " +
			"See docs/run.md.",
		Flag: true,
	})

	// Hide lists home-relative paths hidden in every session.
	Hide = config.Register(config.Spec[[]string]{
		Key:     "run.fs-view-hide",
		Default: DefaultHide,
		Description: "Home-relative paths or glob patterns hidden by the session filesystem view in addition to the " +
			"fixed paths of the applied tool profiles; a leading ! takes matches out again. A ** segment matches any " +
			"number of directories (**/.env hides the .env file of every project under the home directory): such a " +
			"pattern matches regular files only, found by a walk of the home directory bounded in depth, entries and " +
			"time that skips dependency and cache directories. See docs/run.md.",
		Validate: func(v []string) error {
			for _, p := range v {
				if err := checkPattern(strings.TrimPrefix(p, "!")); err != nil {
					return fmt.Errorf("%q: %w", p, err)
				}
			}
			return nil
		},
	})
)

// AllowReadableOwn lets the view start although it cannot hide some of
// scrim's own files that the agent's user can read.
var AllowReadableOwn = config.Register(config.Spec[bool]{
	Key:       "run.fs-view-allow-readable-own-files",
	Weakening: true,
	Flag:      true,
	Description: "Start scrim run sessions even when the filesystem view cannot hide some of scrim's own secret files " +
		"(file: reference targets, config files, key and state directories) that the agent's user can read: outside " +
		"$HOME with the home mirror, or above a path the session needs. Off, scrim run refuses to start the agent. See docs/run.md.",
})

// DefaultHide is run.fs-view-hide's default: ssh private keys, not their
// public halves, and the .env files of every project under the home
// directory (the names the project scan reads), not their examples.
var DefaultHide = []string{
	".ssh/id_*", "!.ssh/id_*.pub",
	"**/.env", "**/.env.*", "**/*.env",
	"!**/*.example", "!**/*.sample", "!**/*.template", "!**/*.dist", "!**/*.defaults", "!**/*.tmpl", "!**/*.tpl",
}

// HideOrigin names run.fs-view-hide as the origin of an entry.
const HideOrigin = "run.fs-view-hide"

// OwnPath is an absolute file or directory scrim itself reads secrets or
// key material from, as the daemon reports it.
type OwnPath struct {
	Path   string
	Origin string
	// Control marks a path that holds no secret but leads to scrim's
	// control (the admin socket, the daemon info file). The namespace view
	// hides it like the others; the home mirror, which cannot hide a path
	// outside $HOME, leaves it out instead of refusing the session (a gap
	// it lists).
	Control bool
	// ReadOnly marks a file the session may read but not change (a config
	// file without literal secrets). The view marks its entry ReadOnly and
	// leaves it hidden; the caller shows a copy (Entry.Source) when it can.
	ReadOnly bool
}

// Path is a home-relative path to cover.
type Path struct {
	// Home is relative to the home directory, slash-separated.
	Home string
	// Source is the absolute path of the generated replacement, or "" to
	// hide the path.
	Source string
	// Origin is the tool profile (or HideOrigin) that asked for it.
	Origin string
}

// Entry is one covered path in one home directory.
type Entry struct {
	// Home is the path relative to the home directory.
	Home string `json:"home"`
	// Target is the absolute path the agent sees.
	Target string `json:"target"`
	// Source is the generated replacement shown at Target; "" hides it.
	Source string `json:"source,omitempty"`
	// Dir is true when Target is a directory.
	Dir    bool   `json:"dir,omitempty"`
	Origin string `json:"origin"`
	// Own is set for one of scrim's own files, hidden wherever it is.
	Own bool `json:"own,omitempty"`
	// ReadOnly mounts a replacement read-only (project file overlays, the
	// public halves of hidden ssh keys). A hidden path is always read-only.
	ReadOnly bool `json:"read_only,omitempty"`
	// Control is set for an own entry that leads to scrim's control
	// rather than holding a secret ([OwnPath.Control]).
	Control bool `json:"control,omitempty"`
}

// Origins of entries.
const (
	// OverlayOrigin names the project file overlay.
	OverlayOrigin = "project file"
	// AncestorOrigin names a dotenv or hidden file in the working directory
	// or a directory above it.
	AncestorOrigin = "working directory or above"
	// UnparsedOrigin names a project file the scan could not parse.
	UnparsedOrigin = "project file, not parsed"
	// SSHPublicOrigin names a hidden private key file shown as its public
	// key: scrim's ssh-agent serves the key, and ssh -i reads the public
	// half to pick it.
	SSHPublicOrigin = "ssh key, public half"
	// SSHConfigOrigin names a system ssh client configuration file shown as
	// a copy owned by the user, which OpenSSH accepts inside the session.
	SSHConfigOrigin = "system ssh config, owned by you"
)

// Overlay is a project file shown with placeholders: Source, a copy in the
// session directory, is mounted read-only over Target, the real file.
type Overlay struct {
	Target string
	Source string
}

// Hidden reports whether the entry hides its target.
func (e Entry) Hidden() bool { return e.Source == "" }

// Availability says whether the namespace view works on this host.
type Availability struct {
	Namespace bool `json:"namespace"`
	// Seatbelt is set on macOS when sandbox-exec can apply a profile.
	Seatbelt bool   `json:"seatbelt,omitempty"`
	Reason   string `json:"reason,omitempty"`
	// Fix is the one-time step that makes the namespace view work, when
	// the cause is known (Ubuntu's AppArmor restriction, a seccomp filter).
	Fix string `json:"fix,omitempty"`
	// Seccomp is set when a seccomp filter on scrim refuses the
	// namespaces (a container under Docker's or containerd's default
	// profile): scrim run then starts the weaker session only with
	// run.allow-degraded.
	Seccomp bool `json:"seccomp,omitempty"`
}

// Input is what a plan is built from.
type Input struct {
	// Mode is run.fs-view; empty is off.
	Mode string
	// Available reports whether the namespace view works. It is called
	// only when the namespace view would cover something.
	Available func() Availability
	// Home is $HOME as the agent inherits it.
	Home string
	// PasswdHome is the home directory in the password database; empty
	// looks it up.
	PasswdHome string
	// Paths are the tool profiles' fixed paths.
	Paths []Path
	// Hide are run.fs-view-hide patterns.
	Hide []string
	// SessionDir is the session directory; the view keeps its files in
	// SessionDir/fsview.
	SessionDir string
	// Own are scrim's own files, hidden when the agent's user can read
	// them (unreadable and missing ones are skipped).
	Own []OwnPath
	// Keep are paths the session needs (the session directory, the agent
	// API socket, the scrim executable): an own path at or above one of
	// them cannot be hidden.
	Keep []string
	// AllowReadableOwn starts the view although some readable own files
	// cannot be hidden (run.fs-view-allow-readable-own-files, weakening);
	// they are listed in Plan.Exposed.
	AllowReadableOwn bool
	// Overlay are project files shown with placeholders (namespace view
	// only). An overlay wins over a hide pattern for the same file.
	Overlay []Overlay
	// Visible are files a hide pattern must not hide: project files the
	// scan read and found no secret value in, which the session's programs
	// may need.
	Visible []string
	// WorkDir is the agent's working directory. Every directory from it up
	// to / is checked directly, whatever the walk's bounds: a dotenv file
	// (projectscan.DotenvName) or a file matching a hide pattern in one of
	// them is hidden.
	WorkDir string
	// HideFiles are absolute files to hide: project files the scan could
	// not parse confidently.
	HideFiles []string
}

// Plan is the view for one session. It holds paths only.
type Plan struct {
	// Mode is the view in effect: namespace, home or off.
	Mode string `json:"mode"`
	// Requested is run.fs-view.
	Requested string `json:"requested"`
	// Fallback is set when auto fell back to the home mirror, with the
	// reason the namespace view is unavailable.
	Fallback string `json:"fallback,omitempty"`
	// FallbackFix is the one-time step that gives the namespace view
	// instead, when its cause is known.
	FallbackFix string `json:"fallback_fix,omitempty"`
	// Homes are the home directories covered.
	Homes []string `json:"homes,omitempty"`
	// Entries are the covered paths, by target.
	Entries []Entry `json:"entries,omitempty"`
	// SessionHome is HOME for the agent in home mode.
	SessionHome string `json:"session_home,omitempty"`
	// Gaps are what the view does not cover.
	Gaps []string `json:"gaps,omitempty"`
	// Exposed are scrim's own files the agent's user can read and the view
	// does not hide, each with the reason; only with AllowReadableOwn.
	Exposed []string `json:"exposed,omitempty"`
	// Overlaid counts the project files shown with placeholders.
	Overlaid int `json:"overlaid,omitempty"`
	// OverlaySkipped says why project files are not overlaid: the view is
	// not the namespace view.
	OverlaySkipped string `json:"overlay_skipped,omitempty"`
	// Tracked are files a hide pattern, the working directory's ancestors
	// or an unparsed project file would hide that git tracks unchanged
	// against HEAD in the working directory's repository: the repository
	// holds their content, and hiding them breaks git, so they are shown.
	Tracked []string `json:"tracked,omitempty"`
	// HideBound is set when the walk for ** patterns stopped at a bound;
	// files beyond it are not hidden.
	HideBound string `json:"hide_bound,omitempty"`
	// Uncovered are files the view should hide but cannot: outside $HOME
	// in the home mirror.
	Uncovered []string `json:"uncovered,omitempty"`

	dir  string
	home string
}

// Active reports whether the view changes anything for the agent.
func (p *Plan) Active() bool { return p != nil && p.Mode != ModeOff && len(p.Entries) > 0 }

// Gap texts, shared by plans and status.
var (
	gapsNamespace = []string{
		"setuid programs (sudo, newuidmap and so rootless podman) gain no privileges inside the view's user namespace; use run.fs-view: home for such sessions",
		"services outside the session (systemd --user, D-Bus, ssh to localhost, a container engine's daemon) can still read the real files on the agent's behalf",
		"a covered path created after the session started is not covered, nor (for ** patterns) a file beyond the walk's bounds",
	}
	gapsHome = []string{
		"tools that find the home directory through the password database instead of HOME (ssh, scp, sftp, git over ssh) read the real files",
		"the real files stay readable at their absolute paths in the real home directory: the mirror only changes where HOME leads",
		"new files at the top of the home directory or inside a mirrored credential directory stay in the session home and are removed with it",
		"scrim's admin socket and daemon info file stay visible; the admin API refuses processes of the session",
	}
	gapsSeatbelt = []string{
		"a tool that reads a credential file at its fixed path, ignoring the variable its tool profile sets, gets an error instead of the placeholder version: Seatbelt cannot show another file at a path",
		"services outside the session (launchd agents, ssh to localhost, a container engine's daemon) can still read the real files on the agent's behalf",
		"a directory that holds a hidden path cannot be renamed or removed from the session",
		"Seatbelt does not nest: an agent that sandboxes its commands with Seatbelt (Codex's --sandbox, Claude Code's sandbox mode) cannot inside the session; run Codex with --sandbox danger-full-access and Claude Code with its sandbox off (docs/run.md)",
	}
	gapsDarwin = "credentials kept in the macOS Keychain (git-credential-osxkeychain, docker-credential-osxkeychain, gh's keyring) are not files and are not covered"
	gapsOff    = []string{"the real credential files in the home directory are readable from the session"}
)

// Gaps lists what a view in mode does not cover.
func Gaps(mode string) []string {
	var out []string
	switch mode {
	case ModeNamespace:
		out = slices.Clone(gapsNamespace)
	case ModeSeatbelt:
		out = slices.Clone(gapsSeatbelt)
		out = append(out, gapsDarwin)
	case ModeHome:
		out = slices.Clone(gapsHome)
		if runtime.GOOS == "darwin" {
			out = append(out, gapsDarwin)
		}
	default:
		out = slices.Clone(gapsOff)
	}
	return out
}

// Resolve picks the view a requested mode gives on a host: the mode in
// effect, and the fallback reason when auto falls back.
func Resolve(requested string, avail Availability) (mode, fallback string, err error) {
	switch requested {
	case "", ModeOff:
		return ModeOff, "", nil
	case ModeHome:
		if runtime.GOOS == "windows" {
			return "", "", errors.New("run.fs-view is home, but Windows tools find the home directory through USERPROFILE and the profile, not HOME; set run.fs-view: off")
		}
		return ModeHome, "", nil
	case ModeNamespace:
		if !avail.Namespace {
			if avail.Fix != "" {
				return "", "", fmt.Errorf("run.fs-view is namespace, but this host has no unprivileged user and mount namespaces: %s; to fix it once: %s", avail.Reason, avail.Fix)
			}
			return "", "", fmt.Errorf("run.fs-view is namespace, but this host has no unprivileged user and mount namespaces: %s", avail.Reason)
		}
		return ModeNamespace, "", nil
	case ModeSeatbelt:
		if !avail.Seatbelt {
			return "", "", fmt.Errorf("run.fs-view is seatbelt, but this host cannot apply a Seatbelt profile: %s", avail.Reason)
		}
		return ModeSeatbelt, "", nil
	case ModeAuto:
		if avail.Namespace {
			return ModeNamespace, "", nil
		}
		if avail.Seatbelt {
			return ModeSeatbelt, "", nil
		}
		if runtime.GOOS == "windows" {
			// The home mirror only redirects HOME, which Windows tools do
			// not read: a view there would claim cover it does not give.
			return ModeOff, "Windows has no filesystem view: " + avail.Reason, nil
		}
		return ModeHome, avail.Reason, nil
	}
	return "", "", fmt.Errorf("run.fs-view %q is not one of auto, namespace, seatbelt, home, off", requested)
}

// Build resolves the covered paths in the home directories and picks the
// view. It reads directory listings and file types, never file contents,
// and writes nothing; [Plan.Prepare] does.
func Build(in Input) (*Plan, error) {
	p := &Plan{Requested: in.Mode, Mode: ModeOff, dir: filepath.Join(in.SessionDir, "fsview"), home: filepath.Clean(in.Home)}
	if p.Requested == "" {
		p.Requested = ModeOff
	}
	if in.Mode == "" || in.Mode == ModeOff {
		p.Gaps = Gaps(ModeOff)
		return p, nil
	}
	if runtime.GOOS == "windows" {
		// Decided before HOME is looked at: Windows usually has none.
		mode, fallback, err := Resolve(in.Mode, Availability{Reason: "no user or mount namespaces"})
		if err != nil {
			return nil, err
		}
		p.Mode, p.Fallback, p.Gaps = mode, fallback, Gaps(mode)
		return p, nil
	}
	if in.Home == "" || !filepath.IsAbs(in.Home) {
		return nil, errors.New("the session filesystem view needs an absolute HOME")
	}
	pw := in.PasswdHome
	if pw == "" {
		if u, err := user.Current(); err == nil {
			pw = u.HomeDir
		}
	}
	// Probe only when there is something to cover: a probe starts a
	// process, and a session with nothing to hide needs no namespace.
	homes := uniqueHomes(in.Home, pw)
	roots := projectRoots(in.WorkDir)
	nsEntries, bound, err := entries(homes, in.Paths, in.Hide, false, roots)
	if err != nil {
		return nil, err
	}
	abs, absBound, err := absoluteEntries(in.Hide, in.WorkDir, homes, in.HideFiles)
	if err != nil {
		return nil, err
	}
	if bound == "" {
		bound = absBound
	}
	p.HideBound = bound
	nsEntries = unhide(mergeAbsolute(nsEntries, abs), in.Visible, in.Overlay)
	nsEntries, p.Tracked = showTracked(nsEntries, roots)
	own, blocked := ownEntries(in.Own, in.Keep)
	avail := Availability{Reason: "not checked"}
	// On macOS auto always probes: the Seatbelt view also covers paths
	// that do not exist yet and scrim's admin socket.
	if in.Mode == ModeNamespace || in.Mode == ModeSeatbelt || (in.Mode == ModeAuto &&
		(runtime.GOOS == "darwin" || len(nsEntries)+len(own)+len(blocked)+len(in.Overlay) > 0)) {
		if in.Available != nil {
			avail = in.Available()
		} else {
			avail = Availability{Reason: "no check available"}
		}
	}
	mode, fallback, err := Resolve(in.Mode, avail)
	if err != nil {
		return nil, err
	}
	p.Mode, p.Fallback = mode, fallback
	if fallback != "" {
		p.FallbackFix = avail.Fix
	}
	switch mode {
	case ModeNamespace, ModeSeatbelt:
		p.Homes, p.Entries = homes, mergeOwn(mergeOverlay(nsEntries, in.Overlay), own)
		if mode == ModeSeatbelt {
			// Seatbelt cannot show another file at a path: a replaced or
			// overlaid path is hidden, and the tool follows its profile's
			// variable.
			for i := range p.Entries {
				p.Entries[i].Source = ""
			}
			break
		}
		for _, e := range p.Entries {
			if e.Origin == OverlayOrigin {
				p.Overlaid++
			}
		}
	case ModeHome:
		p.Homes = []string{p.home}
		if p.Entries, _, err = entries(p.Homes, in.Paths, in.Hide, true, roots); err != nil {
			return nil, err
		}
		var inHome []Entry
		for _, e := range abs {
			rel, err := filepath.Rel(p.home, e.Target)
			if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				p.Uncovered = append(p.Uncovered, e.Target)
				continue
			}
			e.Home = filepath.ToSlash(rel)
			inHome = append(inHome, e)
		}
		p.Entries = unhide(mergeAbsolute(p.Entries, inHome), in.Visible, in.Overlay)
		p.Entries, p.Tracked = showTracked(p.Entries, roots)
		p.Uncovered = slices.DeleteFunc(p.Uncovered, func(t string) bool { return slices.Contains(p.Tracked, t) })
		p.Uncovered = slices.DeleteFunc(p.Uncovered, func(t string) bool {
			return slices.ContainsFunc(in.Visible, func(v string) bool { return realPath(v) == realPath(t) })
		})
		var under []Entry
		for _, e := range own {
			if e.Control {
				// Reached by absolute path, never through HOME: the
				// mirror cannot hide it (listed in gapsHome).
				continue
			}
			rel, err := filepath.Rel(p.home, e.Target)
			if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				blocked = append(blocked, e.Target+" ("+e.Origin+") is outside $HOME, and the home mirror only hides paths under it")
				continue
			}
			e.Home = filepath.ToSlash(rel)
			under = append(under, e)
		}
		p.Entries = mergeOwn(p.Entries, under)
		if len(p.Entries) > 0 {
			p.SessionHome = filepath.Join(p.dir, "home")
		}
	}
	if len(blocked) > 0 && mode != ModeOff {
		if !in.AllowReadableOwn {
			return nil, fmt.Errorf("the agent's user can read scrim's own secret files that the %s view cannot hide: %s; "+
				"run scrim as another user (sudo scrim install --system --agent-user $USER), use the namespace view, "+
				"or set %s to start anyway", mode, strings.Join(blocked, "; "), AllowReadableOwn.Name())
		}
		p.Exposed = blocked
	}
	p.Gaps = Gaps(mode)
	if mode != ModeNamespace && len(in.Overlay) > 0 {
		p.OverlaySkipped = "project files are overlaid only in the namespace view; this session's view is " + mode
		if p.Fallback != "" {
			p.OverlaySkipped += " (" + p.Fallback + ")"
		}
	}
	return p, nil
}

// realPath is path with symbolic links resolved, or path itself.
func realPath(path string) string {
	if r, err := filepath.EvalSymlinks(path); err == nil {
		return r
	}
	return filepath.Clean(path)
}

// unhide drops the hide-pattern entries for files that are visible or
// overlaid, compared by their real paths.
func unhide(entries []Entry, visible []string, overlay []Overlay) []Entry {
	if len(visible)+len(overlay) == 0 {
		return entries
	}
	keep := map[string]bool{}
	for _, v := range visible {
		keep[realPath(v)] = true
	}
	for _, o := range overlay {
		keep[realPath(o.Target)] = true
	}
	return slices.DeleteFunc(entries, func(e Entry) bool {
		return (e.Origin == HideOrigin || e.Origin == AncestorOrigin) && !e.Dir && keep[realPath(e.Target)]
	})
}

// mergeOverlay adds an entry per overlaid project file that exists and is a
// regular file, mounted read-only from its copy. A profile's replacement
// for the same file wins: the profile's generated file holds placeholders
// already.
func mergeOverlay(entries []Entry, overlay []Overlay) []Entry {
	out := slices.Clone(entries)
	for _, o := range overlay {
		st, err := os.Stat(o.Target)
		if err != nil || !st.Mode().IsRegular() || !filepath.IsAbs(o.Target) || !filepath.IsAbs(o.Source) {
			continue
		}
		real := realPath(o.Target)
		if slices.ContainsFunc(out, func(e Entry) bool { return realPath(e.Target) == real }) {
			continue
		}
		out = append(out, Entry{Target: filepath.Clean(o.Target), Source: o.Source, Origin: OverlayOrigin, ReadOnly: true})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Target < out[j].Target })
	return out
}

// ownEntries turns scrim's own files into hidden entries with absolute
// targets: those that exist and that this user can read. One at or above a
// path the session needs is returned in blocked instead, with the reason.
func ownEntries(own []OwnPath, keep []string) (out []Entry, blocked []string) {
	var keepReal []string
	for _, k := range keep {
		if k == "" || !filepath.IsAbs(k) {
			continue
		}
		keepReal = append(keepReal, filepath.Clean(k))
		if r, err := filepath.EvalSymlinks(k); err == nil {
			keepReal = append(keepReal, r)
		}
	}
	seen := map[string]bool{}
	for _, o := range own {
		if o.Path == "" || !filepath.IsAbs(o.Path) {
			continue
		}
		target := filepath.Clean(o.Path)
		if seen[target] {
			continue
		}
		seen[target] = true
		st, err := os.Stat(target)
		if err != nil || !readable(target, st.IsDir()) {
			continue
		}
		cands := []string{target}
		if r, err := filepath.EvalSymlinks(target); err == nil && r != target {
			cands = append(cands, r)
		}
		var needed string
		for _, c := range cands {
			for _, k := range keepReal {
				if k == c || strings.HasPrefix(k, c+string(filepath.Separator)) || c == string(filepath.Separator) {
					needed = k
				}
			}
		}
		if needed != "" {
			blocked = append(blocked, target+" ("+o.Origin+") holds "+needed+", which the session needs")
			continue
		}
		out = append(out, Entry{Target: target, Dir: st.IsDir(), Origin: o.Origin, Own: true, Control: o.Control, ReadOnly: o.ReadOnly && !st.IsDir()})
	}
	return out, blocked
}

// mergeOwn adds own entries to entries: a target already covered keeps its
// entry, an own entry inside a covered directory is dropped (the
// directory's view already does not show it), and an entry inside a
// hidden own directory is dropped (the directory is hidden whole).
func mergeOwn(entries, own []Entry) []Entry {
	if len(own) == 0 {
		return entries
	}
	out := slices.Clone(entries)
	for _, e := range own {
		if !slices.ContainsFunc(out, func(x Entry) bool { return x.Target == e.Target }) {
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Target < out[j].Target })
	kept := out[:0]
	var dirs []Entry
	for _, e := range out {
		inside := slices.ContainsFunc(dirs, func(d Entry) bool {
			return (d.Own || e.Own) && strings.HasPrefix(e.Target, d.Target+string(filepath.Separator))
		})
		if inside {
			continue
		}
		if e.Dir {
			dirs = append(dirs, e)
		}
		kept = append(kept, e)
	}
	return kept
}

// uniqueHomes returns the home directories to cover, one per real
// directory.
func uniqueHomes(homes ...string) []string {
	var out, seen []string
	for _, h := range homes {
		if h == "" || !filepath.IsAbs(h) {
			continue
		}
		h = filepath.Clean(h)
		real, err := filepath.EvalSymlinks(h)
		if err != nil {
			real = h
		}
		if slices.Contains(seen, real) {
			continue
		}
		seen = append(seen, real)
		out = append(out, h)
	}
	return out
}

// entries expands paths and hide patterns in each home. A replacement wins
// over a hide for the same path, the first replacement over a later one.
// keepMissing keeps replacements whose target does not exist (the home
// mirror can show them; a mount cannot).
func entries(homes []string, paths []Path, hide []string, keepMissing bool, roots []string) ([]Entry, string, error) {
	var out []Entry
	var bound string
	for _, home := range homes {
		byRel := map[string]int{}
		add := func(e Entry) {
			if i, ok := byRel[e.Home]; ok {
				if out[i].Hidden() && !e.Hidden() {
					out[i] = e
				}
				return
			}
			byRel[e.Home] = len(out)
			out = append(out, e)
		}
		for _, pth := range paths {
			if err := checkRelative(pth.Home); err != nil {
				return nil, "", fmt.Errorf("tool profile %s: path %q: %w", pth.Origin, pth.Home, err)
			}
			e := Entry{Home: pth.Home, Target: filepath.Join(home, filepath.FromSlash(pth.Home)), Source: pth.Source, Origin: pth.Origin}
			st, err := os.Stat(e.Target)
			exists := err == nil
			if exists {
				e.Dir = st.IsDir()
			}
			if e.Source != "" {
				// The caller passes a source only when the profile generates
				// it; in a dry run it is not written yet.
				src, err := os.Stat(e.Source)
				switch {
				case err != nil && !errors.Is(err, os.ErrNotExist):
					return nil, "", fmt.Errorf("tool profile %s: %w", pth.Origin, err)
				case err != nil:
				case exists && src.IsDir() != e.Dir:
					// A file where the real path is a directory, or the
					// other way round: hide rather than guess.
					e.Source = ""
				case !exists:
					e.Dir = src.IsDir()
				}
			}
			if !exists && (e.Source == "" || !keepMissing) {
				continue
			}
			add(e)
		}
		matched, b, err := expandHide(home, hide, roots...)
		if err != nil {
			return nil, "", err
		}
		if b != "" && bound == "" {
			bound = b
		}
		for _, rel := range matched {
			target := filepath.Join(home, filepath.FromSlash(rel))
			st, err := os.Stat(target)
			if err != nil {
				continue
			}
			add(Entry{Home: rel, Target: target, Dir: st.IsDir(), Origin: HideOrigin})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Target < out[j].Target })
	return out, bound, nil
}

// expandHide matches the hide patterns in home, applying ! exclusions in
// order. Patterns with a ** segment are matched against one bounded walk of
// home (walkHome); bound says where that walk stopped early, if it did.
func expandHide(home string, patterns []string, roots ...string) ([]string, string, error) {
	var out []string
	var deep []string
	for _, pat := range patterns {
		if strings.HasPrefix(pat, "!") {
			continue
		}
		if err := checkPattern(pat); err != nil {
			return nil, "", fmt.Errorf("%s %q: %w", HideOrigin, pat, err)
		}
		if hasDoubleStar(pat) && !filepath.IsAbs(pat) {
			deep = append(deep, pat)
		}
	}
	var walked []string
	var bound string
	if len(deep) > 0 {
		walked, bound = walkHome(home, deep, roots...)
	}
	for _, pat := range patterns {
		neg := strings.HasPrefix(pat, "!")
		pat = strings.TrimPrefix(pat, "!")
		if err := checkPattern(pat); err != nil {
			return nil, "", fmt.Errorf("%s %q: %w", HideOrigin, pat, err)
		}
		if neg {
			out = slices.DeleteFunc(out, func(rel string) bool { return matchPath(pat, rel) })
			continue
		}
		if strings.HasPrefix(pat, "/") {
			continue // absoluteEntries
		}
		if hasDoubleStar(pat) {
			for _, rel := range walked {
				if matchPath(pat, rel) && !slices.Contains(out, rel) {
					out = append(out, rel)
				}
			}
			continue
		}
		matches, err := filepath.Glob(filepath.Join(home, filepath.FromSlash(pat)))
		if err != nil {
			return nil, "", fmt.Errorf("%s %q: %w", HideOrigin, pat, err)
		}
		for _, m := range matches {
			rel, err := filepath.Rel(home, m)
			if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
				continue
			}
			rel = filepath.ToSlash(rel)
			if !slices.Contains(out, rel) {
				out = append(out, rel)
			}
		}
	}
	return out, bound, nil
}

// checkPattern validates a run.fs-view-hide pattern: home-relative or
// absolute.
func checkPattern(p string) error {
	if strings.HasPrefix(p, "/") {
		return checkAbsolute(p)
	}
	return checkRelative(p)
}

// checkRelative validates a home-relative path or pattern.
func checkRelative(p string) error {
	switch {
	case p == "" || p == "." || p == "*" || p == "**" || strings.Trim(p, "*/") == "":
		return errors.New("must name a path below the home directory")
	case strings.Contains(p, "**") && slices.ContainsFunc(strings.Split(p, "/"), func(seg string) bool {
		return strings.Contains(seg, "**") && seg != "**"
	}):
		return errors.New("** must be a whole path segment")
	case filepath.IsAbs(p) || strings.HasPrefix(p, "/"):
		return errors.New("must be relative to the home directory")
	case slices.Contains(strings.Split(p, "/"), ".."):
		return errors.New("must not leave the home directory")
	}
	if _, err := filepath.Match(p, ""); err != nil {
		return err
	}
	return nil
}

// Var is an environment variable the view sets.
type Var struct {
	Name, Value, Why string
}

// Vars are the variables the home mirror sets: HOME and the XDG base
// directories that point into the real home. Other modes set none.
func (p *Plan) Vars(environ []string) []Var {
	if p == nil || p.Mode != ModeHome || p.SessionHome == "" {
		return nil
	}
	out := []Var{{Name: "HOME", Value: p.SessionHome, Why: "session home: mirrors the real one without its credential files (filesystem view fallback)"}}
	env := map[string]string{}
	for _, kv := range environ {
		k, v, _ := strings.Cut(kv, "=")
		env[k] = v
	}
	for _, k := range []string{"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"} {
		v := env[k]
		if v == "" {
			continue
		}
		rel, err := filepath.Rel(p.home, v)
		if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
			continue
		}
		out = append(out, Var{Name: k, Value: filepath.Join(p.SessionHome, rel), Why: "moved into the session home with HOME"})
	}
	return out
}

// Files the namespace view mounts over hidden paths.
const (
	hiddenFile = "hidden"
	hiddenDir  = "hidden.d"
)

// Prepare writes what the view needs into the session directory: the empty
// files mounted over hidden paths, or the mirrored home. The session
// directory's removal removes them.
func (p *Plan) Prepare() error {
	if !p.Active() {
		return nil
	}
	if err := os.MkdirAll(p.dir, 0o700); err != nil {
		return err
	}
	switch p.Mode {
	case ModeNamespace:
		f, err := os.OpenFile(filepath.Join(p.dir, hiddenFile), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		if err := os.Mkdir(filepath.Join(p.dir, hiddenDir), 0o700); err != nil {
			return err
		}
		// Unreadable: `cat` of a hidden path fails instead of printing
		// nothing. The mounts are read-only, so the agent cannot chmod them.
		if err := os.Chmod(filepath.Join(p.dir, hiddenFile), 0); err != nil {
			return err
		}
		return os.Chmod(filepath.Join(p.dir, hiddenDir), 0)
	case ModeHome:
		return p.mirror()
	}
	return nil
}

// mirror builds the session home: symbolic links to every entry of the
// real home, real directories along the way to a covered path, a link to
// the generated file at a replaced path and nothing at a hidden one.
func (p *Plan) mirror() error {
	covered := map[string]Entry{}
	for _, e := range p.Entries {
		covered[e.Home] = e
	}
	return mirrorDir(p.home, p.SessionHome, "", covered)
}

func mirrorDir(real, mir, prefix string, covered map[string]Entry) error {
	if err := os.MkdirAll(mir, 0o700); err != nil {
		return err
	}
	names := map[string]bool{}
	if des, err := os.ReadDir(real); err == nil {
		for _, de := range des {
			names[de.Name()] = true
		}
	}
	for rel := range covered {
		if r, ok := strings.CutPrefix(rel, prefix); ok {
			first, _, _ := strings.Cut(r, "/")
			names[first] = true
		}
	}
	for name := range names {
		rel := prefix + name
		dst := filepath.Join(mir, name)
		if e, ok := covered[rel]; ok {
			if e.Source != "" {
				if err := os.Symlink(e.Source, dst); err != nil {
					return err
				}
			}
			continue
		}
		below := false
		for c := range covered {
			if strings.HasPrefix(c, rel+"/") {
				below = true
				break
			}
		}
		src := filepath.Join(real, name)
		if below {
			if st, err := os.Stat(src); err != nil || st.IsDir() {
				if err := mirrorDir(src, dst, rel+"/", covered); err != nil {
					return err
				}
				continue
			}
		}
		if _, err := os.Lstat(src); err != nil {
			continue
		}
		if err := os.Symlink(src, dst); err != nil {
			return err
		}
	}
	return nil
}

// Readable returns the own paths that exist and this process's user can
// read, for `scrim status` and `scrim doctor`.
func Readable(own []OwnPath) []OwnPath {
	var out []OwnPath
	for _, o := range own {
		if !filepath.IsAbs(o.Path) {
			continue
		}
		if st, err := os.Stat(o.Path); err == nil && readable(o.Path, st.IsDir()) {
			out = append(out, o)
		}
	}
	return out
}
