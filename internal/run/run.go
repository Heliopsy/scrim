// SPDX-License-Identifier: AGPL-3.0-only

// Package run implements `scrim run -- <agent>` (specs/interception,
// "Wrapper mode"; specs/agent-identity, "Session tokens from scrim run").
//
// It makes sure a scrim is running and its data plane is ready, mints a
// session token bound to this process tree, and starts the agent as a child
// with its provider base URLs, forward proxy, CA trust, MCP registration,
// session token and declared placeholders set for that process only. Nothing
// persistent is changed: generated files live in a per-session directory
// removed when the agent exits. Signals are forwarded, the agent's exit code
// is returned, and the session is ended on the way out.
//
// It fails closed: if scrim cannot be started, its data plane is not ready
// or the session cannot be minted, the agent is not started, unless the
// weakening setting run.allow-unredacted-start says otherwise.
package run

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/fsview"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/profiles"
	"github.com/heliopsy/scrim/internal/projectscan"
	"github.com/heliopsy/scrim/internal/runtimedir"
	"github.com/heliopsy/scrim/internal/secret"
	"github.com/heliopsy/scrim/internal/sshuser"
)

// Options configure one run.
type Options struct {
	// Command is the agent and its arguments.
	Command []string
	// Preset forces an agent preset; nil picks one from Command.
	Preset *Preset
	// Environ is the environment to start from; nil means os.Environ.
	Environ []string
	// Dir is the agent's working directory; empty is the current one.
	Dir string
	// Daemon provides the running scrim.
	Daemon Daemon
	// Stdin, Stdout and Stderr are the agent's streams. Messages from
	// scrim run itself go to Notices.
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	// Notices carries scrim run's own messages; it holds them while the
	// agent runs. Nil is a hold over Stderr. Give the run's logger the same
	// hold so its lines wait too.
	Notices *TerminalHold
	// MCP registers `scrim mcp` with agents whose preset supports it.
	MCP bool
	// ScrimPath is the scrim executable for MCP; empty is os.Executable.
	ScrimPath string
	// Placeholders returns the declared placeholders to export for the
	// session's agent. Optional.
	Placeholders func(ctx context.Context, agent string) ([]string, error)
	// Profiles renders the session's tool profiles. Optional.
	Profiles func(ctx context.Context, agent string, sess profiles.Session) (*profiles.Rendered, error)
	// Reserved reports names that must not be exported as placeholders.
	Reserved func(name string) bool
	// SessionName names the session; empty is the agent's base name.
	SessionName string
	// SessionTTL asks for a session lifetime; zero is the server default.
	SessionTTL time.Duration
	// Chain picks the session's chained upstream (run.chain): empty for the
	// daemon's, ChainNone for none, else a URL the daemon allows.
	Chain string
	// CredentialEnv names variables provider credentials are read from
	// (Input.CredentialEnv).
	CredentialEnv map[string]string
	// AllowDegraded starts the session with the home mirror and the open
	// network when a seccomp filter refuses the namespaces
	// (run.allow-degraded); without it scrim run refuses.
	AllowDegraded bool
	// AllowUnredacted starts the agent without scrim when scrim cannot
	// serve it (weakening; run.allow-unredacted-start).
	AllowUnredacted bool
	// RuntimeDir holds session directories; empty is the agent
	// environment's $XDG_RUNTIME_DIR/scrim/run or a per-user temporary
	// directory.
	RuntimeDir string
	// Signals, when set, replaces the process's signal subscription; tests
	// feed it.
	Signals <-chan os.Signal
	// Log receives operational messages. Optional.
	Log *slog.Logger
	// NetLog receives the session network's failures (a connection out of
	// the session that scrim could not carry), at warning level. The CLI
	// points it at run-daemon.log, away from the agent's terminal. Nil
	// is Log.
	NetLog *slog.Logger
	// ScanProject scans the working directory for secret values in project
	// files (.env*, *.tfvars, application config) and registers them for
	// redaction before the agent starts (run.scan-project).
	ScanProject bool
	// ScanInterval is how often the project files are rescanned while the
	// agent runs; zero or negative scans once.
	ScanInterval time.Duration
	// ProjectOverlay shows the agent copies of project files with
	// placeholders in place of their values (run.project-overlay; needs
	// ScanProject and the namespace view).
	ProjectOverlay bool
	// EnvironmentPlaceholders gives secret-looking inherited variables a
	// placeholder (run.environment-placeholders). Their values are
	// registered with the project's either way.
	EnvironmentPlaceholders bool
	// ProjectFiles are more project files to scan (run.project-files).
	ProjectFiles []projectscan.Pattern
	// FSView configures the session filesystem view; the zero value is
	// off.
	FSView FSViewOptions
	// SSHAgent serves scrim's ssh-agent on a socket in the session
	// directory and points SSH_AUTH_SOCK at it (run.ssh-agent).
	SSHAgent bool
	// Network configures the agent's network (run.network); the zero
	// value is open.
	Network NetworkOptions
	// ApprovalRules is set when the policy can ask for an operator's
	// approval; scrim run then warns when the session leaves the agent a
	// way to have approvals decided outside it (see [ApprovalReach]).
	ApprovalRules bool
	// SessionConfig are the project config files of the repository the
	// session starts in (config.ResolveSession). The daemon layers them
	// over its user/global configuration for this session, and hides their
	// own files from it (docs/run.md, "Configuration per repository").
	SessionConfig []string
	// SessionConfigRoot is the directory SessionConfig is in
	// (config.Session.Root); the daemon reads only files inside it.
	SessionConfigRoot string
	// OwnPaths are the own files of the configuration this scrim run
	// resolved, hidden from the session along with those the daemon names,
	// so an older daemon that does not read SessionConfig still hides them.
	OwnPaths []fsview.OwnPath

	// dryRun builds the plan only (PrintEnv).
	dryRun bool
}

// FSViewOptions configure the session filesystem view (package fsview).
type FSViewOptions struct {
	// Mode is run.fs-view; empty is off.
	Mode string
	// Hide are run.fs-view-hide patterns.
	Hide []string
	// Helper is the executable that sets up the namespace view (it calls
	// fsview.Main); empty is os.Executable.
	Helper string
	// Probe checks the namespace view works; nil is fsview.Probe.
	Probe func(ctx context.Context, helper string) fsview.Availability
	// PasswdHome overrides the password-database home; tests set it.
	PasswdHome string
	// AllowReadableOwn starts the agent although the view cannot hide some
	// of scrim's own files its user can read
	// (run.fs-view-allow-readable-own-files, weakening).
	AllowReadableOwn bool
	// ControlSockets and ControlFiles are scrim's admin socket and daemon
	// info file: the Seatbelt view (macOS) denies them to the session.
	ControlSockets, ControlFiles []string
}

func (f FSViewOptions) helper() string {
	if f.Helper != "" {
		return f.Helper
	}
	if exe, err := os.Executable(); err == nil {
		return exe
	}
	return "scrim"
}

// ErrRefused wraps every reason scrim run refuses to start the agent.
var ErrRefused = errors.New("scrim run: the agent was not started")

// degradedRefused refuses a session the auto settings would weaken
// because a seccomp filter refuses the namespaces, which only
// run.allow-degraded allows.
func degradedRefused(what string, a fsview.Availability) error {
	return refused("%s: %s; to fix it once: %s; or set %s to start the session with the home mirror and the open network",
		what, a.Reason, a.Fix, AllowDegraded.Name())
}

func refused(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrRefused, fmt.Sprintf(format, a...))
}

// ExitError carries the agent's exit status.
type ExitError struct {
	Code int
	// Signal is set when the agent was killed by a signal.
	Signal string
}

func (e *ExitError) Error() string {
	if e.Signal != "" {
		return fmt.Sprintf("agent killed by %s", e.Signal)
	}
	return fmt.Sprintf("agent exited with status %d", e.Code)
}

func (o *Options) environ() []string {
	if o.Environ != nil {
		return o.Environ
	}
	return os.Environ()
}

func (o *Options) stderr() io.Writer {
	if o.Notices != nil {
		return o.Notices
	}
	if o.Stderr == nil {
		return io.Discard
	}
	return o.Stderr
}

func (o *Options) say(format string, a ...any) {
	_, _ = fmt.Fprintf(o.stderr(), "scrim run: "+format+"\n", a...)
}

// Prepared is a run that is ready to start: scrim is up, the session is
// minted and the plan is built. Close releases everything.
type Prepared struct {
	Plan *Plan
	// Session is the minted session; zero when the agent runs unprotected.
	Session localapi.SessionInfo
	// Dir is the session directory.
	Dir string
	// Unprotected is true when the agent starts without scrim.
	Unprotected bool

	opts     Options
	instance Instance
	token    secret.Value
	// cache is the session's cache directory (TMPDIR, the podman store),
	// removed at Close.
	cache sessionCacheState
	// forwardProxy is scrim's forward proxy URL, for the session network.
	forwardProxy string
	// notifiers are the daemon's notifiers that show approvals outside a
	// terminal, as the mint answered; nil from a daemon that does not say.
	notifiers []string
	// net is the session's network, resolved before the session is minted.
	net     *NetworkPlan
	client  *localapi.Client
	renewal *renewal
	project *projectscan.Result
	stopSSH func()
	sshUser *sshuser.Backend
	// sshStandIns counts the hidden key files the view shows as their
	// public halves.
	sshStandIns int
	// registered are the placeholders and bindings of project's findings.
	registered []localapi.RegisteredValue
	// envVars are the inherited variables registered with every
	// registration (run.environment-placeholders), envApplied set once the
	// plan gives them their placeholders.
	envVars    []EnvValue
	envApplied bool
	// overlay are the copies of project files, with run.project-overlay.
	overlay *overlaySet
	// viewSeen are the covered files as they were when the view was
	// planned.
	viewSeen map[string]os.FileInfo
	// own are scrim's own files, asked for before the session is minted
	// (see ownPaths); ownWarn and ownErr are that answer's warning and
	// failure, reported when the view is built.
	own     []fsview.OwnPath
	ownWarn string
	ownErr  error
	// configNotes are what the daemon said about the session's
	// configuration, for the plan's warnings.
	configNotes []string
}

// Prepare ensures scrim runs, mints the session, writes the session
// directory and builds the plan. Close undoes it.
func Prepare(ctx context.Context, o Options) (*Prepared, error) {
	if len(o.Command) == 0 {
		return nil, errors.New("scrim run: no agent command; usage: scrim run [flags] -- <agent> [args...]")
	}
	if err := checkCommand(o.Command); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	env := envMap(o.environ())
	if env[localapi.EnvToken] != "" {
		return nil, refused("already inside a scrim run session (%s is set); a session cannot start another", localapi.EnvToken)
	}
	if o.Notices == nil {
		o.Notices = NewTerminalHold(o.Stderr)
	}
	if o.Daemon == nil {
		o.Daemon = Unavailable{}
	}
	for attempt := 1; ; attempt++ {
		p, err := prepare(ctx, o, attempt < daemonAttempts)
		if !errors.Is(err, errDaemonGone) {
			return p, err
		}
	}
}

// daemonAttempts bounds how often a run moves on to the next daemon when
// the one it found went away before it minted its session.
const daemonAttempts = 3

// errDaemonGone: the shared daemon the run found stopped serving before the
// run minted its session (GoneInstance).
var errDaemonGone = errors.New("the scrim daemon found running went away")

// gone reports whether the run should move on to the next daemon: retry is
// set and the instance says its daemon went away. It releases the instance
// and undoes the run's preparation so far.
func (p *Prepared) gone(ctx context.Context, retry bool) bool {
	g, ok := p.instance.(GoneInstance)
	if !retry || !ok || !g.Gone(ctx) {
		return false
	}
	p.Close(ctx)
	return true
}

func prepare(ctx context.Context, o Options, retry bool) (*Prepared, error) {
	p := &Prepared{opts: o}
	inst, err := o.Daemon.Ensure(ctx)
	if err != nil {
		return p.unprotected(fmt.Errorf("scrim is not running and could not be started: %w", err))
	}
	p.instance = inst
	if err := inst.Ready(ctx); err != nil {
		if p.gone(ctx, retry) {
			return nil, errDaemonGone
		}
		return p.unprotected(fmt.Errorf("scrim's data plane is not ready: %w", err))
	}
	ep := inst.Endpoints()
	if ep.LLMBaseURL == "" {
		return p.unprotected(errors.New("scrim has no LLM base URL listener"))
	}
	if ep.APISocket == "" {
		return p.unprotected(errors.New("scrim has no local agent API"))
	}
	if o.FSView.Mode != "" && o.FSView.Mode != fsview.ModeOff && runtime.GOOS != "windows" {
		// Asked before the session exists: the daemon answers this only
		// to a process outside every session, and this one is the
		// session's root once it has minted.
		p.own, p.ownWarn, p.ownErr = ownPaths(ctx, ep.APISocket, localapi.SessionConfig{Files: o.SessionConfig, Root: o.SessionConfigRoot})
		p.own = mergeOwn(p.own, o.OwnPaths)
	}
	if err := p.resolveNetwork(ctx, ep); err != nil {
		p.Close(ctx)
		return nil, err
	}
	if !o.dry() {
		p.client = localapi.NewClient(ep.APISocket, secret.Value{})
		name := o.SessionName
		if name == "" {
			name = filepath.Base(o.Command[0])
		}
		// A closed network gets desktop notifications with buttons: the
		// session cannot reach the session bus to press them.
		in := localapi.MintInput{Name: name, TTLSeconds: int(o.SessionTTL / time.Second), Chain: o.Chain,
			NetworkClosed: p.net.Namespaced()}
		if len(o.SessionConfig) > 0 {
			in.Config = &localapi.SessionConfig{Files: o.SessionConfig, Root: o.SessionConfigRoot}
		}
		m, err := p.client.Mint(ctx, in)
		if err != nil && in.Config != nil && olderMint(err) {
			// A daemon that predates per-session configuration refuses the
			// field: the session runs on the daemon's configuration.
			in.Config = nil
			m, err = p.client.Mint(ctx, in)
			if err == nil {
				p.configNotes = append(p.configNotes, "this scrim daemon predates per-session configuration: the session runs on the daemon's "+
					"configuration, not this repository's ("+strings.Join(o.SessionConfig, ", ")+"); restart the daemon")
			}
		}
		p.client.Close()
		p.client = nil
		if err != nil {
			if p.gone(ctx, retry) {
				return nil, errDaemonGone
			}
			return p.unprotected(fmt.Errorf("minting a session failed: %w", err))
		}
		p.token, p.Session, p.notifiers = m.Token, m.Session, m.ApprovalNotifiers
		for _, w := range m.Config.Warnings {
			p.configNotes = append(p.configNotes, "session configuration: "+w)
		}
		p.client = localapi.NewClient(ep.APISocket, p.token)
		p.renewal = startRenewal(p.client, p.Session, o.SessionTTL, o.Log)
	}
	if err := p.build(ctx, ep); err != nil {
		p.Close(ctx)
		return nil, err
	}
	return p, nil
}

func (o *Options) dry() bool { return o.dryRun }

func (p *Prepared) build(ctx context.Context, ep Endpoints) error {
	o := p.opts
	dir := "<session-dir>"
	if !o.dry() {
		d, err := sessionDir(o.RuntimeDir, envMap(o.environ())["XDG_RUNTIME_DIR"], p.Session.ID)
		if err != nil {
			return refused("creating the session directory failed: %v", err)
		}
		p.Dir, dir = d, d
	}
	scrimPath := o.ScrimPath
	if scrimPath == "" {
		if exe, err := os.Executable(); err == nil {
			scrimPath = exe
		} else {
			scrimPath = "scrim"
		}
	}
	var phs []string
	if o.Placeholders != nil {
		var err error
		if phs, err = o.Placeholders(ctx, p.Session.Agent); err != nil {
			return refused("loading declared placeholders failed: %v", err)
		}
	}
	var rendered *profiles.Rendered
	if o.Profiles != nil {
		if ep.ForwardProxy == "" {
			o.say("tool profiles are not applied: scrim has no forward proxy, so their placeholders would never be injected")
		} else {
			sess := profiles.Session{Dir: filepath.Join(dir, ProfilesDir), CABundle: filepath.Join(dir, FileBundle),
				Home: envMap(o.environ())["HOME"], Scrim: scrimPath}
			var err error
			if rendered, err = o.Profiles(ctx, p.Session.Agent, sess); err != nil {
				return refused("tool profiles: %v", err)
			}
		}
	}
	var brokered, notes, sameUser []string
	if o.MCP {
		brokered, notes, sameUser = p.brokered(ctx, ep.APISocket)
	}
	in := Input{
		Command: o.Command, Preset: o.Preset, Environ: o.environ(), Endpoints: ep,
		SessionDir: dir, SessionID: p.Session.ID, Token: !p.token.IsZero() || o.dry(),
		MCP: o.MCP, ScrimPath: scrimPath, Brokered: brokered, Placeholders: phs, Reserved: o.Reserved, Profiles: rendered,
		SSHAgent: o.SSHAgent, CredentialEnv: o.CredentialEnv,
	}
	if ep.ForwardProxy != "" {
		in.SystemRoots, in.NodeExtra = trustInputs(envMap(o.environ()))
	}
	plan, err := Build(in)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRefused, err)
	}
	p.Plan = plan
	plan.Warnings = append(plan.Warnings, notes...)
	plan.Warnings = append(plan.Warnings, p.configNotes...)
	p.envVars = secretEnv(plan, o.environ())
	if o.ScanProject {
		if err := p.scanProject(ctx); err != nil {
			return err
		}
	}
	if o.dry() || p.client == nil {
		p.applyEnv(nil, false)
	} else if err := p.registerEnvironment(ctx); err != nil {
		return err
	}
	if !o.dry() {
		if err := p.writeFiles(); err != nil {
			return err
		}
		if err := p.startSSHAgent(); err != nil {
			return err
		}
	}
	if err := p.buildView(ctx, ep, dir, scrimPath, rendered); err != nil {
		return err
	}
	if err := p.buildNetwork(ctx, ep); err != nil {
		return err
	}
	if err := p.planTmpDir(); err != nil {
		return err
	}
	p.warnSameUser(sameUser)
	if p.Plan.Network.Namespaced() {
		if w := browserDisplayWarning(browserMCPServers(agentDir(o.Dir), envMap(o.environ())["HOME"], brokered)); w != "" {
			p.Plan.Warnings = append(p.Plan.Warnings, w)
		}
	}
	// A daemon whose admin socket this user reaches runs as the agent's
	// user (a user install, or one started by scrim run).
	if o.ApprovalRules && ep.AdminSocket != "" {
		view := fsview.ModeOff
		if v := p.Plan.FSView; v != nil && v.Mode != "" {
			view = v.Mode
		}
		if w := ApprovalReach(view, p.Plan.Network.Mode); w != "" {
			p.Plan.Warnings = append(p.Plan.Warnings, "approvals: "+w+"; for approvals that hold, "+ApprovalReachFix)
		}
	}
	p.Plan.Protections = p.protections()
	return nil
}

// writeFiles writes the plan's directories and files into the session
// directory.
func (p *Prepared) writeFiles() error {
	plan := p.Plan
	for _, d := range plan.Dirs {
		if err := os.MkdirAll(filepath.Join(p.Dir, filepath.FromSlash(d)), 0o700); err != nil {
			return refused("creating %s failed: %v", d, err)
		}
	}
	for name, target := range plan.Links {
		l := filepath.Join(p.Dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(l), 0o700); err != nil {
			return refused("creating the directory of %s failed: %v", name, err)
		}
		if err := linkBin(target, l); err != nil {
			return refused("linking %s failed: %v", name, err)
		}
	}
	for name, target := range plan.Mirror {
		l := filepath.Join(p.Dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(l), 0o700); err != nil {
			return refused("creating the directory of %s failed: %v", name, err)
		}
		if err := os.Symlink(target, l); err != nil {
			return refused("linking %s to %s failed: %v", name, target, err)
		}
	}
	for name, data := range plan.Files {
		f := filepath.Join(p.Dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			return refused("creating the directory of %s failed: %v", name, err)
		}
		if err := os.WriteFile(f, data, 0o600); err != nil {
			return refused("writing %s failed: %v", name, err)
		}
	}
	return nil
}

// SessionConfigFile is the empty config file SCRIM_CONFIG points at inside
// a session whose view hides scrim's config files, so `scrim mcp` and
// `scrim secret` there still start; they find the agent API through
// SCRIM_API_SOCKET.
const SessionConfigFile = "scrim-config.yaml"

// buildView builds the session filesystem view over the profiles' fixed
// paths, run.fs-view-hide and scrim's own files, and prepares it outside a
// dry run.
func (p *Prepared) buildView(ctx context.Context, ep Endpoints, dir, scrimPath string, rendered *profiles.Rendered) error {
	o := p.opts
	env := o.environ()
	in := fsview.Input{Mode: o.FSView.Mode, Home: envMap(env)["HOME"], PasswdHome: o.FSView.PasswdHome,
		Hide: o.FSView.Hide, SessionDir: dir, Paths: viewPaths(rendered, filepath.Join(dir, ProfilesDir)),
		Keep: []string{ep.APISocket, scrimPath, o.FSView.helper()}, AllowReadableOwn: o.FSView.AllowReadableOwn,
		Overlay: p.overlay.overlays(), WorkDir: o.Dir}
	if in.WorkDir == "" {
		in.WorkDir, _ = os.Getwd()
	}
	if p.project != nil {
		// Project files without a value stay visible: programs read them.
		// One the scan could not parse is hidden instead.
		for _, rel := range p.project.Files {
			unparsed := slices.ContainsFunc(p.project.Unparsed, func(u projectscan.Unparsed) bool { return u.File == rel })
			switch {
			case unparsed && p.overlay != nil:
				in.HideFiles = append(in.HideFiles, fileIn(p.project.Dir, rel))
			case !unparsed && (p.overlay == nil || p.overlay.files[rel] == nil):
				in.Visible = append(in.Visible, fileIn(p.project.Dir, rel))
			}
		}
	}
	if !o.dry() {
		in.Keep = append(in.Keep, dir)
	}
	if in.Mode != "" && in.Mode != fsview.ModeOff && runtime.GOOS != "windows" {
		if p.ownErr != nil {
			return refused("session filesystem view: %v", p.ownErr)
		}
		if p.ownWarn != "" {
			p.Plan.Warnings = append(p.Plan.Warnings, p.ownWarn)
		}
		in.Own = append(slices.Clone(p.own), controlPaths(ep)...)
	}
	var avail fsview.Availability
	in.Available = func() fsview.Availability {
		probe := o.FSView.Probe
		if probe == nil {
			probe = fsview.Probe
		}
		avail = probe(ctx, o.FSView.helper())
		return avail
	}
	v, err := fsview.Build(in)
	if err != nil {
		return refused("session filesystem view: %v", err)
	}
	if v.Fallback != "" && avail.Seccomp && !o.AllowDegraded {
		return degradedRefused("session filesystem view: run.fs-view is auto, but this host has no unprivileged user and mount namespaces", avail)
	}
	p.Plan.FSView = v
	if v.OverlaySkipped != "" {
		p.Plan.Warnings = append(p.Plan.Warnings, "project files are NOT hidden from the agent: "+v.OverlaySkipped+"; their values are only redacted")
		p.Plan.Overlay = nil
	}
	if len(v.Uncovered) > 0 {
		p.Plan.Warnings = append(p.Plan.Warnings, fmt.Sprintf("filesystem view: %s that should be hidden %s outside $HOME and the home mirror cannot hide %s: %s",
			count(len(v.Uncovered), "file", "files"), plural(len(v.Uncovered), "is", "are"), plural(len(v.Uncovered), "it", "them"),
			strings.Join(v.Uncovered, ", ")))
	}
	if v.HideBound != "" {
		p.Plan.Warnings = append(p.Plan.Warnings, "filesystem view: the walk for "+fsview.HideOrigin+" ** patterns stopped early ("+v.HideBound+"); files beyond it are not hidden")
	}
	if n := len(v.Tracked); n > 0 {
		names := v.Tracked
		if n > 5 {
			names = append(slices.Clone(names[:5]), fmt.Sprintf("and %d more", n-5))
		}
		p.Plan.Warnings = append(p.Plan.Warnings, fmt.Sprintf("filesystem view: %d %s that would be hidden %s tracked by git and unchanged, "+
			"so the repository holds the same content and hiding %s would break git: shown, and values in %s that the project scan does "+
			"not read are not redacted: %s", n, plural(n, "file", "files"), plural(n, "is", "are"), plural(n, "it", "them"),
			plural(n, "it", "them"), strings.Join(names, ", ")))
	}
	for _, x := range v.Exposed {
		p.Plan.Warnings = append(p.Plan.Warnings, "filesystem view: NOT hidden ("+fsview.AllowReadableOwn.Name()+" is set): "+x)
	}
	if err := p.seatbeltView(ctx, rendered); err != nil {
		return err
	}
	if !v.Active() {
		return nil
	}
	if slices.ContainsFunc(v.Entries, func(e fsview.Entry) bool { return e.Own && e.Origin == config.OwnOriginConfigFile }) {
		cf := filepath.Join(dir, SessionConfigFile)
		p.Plan.Set = slices.DeleteFunc(p.Plan.Set, func(x Var) bool { return x.Name == config.EnvConfig })
		p.Plan.Set = append(p.Plan.Set, Var{Name: config.EnvConfig, Value: cf,
			Why: "scrim's config files are hidden from the session; scrim commands in it read this empty one"})
		if !o.dry() {
			data := fmt.Sprintf("# scrim run session %s: scrim's own config files are hidden from the agent.\napiVersion: %s\nkind: %s\n",
				p.Session.ID, config.APIVersion, config.FileKind)
			if err := os.WriteFile(cf, []byte(data), 0o600); err != nil {
				return refused("writing %s failed: %v", SessionConfigFile, err)
			}
		}
	}
	if v.Mode == fsview.ModeHome {
		for _, fv := range v.Vars(env) {
			p.Plan.Set = slices.DeleteFunc(p.Plan.Set, func(x Var) bool { return x.Name == fv.Name })
			p.Plan.Set = append(p.Plan.Set, Var{Name: fv.Name, Value: fv.Value, Why: fv.Why})
		}
		why := "run.fs-view is home"
		if v.Fallback != "" {
			why = "user namespaces are unavailable: " + v.Fallback
			if v.FallbackFix != "" {
				why += "; to get the namespace view, fix it once: " + v.FallbackFix
			}
		}
		p.Plan.Warnings = append(p.Plan.Warnings, "filesystem view: HOME points at a mirror of your home without its credential files ("+why+"); not covered: "+strings.Join(v.Gaps, "; "))
	}
	if err := p.serveUserSSHKeys(); err != nil {
		return err
	}
	if _, err := showSystemSSHConfig(v, filepath.Join(p.Dir, filepath.FromSlash(sshConfigDir))); err != nil {
		return refused("copying the system ssh configuration for the session failed: %v", err)
	}
	if _, ok := p.Plan.Files[FileCA]; ok {
		home := envMap(o.environ())["HOME"]
		browsers := len(browserMCPServers(agentDir(o.Dir), home, nil)) > 0
		w, err := showSessionNSSDB(ctx, v, p.Dir, home, filepath.Join(p.Dir, FileCA), browsers, o.dry())
		if err != nil {
			return refused("creating the session's browser trust store failed: %v", err)
		}
		if w != "" {
			p.Plan.Warnings = append(p.Plan.Warnings, w)
		}
	}
	if _, err := showReadOnlyOwn(v, filepath.Join(p.Dir, filepath.FromSlash(configViewDir))); err != nil {
		return refused("copying scrim's config files for the session failed: %v", err)
	}
	if o.dry() {
		return nil
	}
	if err := v.Prepare(); err != nil {
		return refused("preparing the session filesystem view failed: %v", err)
	}
	p.viewSeen = statEntries(v.Entries)
	return nil
}

// ownPaths asks the daemon behind socket, as the local user (the session
// token is not sent: sessions may not ask), which files it reads secrets
// or key material from. A daemon too old to say gives a warning and no
// paths; any other failure is an error, so the view never silently misses
// them.
func ownPaths(ctx context.Context, socket string, cfg localapi.SessionConfig) ([]fsview.OwnPath, string, error) {
	c := localapi.NewClient(socket, secret.Value{})
	defer c.Close()
	got, err := c.OwnPathsWith(ctx, cfg)
	if err != nil && len(cfg.Files) > 0 && agenttools.CodeOf(err) == agenttools.CodeInvalid {
		// The daemon cannot read the session's config files; the mint
		// says why. Its own files are still hidden, and this scrim run
		// adds those of the files it read (Options.OwnPaths).
		got, err = c.OwnPaths(ctx)
	}
	if agenttools.CodeOf(err) == agenttools.CodeNotFound {
		return nil, "filesystem view: this scrim does not report its own files (an older version), so they are not hidden; restart it", nil
	}
	if err != nil {
		return nil, "", fmt.Errorf("asking scrim for its own files failed: %w", err)
	}
	out := make([]fsview.OwnPath, 0, len(got))
	for _, g := range got {
		out = append(out, fsview.OwnPath{Path: g.Path, Origin: g.Origin, ReadOnly: g.ReadOnly})
	}
	return out, "", nil
}

// mergeOwn adds to own the paths of more it lacks. A path listed both
// read-only and hidden stays hidden.
func mergeOwn(own, more []fsview.OwnPath) []fsview.OwnPath {
	idx := make(map[string]int, len(own)+len(more))
	out := make([]fsview.OwnPath, 0, len(own)+len(more))
	for _, list := range [][]fsview.OwnPath{own, more} {
		for _, p := range list {
			if i, ok := idx[p.Path]; ok {
				out[i].ReadOnly = out[i].ReadOnly && p.ReadOnly
				continue
			}
			idx[p.Path] = len(out)
			out = append(out, p)
		}
	}
	return out
}

// olderMint reports whether a mint was refused for a field the daemon does
// not know: a daemon older than the field.
func olderMint(err error) bool {
	return agenttools.CodeOf(err) == agenttools.CodeInvalid && strings.Contains(err.Error(), "not valid JSON for this route")
}

// controlPaths are the daemon's admin socket and info file, hidden from the
// session like scrim's own files: an agent has no use for either.
func controlPaths(ep Endpoints) []fsview.OwnPath {
	var out []fsview.OwnPath
	if ep.AdminSocket != "" {
		out = append(out, fsview.OwnPath{Path: ep.AdminSocket, Origin: config.OwnOriginAdminSocket, Control: true})
	}
	if ep.InfoFile != "" {
		out = append(out, fsview.OwnPath{Path: ep.InfoFile, Origin: config.OwnOriginDaemonInfo, Control: true})
	}
	return out
}

// viewPaths are the profiles' fixed paths, each with its replacement only
// when the profile generates it.
func viewPaths(r *profiles.Rendered, profilesDir string) []fsview.Path {
	if r == nil {
		return nil
	}
	generated := func(abs string) bool {
		for _, f := range r.Files {
			g := filepath.Join(profilesDir, filepath.FromSlash(f.Path))
			if g == abs || strings.HasPrefix(g, abs+string(filepath.Separator)) {
				return true
			}
		}
		for _, d := range r.Dirs {
			if filepath.Join(profilesDir, filepath.FromSlash(d)) == abs {
				return true
			}
		}
		return false
	}
	out := make([]fsview.Path, 0, len(r.Paths))
	for _, pv := range r.Paths {
		fp := fsview.Path{Home: pv.Home, Origin: pv.Profile}
		if pv.Generated != "" && generated(pv.Generated) {
			fp.Source = pv.Generated
		}
		out = append(out, fp)
	}
	return out
}

// unprotected either refuses (the default) or, with AllowUnredacted,
// prepares a run that starts the agent as if scrim were not there.
func (p *Prepared) unprotected(cause error) (*Prepared, error) {
	if p.instance != nil {
		_ = p.instance.Release(context.Background())
		p.instance = nil
	}
	if !p.opts.AllowUnredacted {
		return nil, fmt.Errorf("%w: %w; refusing to start it without redaction (run.allow-unredacted-start weakens this)", ErrRefused, cause)
	}
	if m := p.opts.Network.Mode; m == NetworkProxyOnly || m == NetworkScrim {
		// proxy-only and scrim promise that nothing leaves except through scrim;
		// without scrim the agent would have no way out, or an open one.
		return nil, fmt.Errorf("%w: %w; run.network is %s, so the agent is not started without scrim even with run.allow-unredacted-start", ErrRefused, cause, m)
	}
	p.opts.say("WARNING: %v", cause)
	p.opts.say("WARNING: run.allow-unredacted-start is set: starting %s WITHOUT scrim; its traffic reaches providers unredacted", filepath.Base(p.opts.Command[0]))
	p.Unprotected = true
	p.Plan = &Plan{Preset: "none", Args: p.opts.Command}
	return p, nil
}

// Close ends the session, removes the session directory and releases the
// instance. It is safe to call more than once.
func (p *Prepared) Close(ctx context.Context) {
	p.renewal.stop()
	if p.stopSSH != nil {
		p.stopSSH()
		p.stopSSH = nil
	}
	if p.client != nil {
		if err := p.client.EndSession(ctx); err != nil && p.opts.Log != nil {
			// The sweep revokes it once this process is gone.
			p.opts.Log.Warn("ending the session failed", "session", p.Session.ID, "error", err)
		}
		p.client.Close()
		p.client = nil
	}
	p.removeSessionCache()
	p.token.Wipe()
	p.project.Wipe()
	p.project = nil
	if p.Dir != "" {
		_ = os.RemoveAll(p.Dir)
		p.Dir = ""
	}
	if p.instance != nil {
		_ = p.instance.Release(ctx)
		p.instance = nil
	}
}

// Start runs the agent, forwards signals and waits for it. It returns nil
// for exit status 0 and an *ExitError otherwise.
func (p *Prepared) Start(ctx context.Context) error {
	o := p.opts
	for _, w := range p.Plan.Warnings {
		o.say("%s", w)
	}
	for _, f := range p.Plan.Overlay {
		o.say("%s: shown with placeholders, read-only", f.File)
		for _, k := range f.Keys {
			o.say("  %s", k)
		}
	}
	if len(p.Plan.Environment) > 0 {
		o.say("environment variables shown with placeholders:")
		for _, e := range p.Plan.Environment {
			o.say("  %s", e)
		}
	}
	for _, l := range p.Plan.Protections {
		o.say("%s", l)
	}
	watchApprovals := p.client != nil && !o.dry()
	if watchApprovals {
		if l := approvalNotice(p.notifiers); l != "" {
			o.say("%s", l)
		}
	}
	env := o.environ()
	if !p.Unprotected {
		var err error
		if env, err = p.Plan.Environ(env, p.token); err != nil {
			return fmt.Errorf("%w: %w", ErrRefused, err)
		}
		if err := p.instance.Ready(ctx); err != nil {
			return refused("scrim's data plane stopped being ready: %v", err)
		}
	}
	path, err := lookPath(p.Plan.Args[0], env)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRefused, err)
	}
	cmd := &exec.Cmd{Path: path, Args: p.Plan.Args, Env: env, Dir: o.Dir,
		Stdin: o.Stdin, Stdout: o.Stdout, Stderr: o.Stderr}
	started := func() error { return nil }
	hostStop := make(chan struct{})
	var keeper *fsview.Launch
	v := p.Plan.FSView
	if !p.Unprotected && v != nil && v.Mode == fsview.ModeSeatbelt {
		wrapSeatbelt(cmd, v)
	}
	view := !p.Unprotected && v.Active() && v.Mode == fsview.ModeNamespace
	netPlan := p.Plan.Network
	if p.Unprotected || !netPlan.Namespaced() {
		netPlan = nil
	}
	if view || netPlan != nil {
		var fn *fsview.Network
		var targets map[string]string
		what := "session filesystem view"
		if netPlan != nil {
			keeperDir := ""
			if !view {
				keeperDir = p.Dir
			}
			fn, targets = netPlan.fsNetwork(keeperDir)
			what = "agent network namespace (run.network: " + netPlan.Mode + ")"
			if !view {
				v = nil
			}
		}
		if beforeViewWrap != nil {
			beforeViewWrap(v)
		}
		launch, err := fsview.Wrap(cmd, o.FSView.helper(), v, fn)
		if err != nil {
			return refused("%s: %v", what, err)
		}
		defer launch.Close()
		// The host port watch stops before the keeper's channel closes.
		defer close(hostStop)
		if view {
			keeper = launch
		}
		started = func() error {
			if err := launch.Started(); err != nil {
				return refused("%s: %v", what, err)
			}
			logVanished(o.Log, launch.Skipped())
			var sn *sessionNet
			if netPlan.Scrim() {
				var err error
				if sn, err = p.newSessionNet(); err != nil {
					_ = cmd.Process.Kill()
					return refused("%s: %v", what, err)
				}
				go sn.watchHostPorts(launch, hostStop)
			}
			for _, ln := range launch.Listeners() {
				target, ok := targets[listenerKey(ln.Addr, ln.Packet != nil)]
				if !ok {
					_ = cmd.Process.Kill()
					return refused("%s: the helper bound an unexpected address %s", what, ln.Addr)
				}
				switch {
				case target == roleEgress && sn != nil:
					go sn.serveEgress(ln.Listener)
				case target == roleDNS && sn != nil && ln.Packet != nil:
					go sn.serveDNSPacket(ln.Packet)
				case target == roleDNS && sn != nil:
					go sn.serveDNSStream(ln.Listener)
				case ln.Listener != nil:
					go serveBridge(ln.Listener, target)
				}
			}
			return nil
		}
	}
	wctx, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	watch := func(view *viewWatch) {
		wg.Go(func() { p.watchProject(wctx, view) })
	}
	defer func() { stop(); wg.Wait() }()
	var asked approvalLog
	if watchApprovals {
		wg.Go(func() { p.watchApprovals(wctx, time.Second, &asked) })
		wg.Go(func() { p.watchDaemon(wctx, daemonWatchEvery) })
	}
	if keeper == nil {
		watch(nil)
	} else {
		inner := started
		started = func() error {
			if err := inner(); err != nil {
				return err
			}
			w := newViewWatch(keeper, v.Entries, p.viewSeen, p.projectDir(), o.say, func() {
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
				}
			})
			w.log = o.Log
			watch(w)
			return nil
		}
	}
	// From here until the agent exits, the terminal is the agent's: scrim
	// run's own lines wait in the hold (specs/policy-approvals "Session
	// approvals while the agent owns the terminal").
	if o.Notices != nil {
		o.Notices.hold()
	}
	err = supervise(cmd, o.Signals, o.stderr(), started)
	stop()
	wg.Wait()
	if o.Notices != nil {
		o.Notices.release()
	}
	if watchApprovals && !slices.Contains(p.notifiers, notifierDesktop) {
		for _, l := range approvalSummary(asked.list()) {
			o.say("%s", l)
		}
	}
	if watchApprovals {
		for _, l := range askSummary(p.openAsks(ctx)) {
			o.say("%s", l)
		}
	}
	return err
}

// beforeViewWrap, set by tests only, sees the planned view just before the
// helper that mounts it is set up.
var beforeViewWrap func(*fsview.Plan)

// logVanished logs, at debug level, covered paths the view did not mount
// because they no longer existed.
func logVanished(log *slog.Logger, targets []string) {
	if log == nil || len(targets) == 0 {
		return
	}
	log.Debug("the session filesystem view skipped covered paths that no longer exist", "paths", targets)
}

// protections says, one line each, what protects the session and what does
// not: the project file overlay, the home-wide hide and the network.
func (p *Prepared) protections() []string {
	var out []string
	v, n := p.Plan.FSView, p.Plan.Network
	switch {
	case !p.opts.ScanProject:
		out = append(out, "protections: project files NOT scanned (run.scan-project is off)")
	case !p.opts.ProjectOverlay:
		out = append(out, "protections: project files readable with their real values: redacted from the model, watched on egress")
	case v != nil && v.OverlaySkipped != "":
		out = append(out, "protections: project files NOT hidden: "+v.OverlaySkipped)
	case v != nil && v.Overlaid > 0:
		out = append(out, fmt.Sprintf("protections: %s shown with placeholders, read-only", count(v.Overlaid, "project file", "project files")))
	case len(p.Plan.Overlay) > 0:
		out = append(out, fmt.Sprintf("protections: %s would be shown with placeholders", count(len(p.Plan.Overlay), "project file", "project files")))
	default:
		out = append(out, "protections: no project file holds a secret value")
	}
	switch n := len(p.Plan.Environment); {
	case !p.opts.EnvironmentPlaceholders && len(p.envVars) > 0:
		k := len(p.envVars)
		out = append(out, fmt.Sprintf("protections: %s %s: redacted from the model, watched on egress",
			count(k, "secret-looking environment variable", "secret-looking environment variables"), plural(k, "keeps its real value", "keep their real values")))
	case !p.opts.EnvironmentPlaceholders:
		out = append(out, "protections: no inherited variable holds a secret-looking value")
	case n > 0 && p.opts.dry():
		out = append(out, fmt.Sprintf("protections: %s would hold %s", count(n, "environment variable", "environment variables"), plural(n, "a placeholder", "placeholders")))
	case n > 0:
		out = append(out, fmt.Sprintf("protections: %s %s", count(n, "environment variable", "environment variables"), plural(n, "holds a placeholder", "hold placeholders")))
	case len(p.envVars) > 0:
		k := len(p.envVars)
		out = append(out, fmt.Sprintf("protections: %s NOT replaced: %s only redacted",
			count(k, "secret-looking environment variable", "secret-looking environment variables"), plural(k, "its value is", "their values are")))
	default:
		out = append(out, "protections: no inherited variable holds a secret-looking value")
	}
	switch {
	case v == nil || v.Mode == fsview.ModeOff:
		out = append(out, "protections: no session view: credential files and other projects' .env files are readable")
	case v.Mode == fsview.ModeHome:
		out = append(out, "protections: home mirror only (no namespace): files stay readable at their real paths")
	default:
		hidden := 0
		for _, e := range v.Entries {
			if e.Hidden() {
				hidden++
			}
		}
		line := fmt.Sprintf("protections: namespace view, %s hidden", count(hidden, "path", "paths"))
		if p.sshStandIns > 0 {
			line += fmt.Sprintf(", %s shown as %s public half", count(p.sshStandIns, "ssh key", "ssh keys"), plural(p.sshStandIns, "its", "their"))
		}
		out = append(out, line)
	}
	if n != nil {
		switch {
		case n.Scrim():
			line := "protections: network scrim: every connection goes through scrim; systemd --user, D-Bus and other outside services' sockets are masked"
			if n.Containers != nil {
				line += "; podman runs in the session with its own store"
			} else if n.NoContainers != "" {
				line += "; podman does not run in the session: " + n.NoContainers
			}
			out = append(out, line)
		case n.ProxyOnly():
			out = append(out, "protections: network proxy-only: outside services' sockets are masked")
		case n.Fallback != "":
			out = append(out, "protections: network open ("+n.Fallback+"): a program that ignores HTTPS_PROXY reaches hosts directly, "+
				"and systemd --user, D-Bus and container engines can start commands outside the session")
		case v != nil && v.Overlaid > 0:
			out = append(out, "protections: network open: commands in the session can still read the real project files "+
				"through services outside it (container engines, systemd --user, D-Bus); run.network: proxy-only closes this")
		default:
			out = append(out, "protections: network open: a program that ignores HTTPS_PROXY reaches hosts directly")
		}
	}
	return out
}

// projectDir is the scanned project directory, or "".
func (p *Prepared) projectDir() string {
	if p.project == nil {
		return ""
	}
	return p.project.Dir
}

// lookPath resolves name against the agent's own PATH. On Windows a name
// without an extension is also tried with each of the agent's PATHEXT
// extensions, and any regular file counts as executable (there are no mode
// bits), as cmd.exe does.
func lookPath(name string, env []string) (string, error) {
	if strings.ContainsRune(name, '/') || (runtime.GOOS == "windows" && (strings.ContainsRune(name, '\\') || filepath.VolumeName(name) != "")) {
		return name, nil
	}
	vars := envMap(env)
	get := func(k string) string { return envGet(vars, k) }
	exts := []string{""}
	if runtime.GOOS == "windows" {
		pathext := get("PATHEXT")
		if pathext == "" {
			pathext = ".COM;.EXE;.BAT;.CMD"
		}
		if filepath.Ext(name) == "" {
			exts = nil
		}
		for e := range strings.SplitSeq(pathext, ";") {
			if e != "" {
				exts = append(exts, strings.ToLower(e))
			}
		}
	}
	for _, dir := range filepath.SplitList(get("PATH")) {
		if dir == "" {
			dir = "."
		}
		for _, ext := range exts {
			f := filepath.Join(dir, name+ext)
			if st, err := os.Stat(f); err == nil && st.Mode().IsRegular() && (runtime.GOOS == "windows" || st.Mode()&0o111 != 0) {
				return f, nil
			}
		}
	}
	return "", fmt.Errorf("%s: not found in PATH", name)
}

// Run prepares, starts and cleans up one run.
func Run(ctx context.Context, o Options) error {
	p, err := Prepare(ctx, o)
	if err != nil {
		return err
	}
	defer p.Close(context.WithoutCancel(ctx))
	return p.Start(ctx)
}

// PrintEnv returns the plan without minting a session or writing files.
func PrintEnv(ctx context.Context, o Options) (*Plan, error) {
	o.dryRun = true
	o.AllowUnredacted = false
	p, err := Prepare(ctx, o)
	if err != nil {
		return nil, err
	}
	defer p.Close(ctx)
	return p.Plan, nil
}

// sessionDir creates the per-session directory, mode 0700, under root or
// the scrim runtime directory of the agent's XDG_RUNTIME_DIR (this user's
// directory under the temporary directory when that is unset). A runtime
// directory owned by another user or writable by group or others is
// refused (runtimedir.MkdirUnder).
func sessionDir(root, xdg, id string) (string, error) {
	if root == "" {
		top := runtimedir.UserTemp()
		if xdg != "" {
			top = filepath.Join(xdg, "scrim")
		}
		root = filepath.Join(top, "run")
		if err := runtimedir.MkdirUnder(top, root); err != nil {
			return "", err
		}
	} else if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	if id == "" {
		id = "session"
	}
	return os.MkdirTemp(root, id+"-")
}
