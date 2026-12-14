// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/heliopsy/scrim/internal/catalog"
	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/daemon"
	"github.com/heliopsy/scrim/internal/fsview"
	"github.com/heliopsy/scrim/internal/obs"
	"github.com/heliopsy/scrim/internal/profiles"
	agentrun "github.com/heliopsy/scrim/internal/run"
)

// ExitRunRefused is scrim run's exit code when it refuses to start the
// agent, following env(1) and timeout(1): 125 is the wrapper's own failure,
// so any other code is the agent's.
const ExitRunRefused = 125

// runDaemon returns the scrim that serves scrim run: the daemon behind
// admin.url, or one started in this process for the run. Tests replace it.
var runDaemon = func(_ context.Context, e *Env) (agentrun.Daemon, error) {
	return runDaemonFor(e), nil
}

// Run runs an agent with its traffic through scrim.
func (Commands) Run(e *Env) *cobra.Command {
	var (
		agent, name, output, chain string
		printEnv, noChain          bool
		ttl                        time.Duration
	)
	cmd := &cobra.Command{
		Use:   "run [flags] -- <agent> [args...]",
		Short: "Run an agent with its traffic through scrim",
		Long: "Starts the agent as a child process with its provider base URLs pointed at scrim's LLM proxy, " +
			"its tool traffic through scrim's forward proxy with scrim's CA trusted for that process only, " +
			"a session token bound to this process tree, scrim mcp registered and declared placeholders exported. " +
			"Nothing outside the session changes, and the session ends when the agent exits.\n\n" +
			"scrim run refuses to start the agent (exit 125) when scrim cannot serve it; run.allow-unredacted-start " +
			"weakens that. Otherwise it exits with the agent's status.\n\n" +
			"Presets: claude (Claude Code), codex (Codex CLI), opencode (OpenCode), gemini (Gemini CLI), generic. See docs/run.md.",
		Example: "  scrim run -- claude\n  scrim run -- codex exec 'fix the failing test'\n  scrim run -- opencode run 'fix the failing test'\n  scrim run -- gemini -p 'fix the failing test'\n  scrim run --print-env -- claude",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sess, cfg, err := sessionConfig(e)
			if err != nil {
				return err
			}
			o := agentrun.Options{
				SessionConfig: sess.Project, SessionConfigRoot: sess.Root, OwnPaths: ownPathsOf(cfg),
				Command: args, Environ: e.Environ, Stdin: e.Stdin, Stdout: e.Stdout, Stderr: e.Stderr,
				MCP: agentrun.MCP.Get(cfg), SessionName: name, SessionTTL: ttl,
				AllowUnredacted:         agentrun.AllowUnredactedStart.Get(cfg),
				AllowDegraded:           agentrun.AllowDegraded.Get(cfg),
				Reserved:                agentrun.ReservedBy(e.Registry),
				ScanProject:             agentrun.ScanProject.Get(cfg),
				ScanInterval:            agentrun.ScanInterval.Get(cfg),
				ProjectOverlay:          agentrun.ProjectOverlay.Get(cfg),
				EnvironmentPlaceholders: agentrun.EnvironmentPlaceholders.Get(cfg),
				ProjectFiles:            agentrun.ParseProjectFiles(agentrun.ProjectFiles.Get(cfg)),
				FSView: agentrun.FSViewOptions{Mode: fsview.Setting.Get(cfg), Hide: fsview.Hide.Get(cfg),
					AllowReadableOwn: fsview.AllowReadableOwn.Get(cfg)},
				SSHAgent:      agentrun.SSHAgent.Get(cfg),
				Network:       agentrun.NetworkOptions{Mode: agentrun.Network.Get(cfg)},
				ApprovalRules: policyCanAsk(cfg),
			}
			for kind, k := range daemon.ProviderCredentials {
				if ref := k.Get(cfg); ref.Kind() == config.RefEnv {
					if o.CredentialEnv == nil {
						o.CredentialEnv = map[string]string{}
					}
					o.CredentialEnv[strings.TrimPrefix(string(ref), "env:")] = kind
				}
			}
			if o.Chain, err = runChain(agentrun.Chain.Get(cfg), chain, noChain); err != nil {
				return &ExitCodeError{Code: ExitRunRefused, Err: err}
			}
			o.FSView.ControlSockets, o.FSView.ControlFiles = runControlPaths(cfg)
			// scrim run's own lines and its log wait while the agent owns
			// the terminal; the agent's streams are its own.
			o.Notices = agentrun.NewTerminalHold(e.Stderr)
			if log, err := obs.LoggerFromConfig(o.Notices, cfg, nil); err == nil {
				o.Log = obs.WithComponent(log, "run")
			}
			// The session network's failures go to run-daemon.log: standard
			// error is the agent's terminal while it runs.
			netLog := &lazyLog{}
			defer netLog.close()
			if dir, err := cfg.StateDir(); err == nil {
				netLog.path = filepath.Join(dir, "run-daemon.log")
				if log, err := obs.LoggerFromConfig(netLog, cfg, nil); err == nil {
					o.NetLog = obs.WithComponent(log, "run")
				}
			}
			if agent != "" {
				if o.Preset, err = agentrun.PresetNamed(agent); err != nil {
					return &ExitCodeError{Code: ExitRunRefused, Err: err}
				}
			}
			if agentrun.PlaceholderEnv.Get(cfg) {
				o.Placeholders = func(ctx context.Context, agentName string) ([]string, error) {
					sel := catalog.SelectionFrom(cfg)
					sel.Agent = agentName
					cat, err := catalog.Load(ctx, cfg, nil, sel)
					if err != nil {
						return nil, err
					}
					return cat.Placeholders(), nil
				}
			}
			want := profiles.Enabled.Get(cfg)
			if !slices.Contains(want, profiles.None) {
				o.Profiles = func(ctx context.Context, agentName string, sess profiles.Session) (*profiles.Rendered, error) {
					return renderProfiles(ctx, cfg, agentName, want, sess)
				}
			}
			ctx := cmd.Context()
			d, err := runDaemon(ctx, e)
			if err != nil {
				return &ExitCodeError{Code: ExitRunRefused, Err: err}
			}
			if a, ok := d.(runDaemonAdapter); ok && printEnv {
				// --print-env mints no session: a daemon it has to start
				// runs for it only, in this process.
				a.inProcess = true
				d = a
			}
			o.Daemon = d
			if printEnv {
				plan, err := agentrun.PrintEnv(ctx, o)
				if err != nil {
					return &ExitCodeError{Code: ExitRunRefused, Err: err}
				}
				return writePlan(cmd.OutOrStdout(), plan, output)
			}
			return runExit(agentrun.Run(ctx, o))
		},
	}
	f := cmd.Flags()
	// Everything after the agent's name is the agent's.
	f.SetInterspersed(false)
	f.StringVar(&agent, "agent", "", "agent preset: claude, codex, opencode, gemini, goose, crush, kilo, aider, zed or generic (default: from the command name)")
	f.BoolVar(&printEnv, "print-env", false, "print what would be set for the agent and exit; the session token is never printed")
	f.StringVarP(&output, "output", "o", "text", "--print-env format: text or json")
	f.StringVar(&name, "name", "", "session name shown in audit and whoami (default: the agent's command name)")
	f.DurationVar(&ttl, "ttl", 0, "session token lifetime between renewals (default session.ttl); scrim run renews it while the agent runs, up to session.max-ttl, and ends the session when the agent exits")
	f.StringVar(&chain, "chain", "", "send this session's provider requests through this chained upstream (run.chain); scrim must allow it in proxy.chain.url or proxy.chain.allowed")
	f.BoolVar(&noChain, "no-chain", false, "send this session's provider requests to the provider directly, without scrim's chained upstream (run.chain: none)")
	return cmd
}

// sessionConfig resolves the configuration of a session started here: the
// user/global configuration with the repository's own files (.scrim.yaml,
// .scrim.local.yaml, or --config and SCRIM_CONFIG) layered over it, the way
// the daemon builds the session's profile (docs/run.md, "Configuration per
// repository").
func sessionConfig(e *Env) (config.Session, *config.Config, error) {
	o := e.ConfigOptions()
	dir, err := os.Getwd()
	if err != nil {
		dir = ""
	}
	sess, err := config.ResolveSession(o.ConfigPaths, envOf(o.Environ), dir, o.SystemDir)
	if err != nil {
		return config.Session{}, nil, err
	}
	cfg, err := config.Build(sess.Options(o))
	if err != nil {
		return config.Session{}, nil, err
	}
	return sess, cfg, nil
}

// envOf maps environ (os.Environ form).
func envOf(environ []string) map[string]string {
	m := make(map[string]string, len(environ))
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok {
			m[k] = v
		}
	}
	return m
}

// ownPathsOf are cfg's own files in the session view's form.
func ownPathsOf(cfg *config.Config) []fsview.OwnPath {
	own := cfg.OwnPaths()
	out := make([]fsview.OwnPath, 0, len(own))
	for _, p := range own {
		out = append(out, fsview.OwnPath{Path: p.Path, Origin: p.Origin, ReadOnly: p.ReadOnly})
	}
	return out
}

// runChain is the session's chain: --chain or --no-chain over run.chain.
func runChain(setting, flag string, none bool) (string, error) {
	switch {
	case flag != "" && none:
		return "", errors.New("--chain and --no-chain exclude each other")
	case none:
		return agentrun.ChainNone, nil
	case flag == "":
		return setting, nil
	}
	if u, err := url.Parse(flag); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("--chain %s: not an absolute http or https URL", flag)
	}
	return flag, nil
}

// renderProfiles selects and renders the session's tool profiles against the
// catalog the agent's session resolves.
func renderProfiles(ctx context.Context, cfg *config.Config, agentName string, want []string, sess profiles.Session) (*profiles.Rendered, error) {
	set, err := profiles.Load(cfg)
	if err != nil {
		return nil, err
	}
	sel := catalog.SelectionFrom(cfg)
	sel.Agent = agentName
	cat, err := catalog.Load(ctx, cfg, nil, sel)
	if err != nil {
		return nil, err
	}
	chosen, err := set.Select(want, cat)
	if err != nil {
		return nil, err
	}
	r, err := profiles.Render(chosen.Profiles, cat, sess)
	if err != nil {
		return nil, err
	}
	r.Warnings = append(chosen.Warnings, r.Warnings...)
	return r, nil
}

// runExit maps the run's outcome to scrim's exit code.
func runExit(err error) error {
	if err == nil {
		return nil
	}
	var xe *agentrun.ExitError
	if errors.As(err, &xe) {
		return &ExitCodeError{Code: xe.Code}
	}
	return &ExitCodeError{Code: ExitRunRefused, Err: err}
}

func writePlan(w io.Writer, p *agentrun.Plan, format string) error {
	switch format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(planJSON(p))
	case "text", "":
	default:
		return fmt.Errorf("unknown output format %q (text, json)", format)
	}
	_, _ = fmt.Fprintf(w, "preset   %s\ncommand  %s\n\nset\n", p.Preset, strings.Join(p.Args, " "))
	width := 0
	for _, v := range p.Set {
		width = max(width, len(v.Name)+1+len(v.Value))
	}
	for _, v := range p.Set {
		kv := v.Name + "=" + v.Value
		if v.Secret && v.Value == "" {
			kv = v.Name + "=<secret>"
		}
		_, _ = fmt.Fprintf(w, "  %-*s  # %s\n", width, kv, v.Why)
	}
	if len(p.Profiles) > 0 {
		_, _ = fmt.Fprintf(w, "\ntool profiles\n  %s\n", strings.Join(p.Profiles, "\n  "))
	}
	if len(p.Project) > 0 {
		_, _ = fmt.Fprintf(w, "\nproject values (redacted for the session)\n  %s\n", strings.Join(p.Project, "\n  "))
	}
	if len(p.Unset) > 0 {
		_, _ = fmt.Fprintf(w, "\nunset\n  %s\n", strings.Join(p.Unset, "\n  "))
	}
	if files := fileNames(p); len(files) > 0 {
		_, _ = fmt.Fprintf(w, "\nsession files (in <session-dir>, removed when the agent exits)\n  %s\n", strings.Join(files, "\n  "))
	}
	writeView(w, p.FSView)
	writeNetwork(w, p.Network)
	if len(p.Warnings) > 0 {
		_, _ = fmt.Fprintf(w, "\nwarnings\n  %s\n", strings.Join(p.Warnings, "\n  "))
	}
	return nil
}

// writeView prints the session filesystem view.
func writeView(w io.Writer, v *fsview.Plan) {
	if v == nil {
		return
	}
	head := v.Mode
	switch {
	case v.Fallback != "":
		head += " (fallback: " + v.Fallback + ")"
	case v.Mode == fsview.ModeNamespace:
		head += " (user and mount namespace)"
	case v.Mode == fsview.ModeSeatbelt:
		head += " (sandbox-exec profile)"
	}
	_, _ = fmt.Fprintf(w, "\nfilesystem view: %s\n", head)
	if v.Mode != fsview.ModeOff && len(v.Entries) == 0 {
		_, _ = fmt.Fprintln(w, "  nothing to cover")
	}
	for _, e := range v.Entries {
		what := "hidden"
		if !e.Hidden() {
			what = "shows " + e.Source
		}
		origin := e.Origin
		if e.Own {
			origin = "scrim's own: " + origin
		}
		_, _ = fmt.Fprintf(w, "  %s  %s  (%s)\n", e.Target, what, origin)
	}
	for _, x := range v.Exposed {
		_, _ = fmt.Fprintf(w, "  NOT hidden: %s\n", x)
	}
	for _, g := range v.Gaps {
		_, _ = fmt.Fprintf(w, "  not covered: %s\n", g)
	}
}

// writeNetwork prints the agent's network.
func writeNetwork(w io.Writer, n *agentrun.NetworkPlan) {
	if n == nil {
		return
	}
	_, _ = fmt.Fprintf(w, "\nnetwork: %s\n", n.Summary())
	for _, b := range n.Bridges {
		_, _ = fmt.Fprintf(w, "  reachable  %s  (%s)\n", b.Addr, b.What)
	}
	for _, m := range n.Masked {
		_, _ = fmt.Fprintf(w, "  masked     %s\n", m)
	}
	for _, g := range n.Gaps {
		_, _ = fmt.Fprintf(w, "  not covered: %s\n", g)
	}
}

func fileNames(p *agentrun.Plan) []string {
	files := make([]string, 0, len(p.Files))
	for n := range p.Files {
		files = append(files, n)
	}
	sort.Strings(files)
	return files
}

func planJSON(p *agentrun.Plan) any {
	return struct {
		*agentrun.Plan
		Files []string `json:"files,omitempty"`
	}{p, fileNames(p)}
}
