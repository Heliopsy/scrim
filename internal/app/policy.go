// SPDX-License-Identifier: AGPL-3.0-only

package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/user"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/heliopsy/scrim/internal/approval"
	"github.com/heliopsy/scrim/internal/breakglass"
	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/gate"
	"github.com/heliopsy/scrim/internal/grant"
	"github.com/heliopsy/scrim/internal/notify"
	"github.com/heliopsy/scrim/internal/notify/desktop"
	"github.com/heliopsy/scrim/internal/notify/ntfy"
	notifyplugin "github.com/heliopsy/scrim/internal/notify/plugin"
	"github.com/heliopsy/scrim/internal/notify/terminal"
	"github.com/heliopsy/scrim/internal/notify/webhook"
	"github.com/heliopsy/scrim/internal/obs"
	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/secret"
)

// Policy holds the policy, approval and grant components.
type Policy struct {
	Rules      *policy.Live
	BreakGlass *breakglass.Switch
	Grants     *grant.Service
	Approvals  *approval.Service
	Gate       *gate.Gate
	Notifiers  []notify.Notifier
	// Desktop is the desktop notifier, when it is on; the daemon tells it
	// which sessions have a closed network.
	Desktop *desktop.Notifier
	// plugins are the notifier plugins, closed with the app.
	plugins []*notifyplugin.Notifier
	// overlay, when set, adds the rules of per-session configuration
	// profiles to the rules the configuration gives (SetOverlay).
	overlay  atomic.Pointer[func(policy.Config) policy.Config]
	reloadMu sync.Mutex
}

// SetOverlay makes every rule set the policy compiles pass through fn
// first: the daemon adds the rules of each `scrim run` session's own
// configuration there, scoped to that session. It does not reload; call
// [App.ReloadPolicy].
func (p *Policy) SetOverlay(fn func(policy.Config) policy.Config) { p.overlay.Store(&fn) }

// compose is the rule set cfg gives, through the overlay.
func (p *Policy) compose(cfg *config.Config) (policy.Config, error) {
	pc, err := policy.FromConfig(cfg)
	if err != nil {
		return policy.Config{}, err
	}
	if fn := p.overlay.Load(); fn != nil {
		pc = (*fn)(pc)
	}
	return pc, nil
}

// ReloadPolicy compiles the rules of the current configuration through the
// overlay and swaps them in, or keeps the previous rules and returns why.
func (a *App) ReloadPolicy() error {
	p := a.PolicyParts
	if p == nil {
		return errors.New("policy is not initialised")
	}
	p.reloadMu.Lock()
	defer p.reloadMu.Unlock()
	pc, err := p.compose(a.Config.Current())
	if err != nil {
		return err
	}
	return p.Rules.Reload(pc)
}

// OutsideNotifiers names the notifiers that show an approval somewhere other
// than a terminal: everything but the terminal notifier, whose lines go to
// the control plane's log stream. `scrim run` writes nothing into the
// agent's terminal while the agent runs, so these are how its user learns
// of an approval then (specs/policy-approvals "Session approvals while the
// agent owns the terminal").
func (p *Policy) OutsideNotifiers() []string {
	out := []string{}
	for _, n := range p.Notifiers {
		if _, ok := n.(*terminal.Notifier); ok {
			continue
		}
		out = append(out, n.Name())
	}
	return out
}

// Askers are the notifiers that show a secret_ask_human entry link to the
// human outside any terminal: the desktop and ntfy notifiers. The link is a
// one-time credential, so only notifiers built to show it get it.
func (p *Policy) Askers() []notify.Asker {
	var out []notify.Asker
	for _, n := range p.Notifiers {
		if a, ok := n.(notify.Asker); ok {
			out = append(out, a)
		}
	}
	return out
}

// initPolicy builds the rule set, break-glass switch, grants, notifiers,
// approvals and the gate from cfg. It starts nothing; [App.RunPolicy] runs
// the background loops.
func (a *App) initPolicy(ctx context.Context, cfg *config.Config) error {
	pc, err := policy.FromConfig(cfg)
	if err != nil {
		return err
	}
	live, err := policy.NewLive(pc)
	if err != nil {
		return err
	}
	bg, err := breakglass.New(ctx, a.State, breakglass.DenyAll.Get(cfg))
	if err != nil {
		return err
	}
	resolve := func(ref config.SecretRef) (secret.Value, error) { return cfg.ResolveRef(ctx, ref) }
	signer := approval.RandomSigner()
	if key, ok := cfg.Secret(approval.SigningKey); ok {
		if signer, err = approval.NewSigner("k1", map[string]secret.Value{"k1": key}); err != nil {
			return fmt.Errorf("approvals.signing-key: %w", err)
		}
	} else if a.State.Backend() != "memory" {
		a.Log.Warn("approvals.signing-key is not set: decision links stop working on restart and on other replicas")
	}
	limits := func(gs policy.GrantSettings) grant.Limits { return grant.LimitsFor(a.Config.Current(), gs) }
	p := &Policy{Rules: live, BreakGlass: bg, Grants: grant.NewService(a.State, bg)}

	if terminal.Enabled.Get(cfg) {
		p.Notifiers = append(p.Notifiers, &terminal.Notifier{W: a.logw})
	}
	if n, ok, err := ntfy.FromConfig(cfg, resolve); err != nil {
		return err
	} else if ok {
		p.Notifiers = append(p.Notifiers, n)
	}
	var settle webhook.SettlerFunc = func(ctx context.Context, id, tok string) error {
		return p.Approvals.SettleToken(ctx, id, tok)
	}
	if u := webhook.URL.Get(cfg); u != "" {
		o := webhook.Options{URL: u, Hold: webhook.Hold.Get(cfg), PollInterval: webhook.PollInterval.Get(cfg),
			Settler: settle, TokenFromLink: approval.TokenFromLink, Log: a.Log}
		if v, ok := cfg.Secret(webhook.Secret); ok {
			o.Secret = v
		} else if webhook.Secret.Get(cfg) != "" {
			return errors.New("notify.webhook.secret is set but could not be resolved")
		}
		n, err := webhook.New(o)
		if err != nil {
			return err
		}
		p.Notifiers = append(p.Notifiers, n)
	}
	if err := p.initDesktop(cfg, a.Log); err != nil {
		return err
	}
	plugins, err := notifyplugin.FromConfig(cfg, a.Log)
	if err != nil {
		return err
	}
	for _, n := range plugins {
		p.Notifiers = append(p.Notifiers, n)
		p.plugins = append(p.plugins, n)
	}

	var metrics *obs.Metrics
	if obs.MetricsEnabled.Get(cfg) {
		metrics = a.Metrics
	}
	p.Approvals, err = approval.New(approval.Options{
		State: a.State, Notifiers: p.Notifiers, Signer: signer, BreakGlass: bg,
		PublicURL: approval.PublicURL.Get(cfg), Timeout: approval.Timeout.Get(cfg), PollInterval: approval.PollInterval.Get(cfg),
		Grants: func(rule string) (grant.Limits, policy.GrantSettings) {
			r, _ := live.Rule(rule)
			return limits(r.Grant), r.Grant
		},
		Log: a.Log, Metrics: metrics, Limits: a.RateLimits,
	})
	if err != nil {
		return err
	}
	bg.OnChange(func(active bool) {
		if active {
			if _, err := p.Approvals.DenyAllPending(context.Background(), "break-glass"); err != nil {
				a.Log.Error("denying pending approvals for break-glass", "err", err)
			}
		}
	})
	p.Gate = &gate.Gate{Engine: bg.Engine(live), Rules: live, Grants: p.Grants, Approvals: p.Approvals,
		BreakGlass: bg, State: a.State, Limits: limits, Log: a.Log}
	a.Policy = p.Gate.Engine
	a.Notifier = notify.Multi(p.Notifiers)
	a.PolicyParts = p
	// Hot reload: new rules are compiled and swapped in, or rejected with the
	// previous rules kept; policy.deny-all follows the configuration.
	a.Config.Subscribe(func(_, cur *config.Config) {
		p.reloadMu.Lock()
		pc, err := p.compose(cur)
		if err == nil {
			err = live.Reload(pc)
		}
		p.reloadMu.Unlock()
		if err != nil {
			a.Log.Error("policy reload rejected; previous rules stay in force", "err", err)
		}
		bg.SetConfigured(breakglass.DenyAll.Get(cur))
	})
	a.subscribeEvents(p)
	a.Health.Ready("policy", func(context.Context) error {
		if _, err := live.Health(); err != nil {
			return fmt.Errorf("last policy reload rejected: %w", err)
		}
		return nil
	})
	return nil
}

// RunPolicy expires the approvals a previous process left pending on a
// single-process state backend, then runs the events bus, the approval
// sweeper and the break-glass refresh until ctx ends, after announcing this replica's configuration
// digest. The control plane server calls it; one-shot CLI commands do not.
func (a *App) RunPolicy(ctx context.Context) {
	p := a.PolicyParts
	if p == nil {
		return
	}
	if a.Events != nil {
		go a.Events.Run(ctx)
		a.announceConfig(ctx, "start", 0)
	}
	// On a single-process backend the approvals the previous process left
	// pending have nobody waiting on them any more (approval.Service.Recover).
	if n, err := p.Approvals.Recover(ctx, a.started); err != nil {
		a.Log.Warn("expiring approvals left pending by the previous process failed; the sweep expires them at their deadline", "err", err)
	} else if n > 0 {
		a.Log.Info("expired approvals left pending by the previous process", "count", n)
	}
	go p.Approvals.Run(ctx, time.Second)
	p.BreakGlass.Run(ctx, breakglass.RefreshInterval.Get(a.Config.Current()), func(err error) {
		a.Log.Warn("break-glass refresh failed; keeping the last known state", "err", err)
	})
}

// initDesktop starts the desktop notifier per notify.desktop.enabled. Under
// auto it is on when the daemon runs as a user other than root with a
// notification server on its session bus, and silently off otherwise.
func (p *Policy) initDesktop(cfg *config.Config, log *slog.Logger) error {
	mode := desktop.Enabled.Get(cfg)
	if mode == desktop.EnabledOff || (mode == desktop.EnabledAuto && (os.Geteuid() == 0 || !desktop.SessionBusReachable())) {
		return nil
	}
	by := "desktop:" + strconv.Itoa(os.Getuid())
	if u, err := user.Current(); err == nil && u.Username != "" {
		by = "desktop:" + u.Username
	}
	n, err := desktop.New(desktop.Options{Log: log, Settle: func(ctx context.Context, id string, approve, always bool) error {
		_, err := p.Approvals.Decide(ctx, id, approval.Decision{Approve: approve, Always: always, By: by, Via: "desktop"})
		return err
	}})
	if err != nil {
		if mode == desktop.EnabledAuto {
			log.Debug("desktop notifications are off", "err", err)
			return nil
		}
		return fmt.Errorf("notify.desktop.enabled is on: %w", err)
	}
	p.Desktop = n
	p.Notifiers = append(p.Notifiers, n)
	return nil
}
