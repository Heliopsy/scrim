// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/heliopsy/scrim/internal/agentapi"
	"github.com/heliopsy/scrim/internal/approval"
	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/secret"
	"github.com/heliopsy/scrim/internal/version"
)

// DefaultRoutes are the LLM proxy's path prefixes per provider family.
var DefaultRoutes = map[string]string{"anthropic": "/anthropic", "openai": "/openai", "gemini": "/gemini"}

// RunEndpoints is what a daemon offers an agent started by `scrim run`.
// None of it is secret.
type RunEndpoints struct {
	// APISocket is the agent API socket.
	APISocket string
	// LLMBaseURL is the base URL listener, for example http://127.0.0.1:9790.
	LLMBaseURL string
	// Routes maps a provider family to its path prefix on LLMBaseURL.
	Routes map[string]string
	// ForwardProxy is the forward proxy as an http:// URL, or empty.
	ForwardProxy string
	// CACertPEM is the tool-proxy CA clients must trust (two certificates
	// during a rotation's overlap).
	CACertPEM []byte
	// Bypass lists loopback upstreams the agent must reach directly.
	Bypass []string
	// UpstreamProxy is the daemon's upstream proxy (URL without
	// credentials) or "direct"; empty when the daemon does not say.
	UpstreamProxy string
	// Credentials are the kinds of provider credential the daemon holds for
	// agents.
	Credentials []string
	// AdminSocket and InfoFile are the admin API socket and the daemon
	// info file of a daemon of this user, for the session to hide; empty
	// for the system service, whose admin socket the agent's user cannot
	// reach.
	AdminSocket string
	InfoFile    string
}

// Lease is one `scrim run`'s use of a daemon: a shared one found running,
// or one started in this process for the run.
type Lease struct {
	cfg  *config.Config
	info Info
	own  *Daemon
	ca   []byte
	// sys is the system service's agent API, set when the lease found the
	// daemon `scrim install --system` runs rather than this user's.
	sys *localapi.Client
	// api is a shared daemon's agent API, for readiness checks.
	api *localapi.Client
}

// Acquire reuses the daemon behind o's admin.url or starts one in this
// process, and returns once it is ready. With nothing configured it looks
// for this user's daemon first (admin socket in its runtime directory), then
// for the system service's agent API in /run/scrim, and only then starts
// one here.
func Acquire(ctx context.Context, o Options) (*Lease, error) {
	cfg, err := config.Build(o.Config)
	if err != nil {
		return nil, err
	}
	if useSystemService(cfg) {
		return acquireSystem(ctx, cfg)
	}
	// A daemon found running may be stopping (its idle timeout, or scrim
	// proxy replacing it) before the run has what it needs from it: that
	// one is gone, not broken, and the run uses the next one.
	for attempt := 1; ; attempt++ {
		l, err := acquire(ctx, o, cfg)
		if err == nil || !errors.Is(err, errGone) || attempt == 20 {
			return l, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// errGone means the daemon found running went away while the run was
// acquiring it.
var errGone = errors.New("daemon: the scrim daemon found running went away")

func acquire(ctx context.Context, o Options, cfg *config.Config) (*Lease, error) {
	info, d, err := Ensure(ctx, o)
	if err != nil {
		return nil, err
	}
	if d == nil && info.ExitWhenIdle {
		// A daemon that exits when idle may have decided to between
		// Connect and now. Asking its agent API keeps it up for the
		// session about to be minted.
		probe := &Lease{info: info}
		perr := probe.Ready(ctx)
		probe.closeClients()
		if perr != nil {
			return nil, fmt.Errorf("%w: %w", errGone, perr)
		}
	}
	if d == nil {
		if err := checkVersion(info); err != nil {
			return nil, err
		}
		if n := versionNotice(info); n != "" && o.Notices != nil {
			_, _ = fmt.Fprintln(o.Notices, n)
		}
	}
	l := &Lease{cfg: cfg, info: info, own: d}
	if !info.Ready {
		_ = l.Release(context.WithoutCancel(ctx))
		return nil, fmt.Errorf("daemon %d is not ready: %v", info.PID, info.Problems)
	}
	var caErr error
	if d != nil {
		l.ca = []byte(d.TrustBundlePEM())
	} else {
		l.ca, caErr = TrustBundle(ctx, cfg)
	}
	if info.Addrs.ForwardProxy != "" && len(l.ca) == 0 {
		_ = l.Release(context.WithoutCancel(ctx))
		if d == nil && caErr != nil {
			if now, err := Connect(ctx, cfg); err != nil || now.PID != info.PID {
				return nil, fmt.Errorf("%w: %w", errGone, caErr)
			}
			return nil, fmt.Errorf("the daemon runs a forward proxy but its CA certificate could not be read: %w", caErr)
		}
		return nil, errors.New("the daemon runs a forward proxy but reports no CA certificate to trust")
	}
	return l, nil
}

// useSystemService reports whether the lease should use the system service:
// neither admin.url nor api.socket is configured, this user's admin socket
// does not exist, and the system service's agent API socket does.
func useSystemService(cfg *config.Config) bool {
	if approval.AdminURL.Get(cfg) != "" || agentapi.Socket.Get(cfg) != "" {
		return false
	}
	if _, err := os.Stat(approval.DefaultAdminSocket()); err == nil {
		return false
	}
	_, err := os.Stat(localapi.SystemSocketPath())
	return err == nil
}

// acquireSystem leases the system service through its agent API. The admin
// API is not used: it accepts only the service's own user and root, and the
// agent may be neither. A system service that does not answer is an error,
// not a reason to start a private daemon behind the operator's back.
func acquireSystem(ctx context.Context, cfg *config.Config) (*Lease, error) {
	sock := localapi.SystemSocketPath()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", sock)
	if err != nil {
		if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EACCES) {
			return nil, fmt.Errorf("the scrim system service at %s refuses this user: add it to the %s group (and log in again): %w",
				sock, localapi.SystemAgentGroup, err)
		}
		return nil, fmt.Errorf("the scrim system service at %s does not answer: %w", sock, err)
	}
	_ = conn.Close()
	c := localapi.NewClient(sock, secret.Value{})
	ep, err := c.Endpoints(ctx)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("the scrim system service at %s does not answer: %w", sock, err)
	}
	if !ep.Ready {
		c.Close()
		return nil, fmt.Errorf("the scrim system service is not ready: %v", ep.Problems)
	}
	l := &Lease{cfg: cfg, sys: c, ca: []byte(ep.CAPEM),
		info: Info{Ready: true, Bypass: ep.Bypass, UpstreamProxy: ep.UpstreamProxy, Credentials: ep.Credentials,
			Addrs: Addrs{AgentAPI: sock, BaseURL: ep.BaseURL, ForwardProxy: ep.ForwardProxy}}}
	if ep.ForwardProxy != "" && len(l.ca) == 0 {
		c.Close()
		return nil, errors.New("the scrim system service runs a forward proxy but reports no CA certificate to trust")
	}
	return l, nil
}

// Endpoints says where the agent reaches the daemon.
func (l *Lease) Endpoints() RunEndpoints {
	a := l.info.Addrs
	if l.own != nil {
		a = l.own.Addrs()
	}
	ep := RunEndpoints{APISocket: a.AgentAPI, LLMBaseURL: a.BaseURL, Routes: maps.Clone(DefaultRoutes),
		CACertPEM: slices.Clone(l.ca), Bypass: slices.Clone(l.info.Bypass), UpstreamProxy: l.info.UpstreamProxy,
		Credentials: slices.Clone(l.info.Credentials)}
	if l.own != nil {
		ep.UpstreamProxy = upstreamProxyName(l.own.app.Config.Current())
		ep.Credentials = CredentialKinds(l.own.app.Config.Current())
	}
	// Cloud provider routes are read from this run's configuration; a system
	// service is not asked for its own.
	if l.cfg != nil {
		maps.Copy(ep.Routes, ProviderRoutes(l.cfg))
	}
	if a.ForwardProxy != "" {
		ep.ForwardProxy = "http://" + a.ForwardProxy
	}
	if l.sys == nil {
		if sock, ok := strings.CutPrefix(a.Admin, "unix:"); ok {
			ep.AdminSocket = sock
		}
		ep.InfoFile = InfoPath(a.Admin)
		if l.own != nil && l.own.infoPath != "" {
			ep.InfoFile = l.own.infoPath
		}
	}
	return ep
}

// Ready returns nil while the daemon serves traffic with a snapshot applied.
func (l *Lease) Ready(ctx context.Context) error {
	if l.own != nil {
		if !l.own.Ready(ctx) {
			return fmt.Errorf("scrim is not ready: %v", l.own.Info().Problems)
		}
		return nil
	}
	// A shared daemon is asked through its agent API, never the admin API:
	// `scrim run` checks readiness again after it minted its session, and
	// the admin API refuses a session's processes, `scrim run` included.
	c := l.sys
	if c == nil {
		if l.api == nil {
			if l.info.Addrs.AgentAPI == "" {
				return errors.New("the daemon reports no agent API socket")
			}
			l.api = localapi.NewClient(l.info.Addrs.AgentAPI, secret.Value{})
		}
		c = l.api
	}
	ep, err := c.Endpoints(ctx)
	if err != nil {
		return err
	}
	if !ep.Ready {
		return fmt.Errorf("scrim is not ready: %v", ep.Problems)
	}
	return nil
}

// Gone reports whether the daemon this lease found, one `scrim run` started
// in the background, no longer serves: its idle timeout ended it, or
// `scrim proxy` stopped it to take its place, after the run acquired it but
// before it minted a session. Such a daemon is gone, not broken: the run
// acquires the next one. Always false for a daemon of this process, a
// service or one run by `scrim proxy`.
func (l *Lease) Gone(ctx context.Context) bool {
	if l.own != nil || l.sys != nil || l.cfg == nil || !l.info.ExitWhenIdle {
		return false
	}
	now, err := Connect(ctx, l.cfg)
	if err != nil {
		return true
	}
	// The same process answering not ready is on its way out.
	return now.PID != l.info.PID || !now.Ready
}

// Release ends the run's use: a daemon started in this process for the run
// stops, one that runs on its own (a service, `scrim proxy`, or the daemon
// [SpawnOptions] started in the background) keeps running. `scrim run`
// always uses the latter, so its exit never ends another run's session.
func (l *Lease) Release(ctx context.Context) error {
	l.closeClients()
	if l.own == nil {
		return nil
	}
	d := l.own
	l.own = nil
	return d.Shutdown(ctx)
}

func (l *Lease) closeClients() {
	if l.sys != nil {
		l.sys.Close()
		l.sys = nil
	}
	if l.api != nil {
		l.api.Close()
		l.api = nil
	}
}

// versionNotice is the line `scrim run` prints before the agent starts when
// the daemon it uses runs another version than this client, or "" when
// they match. A patch or minor upgrade does not take effect while the old
// daemon serves sessions; the line says when it will.
func versionNotice(info Info) string {
	if info.Version == "" || info.Version == version.Version {
		return ""
	}
	if info.ExitWhenIdle {
		return fmt.Sprintf("scrim run: the scrim daemon (pid %d) runs version %s and this scrim is %s: "+
			"%s takes over once every scrim run session using that daemon has ended", info.PID, info.Version, version.Version, version.Version)
	}
	return fmt.Sprintf("scrim run: the running scrim daemon (pid %d) is version %s and this scrim is %s: "+
		"restart it (scrim proxy, or the service that runs it) to use %s", info.PID, info.Version, version.Version, version.Version)
}

// Shared reports whether the lease reuses a daemon that runs on its own.
func (l *Lease) Shared() bool { return l.own == nil }

// checkVersion refuses a running daemon of another major version than this
// client: the agent API changes between major versions, and the old daemon
// would reject the session request with a message that names neither
// version. A version that is not a release (a source build) is let through.
func checkVersion(info Info) error {
	theirs, ok1 := majorVersion(info.Version)
	ours, ok2 := majorVersion(version.Version)
	if !ok1 || !ok2 || theirs == ours {
		return nil
	}
	return fmt.Errorf("the running scrim daemon (pid %d) is version %s and this scrim is %s, which cannot use it: "+
		"end the scrim run sessions and the scrim proxy still using it so it exits (stop the service if one runs it), then start this again",
		info.PID, info.Version, version.Version)
}

// majorVersion returns the major number of a version such as 3.0.1,
// v2.3.0 or 3.0.2-rc.1.
func majorVersion(v string) (int, bool) {
	v = strings.TrimPrefix(v, "v")
	head, _, found := strings.Cut(v, ".")
	if !found {
		return 0, false
	}
	n, err := strconv.Atoi(head)
	return n, err == nil
}
