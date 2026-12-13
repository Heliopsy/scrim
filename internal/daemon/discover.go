// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/heliopsy/scrim/internal/approval"
	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/runtimedir"
	"github.com/heliopsy/scrim/internal/stores"
	"github.com/heliopsy/scrim/internal/stores/storeconfig"
)

type policyRuleSet = policy.RuleSet

// ErrNotRunning means no daemon answers on the admin address.
var ErrNotRunning = errors.New("daemon: no scrim daemon is running")

// localConnContext attaches Unix peer credentials for an admin socket.
func localConnContext(addr string) func(context.Context, net.Conn) context.Context {
	if strings.HasPrefix(addr, "unix:") {
		return localapi.ConnContext
	}
	return nil
}

// InfoPath is the daemon info file for the admin address: next to the admin
// socket, or in this user's runtime directory ([runtimedir.Dir]) for a TCP
// admin listener.
func InfoPath(adminURL string) string {
	if adminURL == "" {
		adminURL = "unix:" + approval.DefaultAdminSocket()
	}
	if path, ok := strings.CutPrefix(adminURL, "unix:"); ok {
		return filepath.Join(filepath.Dir(path), "daemon.json")
	}
	return filepath.Join(runtimedir.Dir(), "daemon.json")
}

// writeInfo writes the info file (mode 0600, atomically), so tools can find
// the addresses without asking the admin API. It holds no secret.
func (d *Daemon) writeInfo() error {
	if d.infoPath == "" {
		d.infoPath = InfoPath(d.Addrs().Admin)
	}
	b, err := json.MarshalIndent(d.Info(), "", "  ")
	if err != nil {
		return err
	}
	if err := runtimedir.Mkdir(filepath.Dir(d.infoPath)); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(d.infoPath), ".daemon-*.json")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), d.infoPath)
}

// Connect asks the daemon behind cfg's admin.url for its info. It returns
// ErrNotRunning when nothing listens there.
func Connect(ctx context.Context, cfg *config.Config) (Info, error) {
	body, err := adminGet(ctx, cfg, "/v1/daemon")
	if err != nil {
		return Info{}, err
	}
	var in Info
	if err := json.Unmarshal(body, &in); err != nil {
		return Info{}, fmt.Errorf("daemon: decoding info: %w", err)
	}
	return in, nil
}

// TrustBundle fetches the tool-proxy CA certificates from the daemon behind
// cfg's admin.url. Public material.
func TrustBundle(ctx context.Context, cfg *config.Config) ([]byte, error) {
	return adminGet(ctx, cfg, "/v1/ca")
}

// adminGet GETs path on the admin API.
func adminGet(ctx context.Context, cfg *config.Config, path string) ([]byte, error) {
	addr := approval.AdminURL.Get(cfg)
	if addr == "" {
		addr = "unix:" + approval.ClientAdminSocket()
	}
	var base string
	hc := &http.Client{Timeout: 5 * time.Second}
	if sock, ok := strings.CutPrefix(addr, "unix:"); ok {
		// A socket in a runtime directory another user could have
		// created is refused, not taken for "no daemon".
		if err := runtimedir.CheckSocket(sock); err != nil {
			return nil, err
		}
		if _, err := os.Stat(sock); errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotRunning
		}
		d := net.Dialer{Timeout: 2 * time.Second}
		hc.Transport = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return d.DialContext(ctx, "unix", sock)
		}}
		base = "http://scrim"
	} else {
		u, err := url.Parse(addr)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("admin.url %q: want unix:/path or http(s)://host:port", addr)
		}
		base = strings.TrimRight(addr, "/")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	if err != nil {
		return nil, err
	}
	// A client builds its configuration without stores: an admin.token
	// given as a store reference is read from its store here.
	rcfg, done, err := storeconfig.Resolved(ctx, cfg, stores.DefaultRegistry, AdminToken.Name())
	if err != nil {
		return nil, err
	}
	defer done()
	if tok, ok := rcfg.Secret(AdminToken); ok {
		_ = tok.Expose(func(b []byte) error { req.Header.Set("Authorization", "Bearer "+string(b)); return nil })
	}
	resp, err := hc.Do(req)
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT) {
			return nil, ErrNotRunning
		}
		return nil, fmt.Errorf("daemon: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		var e approval.ErrorBody
		_ = json.Unmarshal(body, &e)
		return nil, fmt.Errorf("daemon: admin API answered %d on %s: %s", resp.StatusCode, path, e.Error)
	}
	return body, nil
}

// Ensure returns a running daemon's info, starting one when none answers:
// as a detached process with o.Spawn, otherwise in this process. d is nil
// when the daemon runs on its own (found running or spawned); otherwise the
// caller owns d and shuts it down. Ensure waits until the daemon is ready
// or ctx ends.
func Ensure(ctx context.Context, o Options) (Info, *Daemon, error) {
	cfg, err := config.Build(o.Config)
	if err != nil {
		return Info{}, nil, err
	}
	in, err := Connect(ctx, cfg)
	if err == nil {
		// One that is still starting is waited for.
		wctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		in, err := waitReady(wctx, cfg, in, 0, nil)
		return in, nil, err
	}
	if !errors.Is(err, ErrNotRunning) {
		return Info{}, nil, err
	}
	// One that no longer answers but is still exiting holds the listeners
	// and the state file: wait for it before starting another.
	if gone, ok := exitingBackground(cfg); ok {
		if err := waitExit(ctx, gone.PID); err != nil {
			return Info{}, nil, err
		}
	}
	if o.Spawn != nil {
		in, err := spawn(ctx, cfg, o.Spawn)
		return in, nil, err
	}
	d, err := Start(ctx, o)
	if err != nil {
		return Info{}, nil, err
	}
	if err := d.WaitReady(ctx); err != nil {
		shut, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = d.Shutdown(shut)
		return Info{}, nil, err
	}
	return d.Info(), d, nil
}
