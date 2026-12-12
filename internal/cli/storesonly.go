// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"

	"github.com/heliopsy/scrim/internal/netproxy"
	"github.com/heliopsy/scrim/internal/stores"
	"github.com/heliopsy/scrim/internal/stores/storeconfig"
)

// Stores opens the configured secret stores once, without the state
// backend, for commands that only list secrets or read their metadata (the
// catalog commands). Building the composition root ([Env.App]) would open
// the state backend, which a running daemon holds when it is SQLite. Store
// references in settings are resolved through the stores and the upstream
// proxy is installed, as [app.New] does. When the composition root is
// already built its stores are reused. The root command closes them.
func (e *Env) Stores(ctx context.Context) (*stores.Set, error) {
	if e.app != nil {
		return e.app.Stores, nil
	}
	if e.stores != nil {
		return e.stores.Set, nil
	}
	boot, err := e.Config()
	if err != nil {
		return nil, err
	}
	// The stores may already need the upstream proxy to resolve the
	// references in settings, the proxy password among them.
	p, err := netproxy.Resolve(boot)
	if err != nil {
		return nil, err
	}
	uninstall := netproxy.Install(p)
	cfg, done, err := storeconfig.Resolved(ctx, boot, stores.DefaultRegistry)
	if err != nil {
		uninstall()
		return nil, err
	}
	done()
	if p, err = netproxy.Resolve(cfg); err != nil {
		uninstall()
		return nil, err
	}
	uninstall()
	uninstall = netproxy.Install(p)
	opened, err := storeconfig.Open(ctx, cfg, stores.DefaultRegistry)
	if err != nil {
		uninstall()
		return nil, err
	}
	e.stores = opened
	e.storesClose = func() error {
		err := opened.Close()
		uninstall()
		return err
	}
	return opened.Set, nil
}
