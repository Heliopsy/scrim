// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"strings"

	"github.com/heliopsy/scrim/internal/approval"
	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/daemon"
)

// runControlPaths are the admin sockets and daemon info files a scrim run
// session could reach scrim's admin API through: admin.url's socket, or
// when it is unset this user's default socket and the system service's.
// The Seatbelt view denies them; a path that does not exist costs nothing.
func runControlPaths(cfg *config.Config) (sockets, files []string) {
	addr := approval.AdminURL.Get(cfg)
	if addr == "" {
		for _, s := range []string{approval.DefaultAdminSocket(), approval.SystemAdminSocket()} {
			sockets = append(sockets, s)
			files = append(files, daemon.InfoPath("unix:"+s))
		}
		return sockets, files
	}
	if s, ok := strings.CutPrefix(addr, "unix:"); ok {
		sockets = append(sockets, s)
	}
	return sockets, append(files, daemon.InfoPath(addr))
}
