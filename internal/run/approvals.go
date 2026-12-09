// SPDX-License-Identifier: AGPL-3.0-only

package run

import "github.com/heliopsy/scrim/internal/fsview"

// ApprovalReachFix is how to make approvals hold for sessions of an agent
// that runs as scrim's own user.
const ApprovalReachFix = "use run.fs-view: namespace with run.network: scrim or proxy-only (Linux), " +
	"or run scrim as its own user: sudo scrim install --system --agent-user $USER"

// ApprovalReach says why approvals are not reliable for a session of an
// agent that runs as scrim's own user, or "" when they are. view is the
// session filesystem view in effect (namespace, home or off) and network is
// run.network. The admin API refuses the session's processes, but only the
// namespace view together with scrim or proxy-only keeps the agent from reaching a
// process outside the session (a user service, a container engine) that
// the admin API cannot tell from the operator.
func ApprovalReach(view, network string) string {
	if view == fsview.ModeNamespace && (network == NetworkProxyOnly || network == NetworkScrim) {
		return ""
	}
	if view == "" {
		view = fsview.ModeOff
	}
	if network == "" {
		network = NetworkOpen
	}
	return "scrim runs as the agent's user, and with run.fs-view " + view + " and run.network " + network +
		" the agent can reach processes outside its session, such as a user service or a container engine, " +
		"and get approvals decided there"
}
