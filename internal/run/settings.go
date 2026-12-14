// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/heliopsy/scrim/internal/config"
)

// Settings owned by scrim run.
var (
	// AllowUnredactedStart starts the agent without scrim when scrim cannot
	// serve it. It weakens fail-closed start-up.
	AllowUnredactedStart = config.Register(config.Spec[bool]{
		Key: "run.allow-unredacted-start",
		Description: "Start the agent anyway when scrim cannot start, its data plane is not ready or no session can be minted. " +
			"The agent then reaches providers directly and unredacted; scrim run prints a warning.",
		Flag:      true,
		Weakening: true,
	})

	// AllowDegraded starts a session with the home mirror and the open
	// network when a seccomp filter refuses the namespaces. It weakens the
	// session's isolation.
	AllowDegraded = config.Register(config.Spec[bool]{
		Key: "run.allow-degraded",
		Description: "Start scrim run sessions when a seccomp filter (a container under Docker's or containerd's default profile) " +
			"refuses the namespaces run.fs-view: auto and run.network: auto would use: the session then gets the home mirror, " +
			"where files stay readable at their real paths, and the open network, and scrim run prints a warning. " +
			"Without it scrim run refuses to start the agent and names the fix.",
		Flag:      true,
		Weakening: true,
	})

	// MCP registers `scrim mcp` with agents that support it.
	MCP = config.Register(config.Spec[bool]{
		Key:     "run.mcp",
		Default: true,
		Description: "Register scrim mcp with the agent for this session (Claude Code --mcp-config, Codex -c mcp_servers.scrim, OpenCode OPENCODE_CONFIG_CONTENT, " +
			"Gemini CLI the session copy of its settings under GEMINI_CLI_HOME), and `scrim mcp bridge <name>` for each brokered server in mcp.servers. " +
			"Nothing is written to the agent's own configuration.",
		Flag: true,
	})

	// SSHAgent serves scrim's ssh-agent to the session.
	SSHAgent = config.Register(config.Spec[bool]{
		Key:     "run.ssh-agent",
		Default: true,
		Description: "Point SSH_AUTH_SOCK at scrim's ssh-agent for the session: ssh and git over ssh sign with the catalog's " +
			"ssh_key entries and with your own keys (the private key files the filesystem view hides and the keys in the " +
			"ssh-agent you started scrim run with), each signature decided and audited by scrim; no key enters the session.",
		Flag: true,
	})

	// PlaceholderEnv exports declared catalog placeholders.
	PlaceholderEnv = config.Register(config.Spec[bool]{
		Key:         "run.placeholder-env",
		Default:     true,
		Description: "Export each declared catalog placeholder that resolves for the session as an environment variable of the same name holding the placeholder, for example SCRIM_ACME_KEY=SCRIM_ACME_KEY.",
		Flag:        true,
	})
)

// Values of run.chain besides a URL.
const (
	// ChainConfigured takes the daemon's proxy.chain.url, if any.
	ChainConfigured = ""
	// ChainNone sends the session's provider requests to the provider
	// directly.
	ChainNone = "none"
)

// Chain picks the session's chained upstream.
var Chain = config.Register(config.Spec[string]{
	Key: "run.chain",
	Description: "The chained upstream (for example caveman) of the session's provider requests: empty for scrim's proxy.chain.url, " +
		"none for no chain, or a URL scrim allows (proxy.chain.url or proxy.chain.allowed). scrim run --chain URL and --no-chain set it. " +
		"The choice is fixed when the session is minted and redaction stays before the chain.",
	Validate: func(s string) error {
		if s == ChainConfigured || s == ChainNone {
			return nil
		}
		u, err := url.Parse(s)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("must be empty, none, or an absolute http or https URL")
		}
		return nil
	},
})

// Project file scan settings (specs/credential-injection "Secrets in
// project files").
var (
	// ScanProject registers secret values found in project files.
	ScanProject = config.Register(config.Spec[bool]{
		Key:     "run.scan-project",
		Default: true,
		Description: "Scan the agent's working directory for secret values in project files (.env*, *.tfvars, application " +
			"config, compose files, .npmrc) and redact them from the session's first request. scrim run refuses to start " +
			"the agent when they cannot be registered.",
		Flag: true,
	})

	// ScanInterval is how often project files are rescanned.
	ScanInterval = config.Register(config.Spec[time.Duration]{
		Key:         "run.scan-interval",
		Default:     10 * time.Second,
		Description: "How often scrim run rescans the project files while the agent runs and registers changed values; 0 scans once at start.",
		Flag:        true,
	})
)

// ReservedBy returns a check for names scrim reads itself: settings,
// collection fields and its own variables. A placeholder with such a name
// is not exported, so it cannot change scrim's configuration inside the
// session.
func ReservedBy(r *config.Registry) func(string) bool {
	var prefixes []string
	for _, c := range r.Collections() {
		prefixes = append(prefixes, config.EnvVar(c.Key))
	}
	own := map[string]bool{"SCRIM_CONFIG": true, "SCRIM_DP_FD": true, EnvSessionID: true}
	return func(name string) bool {
		if own[name] {
			return true
		}
		if _, ok := r.LookupEnv(name); ok {
			return true
		}
		for _, p := range prefixes {
			if name == p || strings.HasPrefix(name, p+"_") {
				return true
			}
		}
		return false
	}
}

// Values of run.network.
const (
	// NetworkAuto is scrim where the host can create the session network,
	// open elsewhere.
	NetworkAuto = "auto"
	// NetworkScrim starts the agent in a network namespace of its own in
	// which every connection goes through scrim: HTTP and TLS are read and
	// scanned, other connections to public addresses are asked about, and
	// outside services' sockets are masked.
	NetworkScrim = "scrim"
	// NetworkOpen leaves the agent on the host's network: the proxy and
	// base URL settings steer well-behaved clients through scrim.
	NetworkOpen = "open"
	// NetworkProxyOnly starts the agent in a network namespace of its own
	// in which only scrim's listeners are reachable.
	NetworkProxyOnly = "proxy-only"
)

// Network picks the agent's network.
var Network = config.Register(config.Spec[string]{
	Key:     "run.network",
	Default: NetworkAuto,
	Enum:    []string{NetworkAuto, NetworkScrim, NetworkOpen, NetworkProxyOnly},
	Description: "The agent's network under scrim run: auto (scrim where the host can create the session network, open " +
		"elsewhere), scrim (Linux: a network namespace in which every connection goes through scrim, DNS included; " +
		"outside services' sockets such as the session bus and systemd --user are masked; rootless podman keeps working " +
		"where the user has subordinate IDs; scrim run refuses to start the agent when the namespace cannot be created), " +
		"open (the host's network; proxy and base URL settings steer clients that honour them through scrim) or " +
		"proxy-only (Linux: a network namespace with loopback only, in which scrim's LLM base URL and forward proxy are " +
		"the only reachable addresses). See docs/run.md.",
	Flag: true,
})
