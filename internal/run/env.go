// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/heliopsy/scrim/internal/fsview"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/profiles"
	"github.com/heliopsy/scrim/internal/providercred"
	"github.com/heliopsy/scrim/internal/secret"
)

// Environment variables scrim run sets besides the clients' own
// (localapi.EnvSocket, localapi.EnvToken).
const (
	EnvSessionID = "SCRIM_SESSION_ID"
)

// SessionHeader is the header that identifies the session on scrim's
// base-URL listener. Its value is the session token; the data plane keeps
// only a proof of it and never forwards the header (design D14).
const SessionHeader = "x-scrim-session"

// TokenMarker stands for the session token in the displayed value of a
// variable that embeds it (`scrim run --print-env`).
const TokenMarker = "<session-token>"

// Files written into the session directory.
const (
	FileCA     = "scrim-ca.pem"
	FileBundle = "ca-bundle.pem"
	FileMCP    = "mcp.json"
	// FileClaudeSettings pins Claude Code's route to scrim (--settings).
	FileClaudeSettings = "claude-settings.json"
	// FileSSHAgent is scrim's ssh-agent socket (SSH_AUTH_SOCK).
	FileSSHAgent = "ssh-agent.sock"
	// ProfilesDir holds what tool profiles generate.
	ProfilesDir = "profiles"
	// BinDir holds the credential helper links tool profiles ask for; it is
	// first on the agent's PATH.
	BinDir = "bin"
)

// baseURLAliases are the other variables clients read a provider base URL
// from, each in the form its readers expect.
var baseURLAliases = []struct{ name, provider, suffix, why string }{
	// LangChain's ChatAnthropic reads it before ANTHROPIC_BASE_URL and
	// appends /v1/messages, as the Anthropic SDK does.
	{"ANTHROPIC_API_URL", ProviderAnthropic, "", "LangChain's Anthropic base URL, read before ANTHROPIC_BASE_URL"},
	// LiteLLM (Aider, CrewAI's LiteLLM fallback) reads it before
	// ANTHROPIC_BASE_URL and appends /v1/messages.
	{"ANTHROPIC_API_BASE", ProviderAnthropic, "", "LiteLLM's Anthropic base URL, read before ANTHROPIC_BASE_URL"},
	// LangChain's ChatOpenAI reads it before OPENAI_BASE_URL, LiteLLM after.
	{"OPENAI_API_BASE", ProviderOpenAI, "/v1", "LangChain's and LiteLLM's OpenAI base URL; LangChain reads it before OPENAI_BASE_URL"},
}

// proxyVars are set to the forward proxy, in both spellings clients read.
var proxyVars = []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"}

// removedProxyVars would send traffic somewhere other than the forward
// proxy, so they are dropped when it is set.
var removedProxyVars = []string{"ALL_PROXY", "all_proxy"}

var noProxyVars = []string{"NO_PROXY", "no_proxy"}

// bundleVars point runtimes that replace their trust store at the session
// bundle (system roots plus the scrim CA).
var bundleVars = []string{
	"SSL_CERT_FILE",      // OpenSSL, Go, Python ssl, rustls-native-certs, Codex
	"REQUESTS_CA_BUNDLE", // Python requests
	"CURL_CA_BUNDLE",     // curl
	"GIT_SSL_CAINFO",     // git over HTTPS
	"AWS_CA_BUNDLE",      // AWS CLI and SDKs
	"PIP_CERT",           // pip
	"NPM_CONFIG_CAFILE",  // npm
	"CARGO_HTTP_CAINFO",  // cargo
	"DENO_CERT",          // Deno
}

// loopback is always excluded from the proxy: the LLM base URL, the local
// API and local services live there.
var loopback = []string{"localhost", "127.0.0.1", "::1"}

// Var is one environment variable scrim run sets for the agent.
type Var struct {
	Name string `json:"name"`
	// Value is the value, or for a secret variable what is shown instead:
	// empty for the bare session token, else the value with [TokenMarker]
	// where the token goes (and inherited parts that may hold secrets
	// elided).
	Value string `json:"value,omitempty"`
	// Secret marks a value that is never printed: it holds the session token.
	Secret bool `json:"secret,omitempty"`
	// Why is a short note for --print-env.
	Why string `json:"why"`

	// template is the value with TokenMarker for the token, when it is not
	// the bare token, or for a variable that is not secret but shown
	// differently (setDisplayed) the value itself. Never printed.
	template string
}

// Plan is everything scrim run changes for the agent process. It holds no
// secret: the session token is added when the agent starts.
type Plan struct {
	Preset string `json:"preset"`
	// Set lists the variables set, in a stable order.
	Set []Var `json:"set"`
	// Unset lists inherited variables removed.
	Unset []string `json:"unset,omitempty"`
	// Args is the agent's command line after the preset's additions.
	Args []string `json:"args"`
	// Files are written into the session directory before the agent
	// starts, keyed by slash-separated path relative to it.
	Files map[string][]byte `json:"-"`
	// Dirs are created in the session directory, mode 0700.
	Dirs []string `json:"-"`
	// Links are symbolic links created in the session directory, keyed by
	// slash-separated path relative to it, to the absolute target: the
	// credential helper names tool profiles run scrim as.
	Links map[string]string `json:"-"`
	// Mirror are symbolic links created in the session directory, keyed by
	// slash-separated path relative to it, to absolute paths outside it: an
	// agent's own files seen through a session home (the gemini preset).
	Mirror map[string]string `json:"-"`
	// Profiles are the tool profiles applied (docs/cli-tools.md).
	Profiles []string `json:"profiles,omitempty"`
	// Project names the secret values found in project files and
	// registered for redaction (`<file>:<line> <key>`, never a value).
	Project []string `json:"project,omitempty"`
	// Overlay lists the project files shown to the agent with placeholders
	// and, for each key, where its value is injected (names only).
	Overlay []OverlayFile `json:"overlay,omitempty"`
	// Environment lists the inherited variables the agent sees as
	// placeholders and, for each, where its value is injected (names only).
	Environment []EnvValue `json:"environment,omitempty"`
	// Protections says which protections the session has and which it does
	// not, one line each, printed before the agent starts.
	Protections []string `json:"protections,omitempty"`
	// Warnings are shown before the agent starts.
	Warnings []string `json:"warnings,omitempty"`
	// FSView is the session filesystem view (package fsview).
	FSView *fsview.Plan `json:"fs_view,omitempty"`
	// Network is the agent's network (run.network).
	Network *NetworkPlan `json:"network,omitempty"`
	// HideHostPorts are ports on the host's loopback the session network
	// never reaches, even with a grant: the agent's own background service
	// outside the session (the opencode preset).
	HideHostPorts []uint16 `json:"hide_host_ports,omitempty"`
}

// Input is what a plan is built from.
type Input struct {
	// Command is the agent and its arguments.
	Command []string
	// Preset is the agent preset; nil picks one from Command.
	Preset *Preset
	// Environ is the environment scrim run inherited.
	Environ []string
	// Endpoints are where scrim listens.
	Endpoints Endpoints
	// SessionDir is the per-session directory for generated files.
	SessionDir string
	// SessionID is the minted session's public ID; empty without a session.
	SessionID string
	// Token says a session token will be passed.
	Token bool
	// MCP registers `scrim mcp` with agents whose preset supports it.
	MCP bool
	// ScrimPath is the scrim executable the agent starts for MCP.
	ScrimPath string
	// Brokered names the brokered MCP servers (mcp.servers) registered
	// with MCP, each as `scrim mcp bridge <name>`.
	Brokered []string
	// Placeholders are the declared catalog placeholders to export.
	Placeholders []string
	// Reserved reports names that must not be exported as placeholders
	// (scrim's own settings). Optional.
	Reserved func(name string) bool
	// Profiles is what the session's tool profiles set, rendered under
	// SessionDir/profiles. Optional.
	Profiles *profiles.Rendered
	// SystemRoots is the PEM of the trust store the session bundle starts
	// from. NodeExtra is the PEM of an inherited NODE_EXTRA_CA_CERTS file.
	SystemRoots, NodeExtra []byte
	// SSHAgent points SSH_AUTH_SOCK at scrim's ssh-agent in the session
	// directory (run.ssh-agent).
	SSHAgent bool
	// CredentialEnv maps each variable a provider credential scrim holds is
	// read from (an env: reference of proxy.credentials.<kind>) to that kind.
	// The agent gets the kind's placeholder in it, so a launcher that copies
	// the key from that variable copies the placeholder; without a session
	// token, or when the daemon does not hold the kind, it is removed.
	CredentialEnv map[string]string
}

type builder struct {
	in    Input
	plan  *Plan
	env   map[string]string
	set   map[string]int
	unset map[string]bool
}

func (b *builder) setVar(name, value, why string) {
	if i, ok := b.set[name]; ok {
		b.plan.Set[i] = Var{Name: name, Value: value, Why: why}
		return
	}
	b.set[name] = len(b.plan.Set)
	b.plan.Set = append(b.plan.Set, Var{Name: name, Value: value, Why: why})
	delete(b.unset, name)
}

func (b *builder) setSecret(name, why string) {
	b.set[name] = len(b.plan.Set)
	b.plan.Set = append(b.plan.Set, Var{Name: name, Secret: true, Why: why})
}

// setDisplayed sets name to value but shows display instead (--print-env),
// for a value that embeds inherited content which may hold the user's own
// secrets.
func (b *builder) setDisplayed(name, value, display, why string) {
	b.setVar(name, display, why)
	b.plan.Set[b.set[name]].template = value
}

// setWithToken sets name to template, with TokenMarker replaced by the
// session token when the agent starts; display is what --print-env shows.
func (b *builder) setWithToken(name, template, display, why string) {
	v := Var{Name: name, Value: display, Secret: true, Why: why, template: template}
	if i, ok := b.set[name]; ok {
		b.plan.Set[i] = v
		return
	}
	b.set[name] = len(b.plan.Set)
	b.plan.Set = append(b.plan.Set, v)
	delete(b.unset, name)
}

// identified reports whether the agent gets a session token to identify
// itself with on scrim's listeners.
func (b *builder) identified() bool { return b.in.Token && b.in.SessionID != "" }

// sessionProxyURL is the forward proxy URL with the session as proxy
// credentials (`Proxy-Authorization: Basic <session-id>:<token>`), so policy
// and grants apply to this agent on the forward proxy and the tool proxy.
func (b *builder) sessionProxyURL() (string, bool) {
	u, err := url.Parse(b.in.Endpoints.ForwardProxy)
	if err != nil || u.Scheme != "http" || u.Host == "" || !b.identified() {
		return "", false
	}
	return u.Scheme + "://" + b.in.SessionID + ":" + TokenMarker + "@" + u.Host, true
}

func (b *builder) unsetVar(name string) {
	if _, ok := b.env[name]; ok {
		if _, set := b.set[name]; !set {
			b.unset[name] = true
		}
	}
}

func (b *builder) warn(format string, a ...any) {
	b.plan.Warnings = append(b.plan.Warnings, fmt.Sprintf(format, a...))
}

func (b *builder) file(name string) string { return filepath.Join(b.in.SessionDir, name) }

// Build computes the plan for in. It fails when the endpoints cannot serve
// the agent safely or the preset refuses the inherited environment.
func Build(in Input) (*Plan, error) {
	if len(in.Command) == 0 {
		return nil, errors.New("no agent command")
	}
	ep := in.Endpoints
	if ep.LLMBaseURL == "" {
		return nil, errors.New("scrim has no LLM base URL listener")
	}
	if ep.ForwardProxy != "" && len(ep.CACertPEM) == 0 {
		return nil, errors.New("scrim's forward proxy has no CA certificate to trust")
	}
	if in.SessionDir == "" {
		return nil, errors.New("no session directory")
	}
	p := in.Preset
	if p == nil {
		p = PresetFor(in.Command[0])
	}
	b := &builder{in: in, plan: &Plan{Preset: p.Name, Args: slices.Clone(in.Command), Files: map[string][]byte{}},
		env: envMap(in.Environ), set: map[string]int{}, unset: map[string]bool{}}
	if p.Check != nil {
		if err := p.Check(b.env); err != nil {
			return nil, fmt.Errorf("%s: %w", p.Name, err)
		}
	}

	base := strings.TrimRight(ep.LLMBaseURL, "/")
	b.override("ANTHROPIC_BASE_URL", base+ep.route(ProviderAnthropic), "Anthropic API through scrim's LLM proxy")
	b.override("OPENAI_BASE_URL", base+ep.route(ProviderOpenAI)+"/v1", "OpenAI API through scrim's LLM proxy")
	b.override("GOOGLE_GEMINI_BASE_URL", base+ep.route(ProviderGemini), "Gemini API through scrim's LLM proxy")
	// Other names SDKs and frameworks read their base URLs from, ahead of
	// the ones above: an inherited value would send them around scrim.
	for _, a := range baseURLAliases {
		b.override(a.name, base+ep.route(a.provider)+a.suffix, a.why)
	}
	// LiteLLM builds its Gemini URL from GEMINI_API_BASE differently from
	// one version to the next ({base}/models/{model}:{method}, or only
	// {base}:{method} in the version Aider's release pins), so no value of
	// scrim's works for all of them. Without it LiteLLM calls Google's host,
	// which the forward proxy hands to the LLM proxy.
	if old := b.env["GEMINI_API_BASE"]; old != "" {
		b.unsetVar("GEMINI_API_BASE")
		b.warn("GEMINI_API_BASE from your environment is removed for this session: LiteLLM's Gemini requests go to Google's host, through scrim's forward proxy (docs/frameworks.md#litellm-and-aider)")
	}

	if ep.APISocket != "" {
		b.setVar(localapi.EnvSocket, ep.APISocket, "local agent API for scrim mcp and scrim secret")
	}
	if in.Token {
		b.setSecret(localapi.EnvToken, "session token, bound to this process tree")
	} else {
		b.unsetVar(localapi.EnvToken)
	}
	if in.SessionID != "" {
		b.setVar(EnvSessionID, in.SessionID, "session ID (public)")
	}

	b.proxy()
	b.credentials()

	if p.Apply != nil {
		if err := p.Apply(b); err != nil {
			return nil, fmt.Errorf("%s: %w", p.Name, err)
		}
	}
	b.placeholders()
	b.profiles()
	b.sshAgent()

	for n := range b.unset {
		b.plan.Unset = append(b.plan.Unset, n)
	}
	sort.Strings(b.plan.Unset)
	return b.plan, nil
}

// override sets name, warning when the inherited environment pointed it
// somewhere else (often a local proxy that should be chained instead).
func (b *builder) override(name, value, why string) {
	if old, ok := b.env[name]; ok && old != "" && old != value {
		b.warn("%s from your environment is replaced for this session; to keep a local proxy such as caveman in the path, chain it behind scrim (docs/run.md#chained-proxies)", name)
	}
	b.setVar(name, value, why)
}

// chainInherited checks the proxy the user's environment names against the
// upstream proxy of the scrim serving the session. The agent's proxy
// variables point at scrim's forward proxy either way; the inherited proxy
// is where scrim's own outbound connections go (specs/interception
// "Wrapper chains an inherited proxy"). A scrim that `scrim run` starts
// takes it from this environment; a running one may have been started
// without it, and then the session's traffic would leave without the proxy
// the user expects, so that is said before the agent starts. Credentials in
// the inherited URL are never shown.
func (b *builder) chainInherited() {
	ep := b.in.Endpoints
	name, raw := "", ""
	for _, v := range proxyVars {
		if old := b.env[v]; old != "" && old != ep.ForwardProxy {
			name, raw = v, old
			break
		}
	}
	if raw == "" {
		return
	}
	want := proxyName(raw)
	switch ep.UpstreamProxy {
	case want:
	case "":
		b.warn("%s from your environment (%s) is replaced for the agent by scrim's forward proxy; the running scrim does not report its upstream proxy, so it may connect to providers and tools without it", name, want)
	case "direct":
		b.warn("%s from your environment (%s) is not used: the running scrim connects directly. Set network.upstream-proxy.url in scrim's configuration, or start scrim with that variable set (docs/configuration.md#upstream-proxy)", name, want)
	default:
		b.warn("%s from your environment (%s) is replaced for the agent by scrim's forward proxy; scrim's own connections go through %s, its configured upstream proxy", name, want, ep.UpstreamProxy)
	}
}

// proxyName normalises a proxy variable the way scrim reads it (an http or
// https URL, host:port meaning http, the scheme's port when none is given)
// and drops any user info, so it compares with a daemon's upstream proxy
// and can be shown.
func proxyName(raw string) string {
	v := strings.TrimSpace(raw)
	if !strings.Contains(v, "://") {
		v = "http://" + v
	}
	u, err := url.Parse(v)
	if err != nil || u.Hostname() == "" {
		return "an unparsable value"
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return (&url.URL{Scheme: u.Scheme, Host: net.JoinHostPort(u.Hostname(), port)}).String()
}

func (b *builder) proxy() {
	ep := b.in.Endpoints
	noProxy := slices.Clone(loopback)
	for _, h := range ep.Bypass {
		noProxy = appendHost(noProxy, h)
	}
	if ep.ForwardProxy == "" {
		// No forward proxy: keep the user's proxy settings for tool
		// traffic, but never send the loopback LLM base URL through them.
		for _, v := range noProxyVars {
			if old := b.env[v]; old != "" {
				for _, h := range strings.Split(old, ",") {
					if h = strings.TrimSpace(h); h != "" {
						noProxy = appendHost(noProxy, h)
					}
				}
			}
		}
		for _, v := range noProxyVars {
			b.setVar(v, strings.Join(noProxy, ","), "loopback (LLM base URL) is reached directly")
		}
		return
	}
	b.chainInherited()
	if tmpl, ok := b.sessionProxyURL(); ok {
		for _, v := range proxyVars {
			b.setWithToken(v, tmpl, tmpl, "tool traffic through scrim's forward proxy, identified by the session")
		}
		// git asks libcurl for any proxy authentication method, so it sends
		// the session credentials only after a 407 challenge, which scrim's
		// forward proxy never sends: its tunnels would be unidentified and
		// injection refused. Basic sends them with the CONNECT.
		b.setVar("GIT_HTTP_PROXY_AUTHMETHOD", "basic", "git sends the session's proxy credentials with every CONNECT")
	} else {
		for _, v := range proxyVars {
			b.setVar(v, ep.ForwardProxy, "tool traffic through scrim's forward proxy")
		}
	}
	for _, v := range removedProxyVars {
		b.unsetVar(v)
	}
	for _, v := range noProxyVars {
		if old := b.env[v]; old != "" && old != strings.Join(noProxy, ",") {
			b.warn("%s from your environment is replaced for the agent: only loopback and chained local upstreams skip scrim's forward proxy. "+
				"scrim applies its own no-proxy list to its outbound connections (network.upstream-proxy.no-proxy, plus your NO_PROXY when scrim took its upstream proxy from your environment)", v)
			break
		}
	}
	for _, v := range noProxyVars {
		b.setVar(v, strings.Join(noProxy, ","), "only loopback and chained local upstreams skip the proxy")
	}

	ca := slices.Clone(ep.CACertPEM)
	if len(b.in.NodeExtra) > 0 {
		ca = appendPEM(ca, b.in.NodeExtra)
	}
	b.plan.Files[FileCA] = ca
	bundle := appendPEM(slices.Clone(b.in.SystemRoots), ep.CACertPEM)
	b.plan.Files[FileBundle] = bundle
	if len(b.in.SystemRoots) == 0 {
		b.warn("no system trust store found; the session bundle holds only scrim's CA, so hosts excluded from the proxy fail TLS")
	}
	b.setVar("NODE_EXTRA_CA_CERTS", b.file(FileCA), "Node.js adds scrim's CA to its roots")
	for _, v := range bundleVars {
		b.setVar(v, b.file(FileBundle), "system roots plus scrim's CA")
	}
}

// sshAgent points ssh at scrim's agent: its keys come from scrim's stores
// and, through the launcher, from the user's own agent and the key files the
// view hides. An inherited agent is replaced, so every signature with the
// user's keys goes through scrim's policy and audit log.
func (b *builder) sshAgent() {
	if !b.in.SSHAgent || !b.identified() {
		return
	}
	if runtime.GOOS == "windows" {
		// Windows' OpenSSH reaches an agent through a named pipe, not a
		// Unix socket; pointing it at one would break ssh in the session.
		b.warn("scrim's ssh-agent is not available on Windows: SSH_AUTH_SOCK is left as it is (docs/limitations.md, Platforms)")
		return
	}
	sock := b.file(FileSSHAgent)
	if old := b.env["SSH_AUTH_SOCK"]; old != "" && old != sock {
		b.warn("SSH_AUTH_SOCK from your environment is replaced: ssh in the session signs through scrim's ssh-agent, with scrim's keys and your own, each signature decided and audited by scrim (docs/ssh-agent.md)")
	}
	b.setVar("SSH_AUTH_SOCK", sock, "ssh and git over ssh sign through scrim's ssh-agent; no key enters the session")
	b.unsetVar("SSH_AGENT_PID")
}

// credentialMarker stands for the placeholder of a provider credential kind
// in a variable's template; Environ derives it from the session token.
func credentialMarker(kind string) string { return "<credential-placeholder:" + kind + ">" }

// credentials gives the agent a placeholder for every provider credential
// scrim holds (proxy.credentials.<kind>), in the variables the provider's
// clients read its key from, and removes the inherited variables that would
// be sent instead. The placeholder is derived from the session token, so it
// is set when the agent starts and never printed. The real key is in none of
// them: the LLM proxy puts it in place of the placeholder on the way out.
// A variable the real key is read from (CredentialEnv) gets the placeholder
// too, or is removed.
func (b *builder) credentials() {
	held := map[string]bool{}
	defer func() {
		for _, v := range slices.Sorted(maps.Keys(b.in.CredentialEnv)) {
			kind := b.in.CredentialEnv[v]
			if _, inherited := b.env[v]; inherited && held[kind] {
				b.setWithToken(v, credentialMarker(kind), "<"+kind+" placeholder>",
					"holds the "+kind+" credential's placeholder: scrim reads the real one from this variable")
			} else {
				b.unsetVar(v)
			}
		}
	}()
	if !b.in.Token {
		return
	}
	for _, name := range b.in.Endpoints.Credentials {
		k, ok := providercred.Lookup(name)
		if !ok {
			// A kind of a newer scrim: its agents keep their own key.
			continue
		}
		held[name] = true
		for _, v := range k.Clear {
			b.unsetVar(v)
		}
		for _, v := range k.Env {
			b.setWithToken(v, credentialMarker(name), "<"+name+" placeholder>",
				"placeholder for the "+name+" credential scrim holds; its LLM proxy sends the real one to the provider")
		}
	}
}

func (b *builder) placeholders() {
	for _, ph := range b.in.Placeholders {
		if _, taken := b.set[ph]; taken || (b.in.Reserved != nil && b.in.Reserved(ph)) {
			b.warn("declared placeholder %s is not exported: the name is used by scrim itself", ph)
			continue
		}
		if old, ok := b.env[ph]; ok && old != ph {
			b.warn("%s from your environment is replaced by its declared placeholder", ph)
		}
		b.setVar(ph, ph, "declared placeholder, swapped for the value toward its bound hosts")
	}
}

// profiles applies the rendered tool profiles: their variables (never over
// one scrim run sets itself), the inherited variables they remove and their
// generated files.
func (b *builder) profiles() {
	r := b.in.Profiles
	if r == nil {
		return
	}
	b.plan.Profiles = slices.Clone(r.Profiles)
	b.plan.Warnings = append(b.plan.Warnings, r.Warnings...)
	for _, e := range r.Env {
		if _, taken := b.set[e.Name]; taken {
			b.warn("tool profile %s does not set %s: scrim run sets it itself", e.Profile, e.Name)
			continue
		}
		b.setVar(e.Name, e.Value, "tool profile "+e.Profile)
	}
	for name := range b.env {
		if _, set := b.set[name]; !set && profiles.Unsets(r.Unset, name) {
			b.unsetVar(name)
		}
	}
	for _, f := range r.Files {
		b.plan.Files[ProfilesDir+"/"+f.Path] = f.Data
	}
	for _, d := range r.Dirs {
		b.plan.Dirs = append(b.plan.Dirs, ProfilesDir+"/"+d)
	}
	if len(r.Bin) > 0 && b.in.ScrimPath != "" {
		if b.plan.Links == nil {
			b.plan.Links = map[string]string{}
		}
		for _, name := range r.Bin {
			b.plan.Links[BinDir+"/"+name] = b.in.ScrimPath
		}
		path := b.file(BinDir)
		if old := envGet(b.env, "PATH"); old != "" {
			path += string(filepath.ListSeparator) + old
		}
		b.setVar("PATH", path, "credential helpers of the tool profiles ("+strings.Join(r.Bin, ", ")+") first")
	}
}

func appendHost(list []string, h string) []string {
	if !slices.Contains(list, h) {
		list = append(list, h)
	}
	return list
}

func appendPEM(dst, src []byte) []byte {
	if len(dst) > 0 && dst[len(dst)-1] != '\n' {
		dst = append(dst, '\n')
	}
	return append(dst, src...)
}

// envGet reads k from an environment map; on Windows, where variable names
// are case-insensitive (the system sets Path), in any case.
func envGet(m map[string]string, k string) string {
	if v, ok := m[k]; ok || runtime.GOOS != "windows" {
		return v
	}
	for n, v := range m {
		if strings.EqualFold(n, k) {
			return v
		}
	}
	return ""
}

func envMap(environ []string) map[string]string {
	m := make(map[string]string, len(environ))
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
			m[k] = v
		}
	}
	return m
}

// Environ returns the agent's environment: inherited minus what the plan
// unsets or overrides, plus what it sets. token is the session token; it is
// required when the plan sets one. The returned slice holds the token, so
// it must go straight to the process start.
func (p *Plan) Environ(inherited []string, token secret.Value) ([]string, error) {
	drop := map[string]bool{}
	for _, n := range p.Unset {
		drop[n] = true
	}
	for _, v := range p.Set {
		drop[v.Name] = true
	}
	out := make([]string, 0, len(inherited)+len(p.Set))
	for _, kv := range inherited {
		k, _, _ := strings.Cut(kv, "=")
		if !drop[k] {
			out = append(out, kv)
		}
	}
	for _, v := range p.Set {
		if !v.Secret {
			val := v.Value
			if v.template != "" {
				val = v.template
			}
			out = append(out, v.Name+"="+val)
			continue
		}
		if token.IsZero() {
			return nil, fmt.Errorf("%s: no session token", v.Name)
		}
		// The process start needs the token as a string; this is the only
		// conversion, and it goes straight into the child's environment.
		_ = token.Expose(func(t []byte) error {
			if v.template == "" {
				out = append(out, v.Name+"="+string(t))
			} else {
				out = append(out, v.Name+"="+expandToken(v.template, t))
			}
			return nil
		})
	}
	return out, nil
}

// expandToken puts the session token, and the credential placeholders
// derived from it, in place of their markers in template.
func expandToken(template string, token []byte) string {
	out := strings.ReplaceAll(template, TokenMarker, string(token))
	for _, k := range providercred.Kinds {
		if m := credentialMarker(k.Name); strings.Contains(out, m) {
			out = strings.ReplaceAll(out, m, k.Placeholder(token))
		}
	}
	return out
}
