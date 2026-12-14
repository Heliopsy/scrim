// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/providercred"
)

// EnvOpenCodeConfig is OpenCode's inline configuration. OpenCode merges it
// over its global, OPENCODE_CONFIG and project configuration files, so the
// base URLs it sets hold whatever the user's files say (only OpenCode's
// managed configuration in /etc/opencode ranks higher).
const EnvOpenCodeConfig = "OPENCODE_CONFIG_CONTENT"

// openCodeProviders are OpenCode's built-in providers scrim serves: its
// provider id, scrim's provider route, and the API version path its AI SDK
// package expects at the end of the base URL.
// key names the provider credential kind whose placeholder the provider
// sends as its API key, and the variable it is in.
var openCodeProviders = []struct{ id, route, suffix, key, keyEnv string }{
	{"anthropic", ProviderAnthropic, "/v1", providercred.AnthropicAPIKey, "ANTHROPIC_API_KEY"},
	{"openai", ProviderOpenAI, "/v1", providercred.OpenAIAPIKey, "OPENAI_API_KEY"},
	{"google", ProviderGemini, "/v1beta", providercred.GeminiAPIKey, "GOOGLE_GENERATIVE_AI_API_KEY"},
}

// OpenCodePreset is OpenCode (sst/opencode).
var OpenCodePreset = &Preset{
	Name:     "opencode",
	Commands: []string{"opencode"},
	Apply: func(b *builder) error {
		var served []string
		for _, p := range openCodeProviders {
			served = append(served, p.id)
		}
		// Each openai-compatible route is an OpenCode provider of the same
		// name. Only its base URL is set: the provider itself (npm package,
		// models) is the user's, in their OpenCode configuration.
		var compatible []string
		for _, name := range b.in.Endpoints.compatible() {
			if slices.Contains(served, name) {
				b.warn("scrim's openai-compatible provider %q has the name of an OpenCode provider scrim already serves; "+
					"OpenCode keeps its own %s provider, rename the scrim provider to use it", name, name)
				continue
			}
			compatible = append(compatible, name)
		}
		served = append(served, compatible...)
		if err := openCodeModelServed(b.plan.Args[1:], served); err != nil {
			return err
		}
		if err := openCodeOwnServer(b); err != nil {
			return err
		}
		base := strings.TrimRight(b.in.Endpoints.LLMBaseURL, "/")
		providers := map[string]any{}
		for _, p := range openCodeProviders {
			opts := map[string]any{"baseURL": base + b.in.Endpoints.route(p.route) + p.suffix}
			if b.identified() {
				// OpenCode substitutes {env:...} when it loads the
				// configuration, so the token is read from the environment
				// and never written into the configuration itself.
				opts["headers"] = map[string]any{SessionHeader: "{env:" + localapi.EnvToken + "}"}
			}
			if _, set := b.set[p.keyEnv]; set && slices.Contains(b.in.Endpoints.Credentials, p.key) {
				// scrim holds the key: the placeholder in the environment
				// wins over a key from `opencode auth login`.
				opts["apiKey"] = "{env:" + p.keyEnv + "}"
			}
			providers[p.id] = map[string]any{"options": opts}
		}
		for _, name := range compatible {
			// The AI SDK's OpenAI-compatible packages append the API path
			// (/chat/completions) to a base URL ending in /v1.
			opts := map[string]any{"baseURL": base + b.in.Endpoints.route(RouteOpenAICompatible+name) + "/v1"}
			if b.identified() {
				opts["headers"] = map[string]any{SessionHeader: "{env:" + localapi.EnvToken + "}"}
			}
			providers[name] = map[string]any{"options": opts}
		}
		// Only the providers scrim serves: any other would reach its own
		// endpoint, with requests scrim's LLM proxy never sees. A list the
		// user set is narrowed, never widened.
		enabled := served
		if user, from, err := openCodeUserProviders(b.env); err != nil {
			return err
		} else if user != nil {
			enabled = nil
			for _, p := range served {
				if slices.Contains(user, p) {
					enabled = append(enabled, p)
				}
			}
			if len(enabled) == 0 {
				return fmt.Errorf("enabled_providers in %s allows none of the providers scrim serves for OpenCode (%s); "+
					"add one of them to it to run OpenCode under scrim", from, strings.Join(served, ", "))
			}
		}
		cfg := map[string]any{
			"enabled_providers": enabled,
			"provider":          providers,
		}
		if b.in.MCP {
			env := map[string]any{}
			for _, name := range []string{localapi.EnvSocket, localapi.EnvToken, EnvSessionID} {
				if _, set := b.set[name]; set {
					env[name] = "{env:" + name + "}"
				}
			}
			servers := map[string]any{}
			for _, m := range b.mcpServers() {
				servers[m.name] = map[string]any{
					"type": "local", "command": append([]string{b.in.ScrimPath}, m.args...), "enabled": true, "environment": env,
				}
			}
			cfg["mcp"] = servers
		}
		ours, err := json.Marshal(cfg)
		if err != nil {
			return err
		}
		why := "OpenCode's " + strings.Join(enabled, ", ") + " providers through scrim's LLM proxy, other providers off"
		if b.identified() {
			why += ", the session header on each request"
		}
		if b.in.MCP {
			why += ", scrim mcp registered"
		}
		old, ok := b.env[EnvOpenCodeConfig]
		if !ok || strings.TrimSpace(old) == "" {
			b.setVar(EnvOpenCodeConfig, string(ours), why)
			return nil
		}
		// An inherited inline configuration is kept, with scrim's settings
		// merged over it. It may hold the user's own keys, so --print-env
		// does not show it.
		var inherited map[string]any
		if err := json.Unmarshal([]byte(old), &inherited); err != nil || inherited == nil {
			return fmt.Errorf("%s from your environment is not a JSON object, so scrim's provider settings cannot be merged into it; "+
				"move it to a file and name it with OPENCODE_CONFIG", EnvOpenCodeConfig)
		}
		merged, err := json.Marshal(mergeJSON(inherited, cfg))
		if err != nil {
			return err
		}
		b.setDisplayed(EnvOpenCodeConfig, string(merged), "<inherited "+EnvOpenCodeConfig+"> merged with "+string(ours),
			why+"; the inherited configuration is kept beneath")
		return nil
	},
}

// OpenCode 2 runs its sessions in a server. By default its commands attach
// to a background service of the user's (`opencode serve --service`), found
// through a registration file in $XDG_STATE_HOME/opencode and listening on
// the host's loopback, port 49374 unless configured. That service loads the
// configuration and sends the model requests with its own environment: if
// it was started outside the session, OPENCODE_CONFIG_CONTENT and the
// session never apply to them, and they reach the provider around scrim.
// --standalone runs a server for the command alone, as its child, inside
// the session. OpenCode 1 has no such service and ignores the flag.

// openCodeServerCommands take --standalone after their name in OpenCode 2.0
// and 2.1, which accept it on these commands only; 2.2 and later accept it
// anywhere. The value is the number of words that name the command. Other
// subcommands run no model (mcp, plugin, debug, service) or a server of
// their own (serve, web, acp) and are left alone; anything else is the
// default command, whose flag goes first.
var openCodeServerCommands = map[string]int{"run": 1, "mini": 1, "api": 1, "stats": 1, "models": 1, "auth": 2, "session": 2}

// openCodeSubcommands are OpenCode's other subcommands, 1 and 2.
var openCodeSubcommands = []string{
	"acp", "agent", "attach", "completion", "db", "debug", "export", "github", "import", "machine", "mcp", "pair",
	"plug", "plugin", "pr", "providers", "reload", "serve", "service", "uninstall", "update", "upgrade", "web",
}

// openCodeStandalone is the flag, with a value so that OpenCode 1, which
// does not know it, does not take the next argument as its value.
const openCodeStandalone = "--standalone=true"

// openCodeServicePort is OpenCode 2's default service port (0xc0de).
const openCodeServicePort = 0xc0de

// openCodeOwnServer runs OpenCode with a server of its own in the session,
// refuses a server outside it named on the command line, and keeps the
// ports of OpenCode's background service out of the session network, so an
// opencode the agent starts itself cannot attach to it either.
func openCodeOwnServer(b *builder) error {
	args := b.plan.Args[1:]
	standalone := false
	for _, a := range args {
		if a == "--" {
			break
		}
		v, isStandalone := strings.CutPrefix(a, "--standalone")
		switch {
		case a == "--server" || strings.HasPrefix(a, "--server="):
			return fmt.Errorf("--server connects OpenCode to a server outside the session, which sends the model requests around scrim; " +
				"leave it out: scrim run starts OpenCode with a server of its own in the session")
		case isStandalone && (v == "" || v == "=true" || v == "=1"):
			standalone = true
		case isStandalone && strings.HasPrefix(v, "="):
			return fmt.Errorf("%s would attach OpenCode to its background service outside the session, which sends the model requests around scrim; "+
				"leave it out: scrim run starts OpenCode with a server of its own in the session", a)
		}
	}
	if len(args) > 0 && args[0] == "attach" {
		return fmt.Errorf("opencode attach connects to a server outside the session, which sends the model requests around scrim; " +
			"run opencode without attach: scrim run starts it with a server of its own in the session")
	}
	b.plan.HideHostPorts = openCodeServicePorts(b.env)
	if standalone {
		return nil
	}
	// A launcher's arguments are its own: say what the session still does.
	if name := strings.TrimSuffix(strings.ToLower(filepath.Base(b.plan.Args[0])), ".exe"); name != "opencode" {
		b.warn("%s is not opencode, so scrim run cannot add --standalone for OpenCode 2: pass it to OpenCode yourself, or OpenCode attaches to its "+
			"background service when one runs outside the session and its model requests do not go through scrim "+
			"(the scrim network keeps the session from reaching the service; docs/run.md#opencode-2s-background-service)", b.plan.Args[0])
		return nil
	}
	// OpenCode 1 refuses an option it does not know on some commands
	// (run). A version that cannot be read gets the flag: a refusal shows,
	// a session around scrim would not.
	if major, err := openCodeMajor(b.plan.Args[0], b.in.Environ); err == nil && major < 2 {
		return nil
	}
	at := 1
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		n, server := openCodeServerCommands[args[0]]
		switch {
		case server && len(args) >= n && !strings.HasPrefix(args[n-1], "-"):
			at = 1 + n
		case server, slices.Contains(openCodeSubcommands, args[0]):
			return nil
		}
	}
	b.plan.Args = slices.Insert(b.plan.Args, at, openCodeStandalone)
	return nil
}

// openCodeMajor is the major version of the OpenCode that command runs,
// from its --version ("1.19.6", "opencode v2.5.1"). A variable so tests can
// pick.
var openCodeMajor = func(command string, environ []string) (int, error) {
	path, err := lookPath(command, environ)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--version") //nolint:gosec // the agent scrim run is about to start
	cmd.Env = environ
	out, err := cmd.Output()
	if err != nil {
		return 0, fmt.Errorf("%s --version: %w", command, err)
	}
	m := openCodeVersion.FindStringSubmatch(string(out))
	if m == nil {
		return 0, fmt.Errorf("%s --version: no version in %q", command, strings.TrimSpace(string(out)))
	}
	return strconv.Atoi(m[1])
}

var openCodeVersion = regexp.MustCompile(`(?m)^(?:opencode\s+)?v?(\d+)\.\d+\.\d+`)

// openCodeServicePorts are the loopback ports OpenCode's background service
// may listen on: the default one, the one a registration file in
// $XDG_STATE_HOME/opencode names (one file per release channel) and the one
// its service configuration in $XDG_CONFIG_HOME/opencode sets. Sorted.
func openCodeServicePorts(env map[string]string) []uint16 {
	ports := []uint16{openCodeServicePort}
	add := func(p int) {
		if p > 0 && p <= 0xffff && !slices.Contains(ports, uint16(p)) {
			ports = append(ports, uint16(p))
		}
	}
	dir := func(xdg, fallback string) string {
		if d := envGet(env, xdg); d != "" {
			return filepath.Join(d, "opencode")
		}
		if h := envGet(env, "HOME"); h != "" {
			return filepath.Join(h, fallback, "opencode")
		}
		return ""
	}
	if d := dir("XDG_STATE_HOME", filepath.Join(".local", "state")); d != "" {
		files, _ := filepath.Glob(filepath.Join(d, "service*.json"))
		for _, f := range files {
			var reg struct {
				URL string `json:"url"`
			}
			if b, err := os.ReadFile(f); err == nil && json.Unmarshal(b, &reg) == nil { //nolint:gosec // OpenCode's service registration, read for its port
				if u, err := url.Parse(reg.URL); err == nil && loopbackHost(u.Hostname()) {
					p, _ := strconv.Atoi(u.Port())
					add(p)
				}
			}
		}
	}
	if d := dir("XDG_CONFIG_HOME", ".config"); d != "" {
		files, _ := filepath.Glob(filepath.Join(d, "service*.json"))
		for _, f := range files {
			var cfg struct {
				Port int `json:"port"`
			}
			if b, err := os.ReadFile(f); err == nil && json.Unmarshal(b, &cfg) == nil { //nolint:gosec // OpenCode's service configuration, read for its port
				add(cfg.Port)
			}
		}
	}
	slices.Sort(ports)
	return ports
}

// openCodeUserProviders returns the enabled_providers list the user set,
// and where, or nil when none is set. It reads what OpenCode reads before
// OPENCODE_CONFIG_CONTENT that scrim run can see: the global configuration
// ($XDG_CONFIG_HOME/opencode/config.json, opencode.json, opencode.jsonc),
// the file OPENCODE_CONFIG names, then an inherited OPENCODE_CONFIG_CONTENT;
// the last one that sets the list wins, as in OpenCode. Project files are not
// read. A file that exists but cannot be parsed is an error: its list cannot
// be honoured.
func openCodeUserProviders(env map[string]string) ([]string, string, error) {
	var files []string
	dir := envGet(env, "XDG_CONFIG_HOME")
	if dir == "" {
		if h := envGet(env, "HOME"); h != "" {
			dir = filepath.Join(h, ".config")
		}
	}
	if dir != "" {
		for _, n := range []string{"config.json", "opencode.json", "opencode.jsonc"} {
			files = append(files, filepath.Join(dir, "opencode", n))
		}
	}
	if f := env["OPENCODE_CONFIG"]; f != "" {
		files = append(files, f)
	}
	var list []string
	from := ""
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- the user's own OpenCode configuration, read for its provider list
		if err != nil {
			continue
		}
		l, set, err := enabledProviders(b)
		if err != nil {
			return nil, "", fmt.Errorf("%s: cannot read its enabled_providers to keep them: %w", f, err)
		}
		if set {
			list, from = l, f
		}
	}
	if c := env[EnvOpenCodeConfig]; strings.TrimSpace(c) != "" {
		if l, set, err := enabledProviders([]byte(c)); err == nil && set {
			list, from = l, EnvOpenCodeConfig
		}
	}
	return list, from, nil
}

// enabledProviders reads enabled_providers from an OpenCode configuration
// (JSON with comments and trailing commas allowed).
func enabledProviders(b []byte) ([]string, bool, error) {
	var cfg struct {
		Enabled *[]string `json:"enabled_providers"`
	}
	if err := json.Unmarshal(stripJSONC(b), &cfg); err != nil {
		return nil, false, err
	}
	if cfg.Enabled == nil {
		return nil, false, nil
	}
	return *cfg.Enabled, true, nil
}

// stripJSONC removes // and /* */ comments outside strings and commas
// before a closing bracket, turning JSONC into JSON.
func stripJSONC(b []byte) []byte {
	out := make([]byte, 0, len(b))
	inStr := false
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch {
		case inStr:
			out = append(out, c)
			if c == '\\' && i+1 < len(b) {
				i++
				out = append(out, b[i])
			} else if c == '"' {
				inStr = false
			}
		case c == '"':
			inStr = true
			out = append(out, c)
		case c == '/' && i+1 < len(b) && b[i+1] == '/':
			for i < len(b) && b[i] != '\n' {
				i++
			}
			i--
		case c == '/' && i+1 < len(b) && b[i+1] == '*':
			end := bytes.Index(b[i+2:], []byte("*/"))
			if end < 0 {
				return out
			}
			i += end + 3
		default:
			out = append(out, c)
		}
	}
	return trailingComma.ReplaceAll(out, []byte("$1"))
}

// trailingComma matches a comma before a closing bracket. It runs after
// comments are gone; a string holding ",}" would be changed too, which is
// harmless for reading enabled_providers.
var trailingComma = regexp.MustCompile(`,(\s*[}\]])`)

// openCodeModelServed refuses a --model (-m) whose provider OpenCode would
// not send through scrim. The model is provider/model.
func openCodeModelServed(args, served []string) error {
	for i, a := range args {
		var model string
		switch {
		case a == "-m" || a == "--model":
			if i+1 < len(args) {
				model = args[i+1]
			}
		case strings.HasPrefix(a, "--model="):
			model = strings.TrimPrefix(a, "--model=")
		case strings.HasPrefix(a, "-m="):
			model = strings.TrimPrefix(a, "-m=")
		default:
			continue
		}
		provider, _, ok := strings.Cut(model, "/")
		if ok && !slices.Contains(served, provider) {
			return fmt.Errorf("model %q: scrim does not serve OpenCode's %s provider, and OpenCode would reach it directly; "+
				"use a model of %s, or for a self-hosted OpenAI-compatible server configure providers.%s with kind openai-compatible "+
				"(docs/run.md#opencode-opencode)", model, provider, strings.Join(served, ", "), provider)
		}
	}
	return nil
}

// mergeJSON merges src over dst the way OpenCode merges configuration
// files: objects key by key, anything else replaced.
func mergeJSON(dst, src map[string]any) map[string]any {
	for k, v := range src {
		if sv, ok := v.(map[string]any); ok {
			if dv, ok := dst[k].(map[string]any); ok {
				dst[k] = mergeJSON(dv, sv)
				continue
			}
		}
		dst[k] = v
	}
	return dst
}
