// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// AiderPreset is Aider (Aider-AI/aider). It calls providers through
// LiteLLM, which reads the base URLs every session sets. Aider loads .env
// files (~/.aider/oauth-keys.env, then .env in the home directory, the git
// root, the working directory and --env-file) over its own environment
// (aider/main.py, load_dotenv with override=True), so a project's .env could
// move them; --set-env is applied after those files and pins them. URLs only:
// the session token never goes on the command line.
var AiderPreset = &Preset{
	Name:     "aider",
	Commands: []string{"aider"},
	Apply: func(b *builder) error {
		var args []string
		for _, n := range []string{"ANTHROPIC_BASE_URL", "ANTHROPIC_API_BASE", "OPENAI_BASE_URL", "OPENAI_API_BASE"} {
			if v := b.valueOf(n); v != "" {
				args = append(args, "--set-env", n+"="+v)
			}
		}
		// --openai-api-base sets OPENAI_API_BASE after --set-env. LiteLLM
		// reads OPENAI_BASE_URL first, which stays scrim's, but say so.
		if slices.ContainsFunc(b.plan.Args[1:], func(a string) bool {
			return a == "--openai-api-base" || strings.HasPrefix(a, "--openai-api-base=")
		}) {
			b.warn("the command passes --openai-api-base: Aider sets OPENAI_API_BASE from it, but LiteLLM sends OpenAI requests to OPENAI_BASE_URL, scrim's, first")
		}
		b.insertArgs(args...)
		return nil
	},
}

// ZedPreset is the Zed editor. Zed reads its model URLs only from its
// settings (language_models.<provider>.api_url), never from the environment,
// and the zed command hands the window to a Zed already running, with that
// instance's environment. scrim run cannot route it without changing the
// user's settings, so it says so; docs/run.md#zed-zed has the settings to use.
var ZedPreset = &Preset{
	Name:     "zed",
	Commands: []string{"zed", "zeditor"},
	Apply: func(b *builder) error {
		b.warn("Zed takes its model URLs only from its settings (language_models.<provider>.api_url), not from the environment, " +
			"and a Zed already running opens this window with its own environment: its model requests do not go to scrim's LLM proxy " +
			"unless your settings point them there (docs/run.md#zed-zed)")
		return nil
	},
}

// GoosePreset is Goose (aaif-goose/goose). Goose reads a setting from the
// environment before its config.yaml (crates/goose/src/config/base.rs,
// get_param), and its providers take the host to call from ANTHROPIC_HOST,
// OPENAI_HOST and GOOGLE_HOST, joining their API paths (v1/messages,
// v1/chat/completions or v1/responses, v1beta/models/...) to it. Goose
// starts stdio extensions with its own environment, so scrim mcp gets the
// session variables without them being on the command line.
var GoosePreset = &Preset{
	Name:     "goose",
	Commands: []string{"goose"},
	Apply: func(b *builder) error {
		base := strings.TrimRight(b.in.Endpoints.LLMBaseURL, "/")
		ep := b.in.Endpoints
		b.override("ANTHROPIC_HOST", base+ep.route(ProviderAnthropic), "Goose's anthropic provider through scrim's LLM proxy")
		b.override("OPENAI_HOST", base+ep.route(ProviderOpenAI), "Goose's openai provider through scrim's LLM proxy (it appends v1/...)")
		b.override("GOOGLE_HOST", base+ep.route(ProviderGemini), "Goose's google provider through scrim's LLM proxy")
		_, inherited := b.env["OPENAI_API_KEY"]
		_, placeholder := b.set["OPENAI_API_KEY"]
		if b.identified() && (inherited || placeholder) {
			// Goose reads OPENAI_CUSTOM_HEADERS (name=value, comma
			// separated) from the environment only together with
			// OPENAI_API_KEY; without it both come from its keyring.
			var keep []string
			for _, h := range strings.Split(b.env["OPENAI_CUSTOM_HEADERS"], ",") {
				name, _, _ := strings.Cut(h, "=")
				if strings.TrimSpace(h) != "" && !strings.EqualFold(strings.TrimSpace(name), SessionHeader) {
					keep = append(keep, h)
				}
			}
			hdr := SessionHeader + "=" + TokenMarker
			display := hdr
			if len(keep) > 0 {
				display = "<inherited headers>," + hdr
			}
			b.setWithToken("OPENAI_CUSTOM_HEADERS", strings.Join(append(keep, hdr), ","), display,
				"identifies Goose's openai requests to scrim's LLM proxy (stripped before the provider)")
		}
		if p := gooseProvider(b.env, b.plan.Args[1:]); p != "" && !slices.Contains([]string{"anthropic", "openai", "google"}, p) {
			b.warn("Goose is set to provider %q: its model requests do not go to scrim's LLM proxy, and reach scrim only through the forward proxy "+
				"if Goose sends them there; use the anthropic, openai or google provider (docs/run.md#goose-goose)", p)
		}
		if !b.in.MCP || len(b.plan.Args) < 2 {
			return nil
		}
		// --with-extension belongs to `goose session` and `goose run`;
		// `goose session <subcommand>` (list, export, ...) takes none.
		sub := b.plan.Args[1]
		if sub != "run" && (sub != "session" || len(b.plan.Args) > 2 && !strings.HasPrefix(b.plan.Args[2], "-")) {
			return nil
		}
		if strings.ContainsAny(b.in.ScrimPath, " \t\"'\\") {
			b.warn("scrim mcp is not registered with Goose: the path of scrim (%s) holds a space or quote, which --with-extension splits", b.in.ScrimPath)
			return nil
		}
		var args []string
		for _, m := range b.mcpServers() {
			args = append(args, "--with-extension", m.name+":"+strings.Join(append([]string{b.in.ScrimPath}, m.args...), " "))
		}
		b.plan.Args = slices.Insert(b.plan.Args, 2, args...)
		return nil
	},
}

// gooseProvider returns the provider Goose is set to use: --provider, then
// GOOSE_PROVIDER, then active_provider or GOOSE_PROVIDER at the top level
// of its config.yaml ($XDG_CONFIG_HOME/goose, default ~/.config/goose), or
// "" when none is set.
func gooseProvider(env map[string]string, args []string) string {
	for i, a := range args {
		switch {
		case a == "--provider" && i+1 < len(args):
			return args[i+1]
		case strings.HasPrefix(a, "--provider="):
			return strings.TrimPrefix(a, "--provider=")
		}
	}
	if p := strings.TrimSpace(env["GOOSE_PROVIDER"]); p != "" {
		return p
	}
	dir := envGet(env, "XDG_CONFIG_HOME")
	if dir == "" {
		h := envGet(env, "HOME")
		if h == "" {
			return ""
		}
		dir = filepath.Join(h, ".config")
	}
	data, err := os.ReadFile(filepath.Join(dir, "goose", "config.yaml")) // #nosec G304 -- the user's own Goose configuration, read for a warning
	if err != nil {
		return ""
	}
	found := map[string]string{}
	for line := range strings.SplitSeq(string(data), "\n") {
		if m := gooseProviderLine.FindStringSubmatch(line); m != nil {
			found[m[1]] = m[2]
		}
	}
	if p := found["active_provider"]; p != "" {
		return p
	}
	return found["GOOSE_PROVIDER"]
}

var gooseProviderLine = regexp.MustCompile(`^(active_provider|GOOSE_PROVIDER):\s*["']?([^"'\s#]+)`)

// crushEndpoints are the variables the provider catalog of Crush
// (charmbracelet/catwalk) takes each built-in provider's endpoint from, with
// the form its client expects: the Anthropic SDK appends v1/messages, the
// OpenAI client responses or chat/completions, the Gen AI SDK v1beta/....
var crushEndpoints = []struct{ name, provider, suffix, id string }{
	{"ANTHROPIC_API_ENDPOINT", ProviderAnthropic, "", "anthropic"},
	{"OPENAI_API_ENDPOINT", ProviderOpenAI, "/v1", "openai"},
	{"GEMINI_API_ENDPOINT", ProviderGemini, "", "gemini"},
}

// CrushPreset is Crush (charmbracelet/crush). Its built-in providers take
// their endpoints from the catalog's $ANTHROPIC_API_ENDPOINT,
// $OPENAI_API_ENDPOINT and $GEMINI_API_ENDPOINT, which Crush resolves when it
// builds the client; while it configures providers a CRUSH_<NAME> variable
// stands in for <NAME>, so both are set. CRUSH_CLIENT_SERVER=false keeps it
// from attaching to a shared Crush server started with another environment.
var CrushPreset = &Preset{
	Name:     "crush",
	Commands: []string{"crush"},
	Apply: func(b *builder) error {
		base := strings.TrimRight(b.in.Endpoints.LLMBaseURL, "/")
		ep := b.in.Endpoints
		for _, e := range crushEndpoints {
			v := base + ep.route(e.provider) + e.suffix
			b.override(e.name, v, "Crush's "+e.id+" provider through scrim's LLM proxy")
			b.override("CRUSH_"+e.name, v, "Crush reads it in place of "+e.name)
		}
		b.setVar("CRUSH_CLIENT_SERVER", "false", "Crush runs the session itself instead of attaching to a shared Crush server")
		for _, f := range crushConfigFiles(b.env) {
			for _, id := range crushBaseURLs(f) {
				b.warn("%s sets providers.%s.base_url, which Crush uses instead of scrim's endpoint: its %s requests do not go to scrim's LLM proxy (docs/run.md#crush-crush)", f, id, id)
			}
		}
		return nil
	},
}

// crushConfigFiles are Crush's global configuration files: crush.json in
// its configuration directory (CRUSH_GLOBAL_CONFIG, else
// $XDG_CONFIG_HOME/crush) and in its data directory (CRUSH_GLOBAL_DATA, else
// $XDG_DATA_HOME/crush). Project files are not read.
func crushConfigFiles(env map[string]string) []string {
	home := envGet(env, "HOME")
	dir := func(override, xdg, fallback string) string {
		if d := env[override]; d != "" {
			return d
		}
		if d := envGet(env, xdg); d != "" {
			return filepath.Join(d, "crush")
		}
		if home == "" {
			return ""
		}
		return filepath.Join(home, fallback, "crush")
	}
	var out []string
	for _, d := range []string{dir("CRUSH_GLOBAL_CONFIG", "XDG_CONFIG_HOME", ".config"), dir("CRUSH_GLOBAL_DATA", "XDG_DATA_HOME", filepath.Join(".local", "share"))} {
		if d != "" {
			out = append(out, filepath.Join(d, "crush.json"))
		}
	}
	return out
}

// crushBaseURLs returns the built-in providers whose base_url a Crush
// configuration file sets.
func crushBaseURLs(path string) []string {
	data, err := os.ReadFile(path) // #nosec G304 -- the user's own Crush configuration, read for a warning
	if err != nil {
		return nil
	}
	var cfg struct {
		Providers map[string]struct {
			BaseURL string `json:"base_url"`
		} `json:"providers"`
	}
	if json.Unmarshal(stripJSONC(data), &cfg) != nil {
		return nil
	}
	var out []string
	for _, e := range crushEndpoints {
		if strings.TrimSpace(cfg.Providers[e.id].BaseURL) != "" {
			out = append(out, e.id)
		}
	}
	return out
}
