// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/heliopsy/scrim/internal/localapi"
)

// Kilo Code's CLI (Kilo-Org/kilocode, `kilo`) is a fork of OpenCode with
// the same configuration schema under its own names: KILO_CONFIG_CONTENT is
// its inline configuration, merged over the global files in ~/.config/kilo,
// the file KILO_CONFIG names and the project's (packages/opencode/src/config/
// config.ts), and trusted, so {env:...} is substituted in it. It does not
// read OPENCODE_CONFIG_CONTENT.
const (
	// EnvKiloConfig is Kilo's inline configuration.
	EnvKiloConfig = "KILO_CONFIG_CONTENT"
	// EnvKiloNoDaemon makes `kilo` and `kilo run` serve the session from an
	// embedded server instead of attaching to a Kilo daemon (`kilo daemon`)
	// that another environment started, which would send the requests with
	// that environment's configuration.
	EnvKiloNoDaemon = "KILO_NO_DAEMON"
)

// configFamily is an agent that takes OpenCode's configuration schema.
type configFamily struct {
	// agent names it in messages; anchor is its section in docs/run.md.
	agent, anchor string
	// content is its inline configuration variable, file the variable that
	// names one more configuration file.
	content, file string
	// dir is its directory under XDG_CONFIG_HOME, files the global
	// configuration files there, in the order it merges them.
	dir   string
	files []string
}

var kiloFamily = configFamily{
	agent: "Kilo", anchor: "docs/run.md#kilo-code-kilo",
	content: EnvKiloConfig, file: "KILO_CONFIG",
	dir: "kilo", files: []string{"config.json", "kilo.json", "kilo.jsonc", "opencode.json", "opencode.jsonc"},
}

// KiloPreset is Kilo Code's CLI. Its default provider, the Kilo Gateway
// (provider id kilo), is not served, so enabled_providers leaves it out.
var KiloPreset = &Preset{
	Name:     "kilo",
	Commands: []string{"kilo", "kilocode"},
	Apply: func(b *builder) error {
		b.setVar(EnvKiloNoDaemon, "1", "Kilo serves the session itself instead of attaching to a Kilo daemon started with another environment")
		return applyConfigFamily(b, kiloFamily)
	},
}

// applyConfigFamily sets the inline configuration of an agent that takes
// OpenCode's schema: scrim's base URLs and the session header for the
// providers scrim serves, only those providers enabled (narrowed by the
// user's own list), and scrim mcp.
func applyConfigFamily(b *builder, f configFamily) error {
	var served []string
	for _, p := range openCodeProviders {
		served = append(served, p.id)
	}
	var compatible []string
	for _, name := range b.in.Endpoints.compatible() {
		if slices.Contains(served, name) {
			b.warn("scrim's openai-compatible provider %q has the name of a %s provider scrim already serves; "+
				"%s keeps its own %s provider, rename the scrim provider to use it", name, f.agent, f.agent, name)
			continue
		}
		compatible = append(compatible, name)
	}
	served = append(served, compatible...)
	if err := familyModelServed(f, b.plan.Args[1:], served); err != nil {
		return err
	}
	base := strings.TrimRight(b.in.Endpoints.LLMBaseURL, "/")
	header := func(opts map[string]any) {
		if b.identified() {
			// {env:...} is substituted when the configuration loads: the
			// token is never written into it.
			opts["headers"] = map[string]any{SessionHeader: "{env:" + localapi.EnvToken + "}"}
		}
	}
	providers := map[string]any{}
	for _, p := range openCodeProviders {
		opts := map[string]any{"baseURL": base + b.in.Endpoints.route(p.route) + p.suffix}
		header(opts)
		if _, set := b.set[p.keyEnv]; set && slices.Contains(b.in.Endpoints.Credentials, p.key) {
			opts["apiKey"] = "{env:" + p.keyEnv + "}"
		}
		providers[p.id] = map[string]any{"options": opts}
	}
	for _, name := range compatible {
		opts := map[string]any{"baseURL": base + b.in.Endpoints.route(RouteOpenAICompatible+name) + "/v1"}
		header(opts)
		providers[name] = map[string]any{"options": opts}
	}
	enabled := served
	if user, from, err := familyUserProviders(f, b.env); err != nil {
		return err
	} else if user != nil {
		enabled = nil
		for _, p := range served {
			if slices.Contains(user, p) {
				enabled = append(enabled, p)
			}
		}
		if len(enabled) == 0 {
			return fmt.Errorf("enabled_providers in %s allows none of the providers scrim serves for %s (%s); "+
				"add one of them to it to run %s under scrim (%s)", from, f.agent, strings.Join(served, ", "), f.agent, f.anchor)
		}
	}
	cfg := map[string]any{"enabled_providers": enabled, "provider": providers}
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
	why := f.agent + "'s " + strings.Join(enabled, ", ") + " providers through scrim's LLM proxy, other providers off"
	if b.identified() {
		why += ", the session header on each request"
	}
	if b.in.MCP {
		why += ", scrim mcp registered"
	}
	old, ok := b.env[f.content]
	if !ok || strings.TrimSpace(old) == "" {
		b.setVar(f.content, string(ours), why)
		return nil
	}
	var inherited map[string]any
	if err := json.Unmarshal([]byte(old), &inherited); err != nil || inherited == nil {
		return fmt.Errorf("%s from your environment is not a JSON object, so scrim's provider settings cannot be merged into it; "+
			"move it to a file and name it with %s", f.content, f.file)
	}
	merged, err := json.Marshal(mergeJSON(inherited, cfg))
	if err != nil {
		return err
	}
	b.setDisplayed(f.content, string(merged), "<inherited "+f.content+"> merged with "+string(ours),
		why+"; the inherited configuration is kept beneath")
	return nil
}

// familyUserProviders returns the enabled_providers list the user set, and
// where: the last of the global files, the file f.file names and an
// inherited inline configuration that sets one. Project files are not read.
func familyUserProviders(f configFamily, env map[string]string) ([]string, string, error) {
	var files []string
	dir := envGet(env, "XDG_CONFIG_HOME")
	if dir == "" {
		if h := envGet(env, "HOME"); h != "" {
			dir = filepath.Join(h, ".config")
		}
	}
	if dir != "" {
		for _, n := range f.files {
			files = append(files, filepath.Join(dir, f.dir, n))
		}
	}
	if p := env[f.file]; p != "" {
		files = append(files, p)
	}
	var list []string
	from := ""
	for _, p := range files {
		b, err := os.ReadFile(p) // #nosec G304 -- the user's own agent configuration, read for its provider list
		if err != nil {
			continue
		}
		l, set, err := enabledProviders(b)
		if err != nil {
			return nil, "", fmt.Errorf("%s: cannot read its enabled_providers to keep them: %w", p, err)
		}
		if set {
			list, from = l, p
		}
	}
	if c := env[f.content]; strings.TrimSpace(c) != "" {
		if l, set, err := enabledProviders([]byte(c)); err == nil && set {
			list, from = l, f.content
		}
	}
	return list, from, nil
}

// familyModelServed refuses a --model (-m) whose provider the agent would
// not send through scrim. The model is provider/model.
func familyModelServed(f configFamily, args, served []string) error {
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
			return fmt.Errorf("model %q: scrim does not serve %s's %s provider, and %s would reach it directly; "+
				"use a model of %s (%s)", model, f.agent, provider, f.agent, strings.Join(served, ", "), f.anchor)
		}
	}
	return nil
}
