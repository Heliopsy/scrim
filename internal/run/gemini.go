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
	"github.com/heliopsy/scrim/internal/providercred"
)

// Gemini CLI (google-gemini/gemini-cli) reads its user settings, credentials
// and transcripts from ~/.gemini, where ~ is GEMINI_CLI_HOME when set
// (packages/core/src/utils/paths.ts, homedir). It has no command-line option
// or variable for an MCP server, and its system settings files are skipped
// unless root owns them, so the preset gives it a session home of its own:
// a .gemini directory whose entries link to the real ones, except
// settings.json, which is the user's settings with scrim's merged over it.
const (
	// EnvGeminiHome is Gemini CLI's home directory override.
	EnvGeminiHome = "GEMINI_CLI_HOME"
	// GeminiHomeDir is the session home, relative to the session directory.
	GeminiHomeDir = "gemini"
	// geminiDir is Gemini CLI's directory in a home.
	geminiDir = ".gemini"
	// geminiSettings is its user settings file in geminiDir.
	geminiSettings = "settings.json"
	// geminiAPIKeyAuth is Gemini CLI's auth type for the Gemini API with an
	// API key (AuthType.USE_GEMINI), the only one scrim serves.
	geminiAPIKeyAuth = "gemini-api-key"
	// unservedPrefix starts a path on the LLM base URL that is never a route
	// (route names start with a letter), so scrim answers 404 and forwards
	// nothing.
	unservedPrefix = "/_scrim-unserved"
)

// geminiHomeLinks are the entries of the real home, besides .gemini, that
// Gemini CLI reads through its home directory: the global .env it loads
// API keys from and the shared agents directory.
var geminiHomeLinks = []string{".env", ".agents"}

// geminiAuthEnv are the variables that select a Gemini CLI auth type scrim
// does not serve (getAuthTypeFromEnv in packages/core/src/core/contentGenerator.ts).
var geminiAuthEnv = []struct{ name, what string }{
	{"GOOGLE_GENAI_USE_GCA", "Google account sign-in"},
	{"GOOGLE_GENAI_USE_VERTEXAI", "Vertex AI"},
	{"GEMINI_CLI_USE_COMPUTE_ADC", "Compute Engine credentials"},
	{"CLOUD_SHELL", "Cloud Shell credentials"},
}

// GeminiPreset is Gemini CLI.
var GeminiPreset = &Preset{
	Name:     "gemini",
	Commands: []string{"gemini"},
	Apply: func(b *builder) error {
		base := strings.TrimRight(b.in.Endpoints.LLMBaseURL, "/")
		// Google account sign-in and Compute credentials talk to Code Assist
		// (cloudcode-pa.googleapis.com) in a wrapped request shape scrim's LLM
		// proxy does not serve, and Vertex AI mode has its own base URL. Both
		// are pointed at a path scrim refuses, so a workspace setting or a
		// project .env that selects them fails at scrim instead of reaching
		// Google unredacted. Gemini CLI loads .env files without replacing
		// variables already set.
		b.setVar("CODE_ASSIST_ENDPOINT", base+unservedPrefix+"/code-assist",
			"Gemini CLI's Google account sign-in (Code Assist) is not served: its requests end at scrim, never at Google")
		b.setVar("GOOGLE_VERTEX_BASE_URL", base+unservedPrefix+"/vertex",
			"Gemini CLI's Vertex AI mode is not served: its requests end at scrim, never at Google")

		home := geminiRealHome(b.env)
		user, err := geminiUserSettings(home)
		if err != nil {
			return err
		}
		var chose []string
		for _, v := range geminiAuthEnv {
			if strings.TrimSpace(b.env[v.name]) == "true" {
				chose = append(chose, v.what+" ("+v.name+")")
			}
		}
		if t := geminiSelectedType(user); t != "" && t != geminiAPIKeyAuth && t != "gateway" {
			chose = append(chose, "auth type "+t+" in "+filepath.Join("~", geminiDir, geminiSettings))
		}
		// scrim holds the key (proxy.credentials.gemini-api-key): the
		// common environment put its placeholder in GEMINI_API_KEY, which
		// Gemini CLI prefers over a key it stored (createContentGeneratorConfig
		// in packages/core/src/core/contentGenerator.ts) and sends as
		// x-goog-api-key, where scrim's LLM proxy puts the real key.
		_, placeholder := b.set["GEMINI_API_KEY"]
		held := placeholder && slices.Contains(b.in.Endpoints.Credentials, providercred.GeminiAPIKey)
		keyFrom := "GEMINI_API_KEY or a key Gemini CLI stored"
		if held {
			keyFrom = "the one scrim holds"
			if v := strings.TrimSpace(b.env["GEMINI_API_KEY_AUTH_MECHANISM"]); v != "" {
				// bearer would also send the placeholder as Authorization,
				// which scrim does not replace.
				b.unsetVar("GEMINI_API_KEY_AUTH_MECHANISM")
			}
		}
		if len(chose) > 0 {
			b.warn("Gemini CLI is set to use %s; this session uses a Gemini API key instead (%s): "+
				"Google account sign-in, Compute credentials and Vertex AI send model requests that scrim's LLM proxy does not serve "+
				"(docs/run.md#gemini-cli-gemini)", strings.Join(chose, ", "), keyFrom)
		}

		if b.identified() {
			// Gemini CLI adds GEMINI_CLI_CUSTOM_HEADERS ("Name: value"
			// entries separated by commas) to every Gemini API request: the
			// session header identifies it on the base-URL listener, which
			// strips it. Inherited headers are kept, minus any session header.
			var keep []string
			for e := range strings.SplitSeq(b.env["GEMINI_CLI_CUSTOM_HEADERS"], ",") {
				name, _, _ := strings.Cut(e, ":")
				if strings.TrimSpace(e) != "" && !strings.EqualFold(strings.TrimSpace(name), SessionHeader) {
					keep = append(keep, strings.TrimSpace(e))
				}
			}
			hdr := SessionHeader + ": " + TokenMarker
			display := hdr
			if len(keep) > 0 {
				display = "<inherited headers>, " + hdr
			}
			b.setWithToken("GEMINI_CLI_CUSTOM_HEADERS", strings.Join(append(keep, hdr), ", "), display,
				"identifies the session to scrim's LLM proxy (stripped before the provider)")
		}

		ours := map[string]any{
			// User settings rank below workspace and system settings; the
			// unserved endpoints above cover a workspace that selects
			// another type.
			"security": map[string]any{"auth": map[string]any{
				"selectedType": geminiAPIKeyAuth, "enforcedType": geminiAPIKeyAuth,
			}},
		}
		if b.in.MCP {
			// Gemini CLI starts stdio MCP servers with a sanitised
			// environment that drops names holding TOKEN. It resolves $VAR in
			// settings from its own environment when it loads them, so the
			// token is passed by reference and never written to the file.
			env := map[string]any{}
			for _, name := range []string{localapi.EnvSocket, localapi.EnvToken, EnvSessionID} {
				if _, set := b.set[name]; set {
					env[name] = "$" + name
				}
			}
			servers := map[string]any{}
			userServers, _ := user["mcpServers"].(map[string]any)
			for _, m := range b.mcpServers() {
				servers[m.name] = map[string]any{"command": b.in.ScrimPath, "args": m.args, "env": env}
				if m.brokered && userServers != nil {
					// Replaced, not merged: none of the user's own keys
					// for a server of that name survive.
					delete(userServers, m.name)
				}
				geminiAllow(user, m.name)
			}
			ours["mcpServers"] = servers
		}
		data, err := json.MarshalIndent(mergeJSON(user, ours), "", "  ")
		if err != nil {
			return err
		}
		b.plan.Files[GeminiHomeDir+"/"+geminiDir+"/"+geminiSettings] = append(data, '\n')
		b.plan.Dirs = append(b.plan.Dirs, GeminiHomeDir+"/"+geminiDir)
		if err := geminiMirror(b, home); err != nil {
			return err
		}
		why := "Gemini CLI's home for the session: links to your ~/.gemini, with settings.json merged with a Gemini API key auth type"
		if b.in.MCP {
			why += " and scrim mcp"
		}
		if old := b.env[EnvGeminiHome]; old != "" {
			why += " (your " + EnvGeminiHome + " is its source)"
		}
		b.setVar(EnvGeminiHome, b.file(GeminiHomeDir), why)
		return nil
	},
}

// geminiRealHome is the home directory Gemini CLI would use without scrim
// run: GEMINI_CLI_HOME, or the user's home.
func geminiRealHome(env map[string]string) string {
	if h := env[EnvGeminiHome]; h != "" {
		return h
	}
	for _, v := range []string{"HOME", "USERPROFILE"} {
		if h := envGet(env, v); h != "" {
			return h
		}
	}
	return ""
}

// geminiUserSettings reads ~/.gemini/settings.json (JSON with comments), or
// an empty object when there is none. A file that cannot be parsed is an
// error: scrim's settings could not be merged into it.
func geminiUserSettings(home string) (map[string]any, error) {
	settings := map[string]any{}
	if home == "" {
		return settings, nil
	}
	f := filepath.Join(home, geminiDir, geminiSettings)
	raw, err := os.ReadFile(f) // #nosec G304 -- the user's own Gemini CLI settings, merged into the session's copy
	if os.IsNotExist(err) {
		return settings, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading %s to merge scrim's settings into the session's copy: %w", f, err)
	}
	if strings.TrimSpace(string(raw)) == "" {
		return settings, nil
	}
	if err := json.Unmarshal(stripJSONC(raw), &settings); err != nil || settings == nil {
		return nil, fmt.Errorf("%s is not a JSON object, so scrim's MCP server and auth type cannot be merged into the session's copy; fix the file to run Gemini CLI under scrim", f)
	}
	return settings, nil
}

// geminiSelectedType is security.auth.selectedType in Gemini CLI settings.
func geminiSelectedType(settings map[string]any) string {
	sec, _ := settings["security"].(map[string]any)
	auth, _ := sec["auth"].(map[string]any)
	t, _ := auth["selectedType"].(string)
	return t
}

// geminiAllow keeps one of scrim's MCP servers (scrim mcp, or a brokered
// server's bridge) usable when the user's settings list the MCP servers
// allowed (mcp.allowed) or excluded (mcp.excluded).
func geminiAllow(settings map[string]any, name string) {
	mcp, ok := settings["mcp"].(map[string]any)
	if !ok {
		return
	}
	if list, ok := mcp["allowed"].([]any); ok && !slices.Contains(list, any(name)) {
		mcp["allowed"] = append(list, name)
	}
	if list, ok := mcp["excluded"].([]any); ok {
		mcp["excluded"] = slices.DeleteFunc(list, func(v any) bool { return v == name })
	}
}

// geminiMirror links every entry of the real ~/.gemini into the session
// home's .gemini, except the settings file it generates, and the entries of
// the real home Gemini CLI reads through GEMINI_CLI_HOME.
func geminiMirror(b *builder, home string) error {
	if home == "" {
		return nil
	}
	if b.plan.Mirror == nil {
		b.plan.Mirror = map[string]string{}
	}
	real := filepath.Join(home, geminiDir)
	entries, err := os.ReadDir(real)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("reading %s for the session's Gemini CLI home: %w", real, err)
	}
	for _, e := range entries {
		if e.Name() == geminiSettings {
			continue
		}
		b.plan.Mirror[GeminiHomeDir+"/"+geminiDir+"/"+e.Name()] = filepath.Join(real, e.Name())
	}
	for _, n := range geminiHomeLinks {
		if _, err := os.Lstat(filepath.Join(home, n)); err == nil {
			b.plan.Mirror[GeminiHomeDir+"/"+n] = filepath.Join(home, n)
		}
	}
	return nil
}
