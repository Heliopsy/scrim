// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/heliopsy/scrim/internal/ca"
	"github.com/heliopsy/scrim/internal/fsview"
)

// sessionNSSDir holds the session's own NSS database, inside the view's
// directory so the keeper may mount it again.
const sessionNSSDir = "fsview/nssdb"

// nssOrigin names the session's NSS database in the view.
const nssOrigin = "browser trust store, scrim's CA added"

// nssRunner runs certutil; tests replace it.
var nssRunner ca.Runner = ca.ExecRunner{}

// showSessionNSSDB shows the session a browser trust store of its own at
// ~/.pki/nssdb: an NSS database created in the session directory that
// trusts scrim's CA. Chromium and Chrome on Linux read their roots from that
// database and from nothing SSL_CERT_FILE names, so without it every HTTPS
// page through scrim's forward proxy fails with ERR_CERT_AUTHORITY_INVALID.
// The user's own database is never written: the session's is mounted over
// it (namespace view) or linked from the mirror (home mirror), and goes
// with the session. It returns a warning when browsers in the session will
// not trust scrim's CA and a browser is likely to run: browsers is set
// (a browser MCP server is configured) or the user's database exists.
func showSessionNSSDB(ctx context.Context, v *fsview.Plan, dir, home, caFile string, browsers, dry bool) (string, error) {
	if v == nil || !v.Active() || (v.Mode != fsview.ModeNamespace && v.Mode != fsview.ModeHome) || home == "" || caFile == "" {
		return "", nil
	}
	target := filepath.Join(home, ".pki", "nssdb")
	if slices.ContainsFunc(v.Entries, func(e fsview.Entry) bool { return e.Target == target }) {
		return "", nil
	}
	exists := isDir(target)
	if v.Mode == fsview.ModeNamespace && !exists {
		// The namespace view mounts over an existing directory and never
		// creates one in the real home.
		if !browsers {
			return "", nil
		}
		return "browsers in the session do not trust scrim's CA: " + target + " does not exist, and scrim does not create it in your home " +
			"(start Chromium or Chrome once outside the session, or mkdir -p ~/.pki/nssdb)", nil
	}
	if !hasCommand(nssRunner, "certutil") {
		if !browsers && !exists {
			return "", nil
		}
		return "browsers in the session do not trust scrim's CA: certutil was not found (package libnss3-tools or nss-tools)", nil
	}
	src := filepath.Join(dir, filepath.FromSlash(sessionNSSDir))
	if !dry {
		pemData, err := os.ReadFile(caFile) // #nosec G304 -- the session's own CA file
		if err != nil {
			return "", err
		}
		if failed := newNSSDB(ctx, src, pemData); failed != "" {
			return "browsers in the session do not trust scrim's CA: creating the session's NSS database failed: " + failed, nil
		}
	}
	v.Entries = append(v.Entries, fsview.Entry{
		Home:   ".pki/nssdb", // slash-separated, as fsview.Entry.Home is everywhere
		Target: target,
		Source: src,
		Dir:    true,
		Origin: nssOrigin,
	})
	return "", nil
}

// isDir reports whether path is a directory.
func isDir(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.IsDir()
}

// hasCommand reports whether r finds the command name.
func hasCommand(r ca.Runner, name string) bool {
	_, err := r.LookPath(name)
	return err == nil
}

// newNSSDB creates the session's NSS database and returns why it failed,
// or "": a failure is a warning, not an error.
func newNSSDB(ctx context.Context, dir string, pemData []byte) string {
	if err := ca.NewNSSDB(ctx, nssRunner, dir, pemData); err != nil {
		return err.Error()
	}
	return ""
}

// browserMarkers name the MCP servers that drive a browser.
var browserMarkers = []string{"playwright", "chrome-devtools", "puppeteer", "browser", "chromium"}

// browserMCPServers are the MCP servers of the project's .mcp.json and the
// user's Claude Code configuration (~/.claude.json, the user scope and the
// project's entry) that look like they drive a browser, by name, command
// or argument, minus those scrim brokers. Only names are returned; nothing
// else of the configuration is kept.
func browserMCPServers(project, home string, brokered []string) []string {
	type server struct {
		Command string   `json:"command"`
		Args    []string `json:"args"`
	}
	var found []string
	add := func(servers map[string]server) {
		for name, s := range servers {
			text := strings.ToLower(name + " " + s.Command + " " + strings.Join(s.Args, " "))
			if slices.ContainsFunc(browserMarkers, func(m string) bool { return strings.Contains(text, m) }) &&
				!slices.Contains(brokered, name) && !slices.Contains(found, name) {
				found = append(found, name)
			}
		}
	}
	if project != "" {
		var f struct {
			Servers map[string]server `json:"mcpServers"`
		}
		if raw, err := os.ReadFile(filepath.Join(project, ".mcp.json")); err == nil && json.Unmarshal(raw, &f) == nil { // #nosec G304 -- the project's MCP configuration, read for a notice
			add(f.Servers)
		}
	}
	if home != "" {
		var f struct {
			Servers  map[string]server `json:"mcpServers"`
			Projects map[string]struct {
				Servers map[string]server `json:"mcpServers"`
			} `json:"projects"`
		}
		if raw, err := os.ReadFile(filepath.Join(home, ".claude.json")); err == nil && json.Unmarshal(raw, &f) == nil { // #nosec G304 -- the user's Claude Code configuration, read for a notice
			add(f.Servers)
			if project != "" {
				add(f.Projects[project].Servers)
			}
		}
	}
	slices.Sort(found)
	return found
}

// agentDir is the directory the agent starts in: dir, or the working
// directory.
func agentDir(dir string) string {
	if dir == "" {
		dir, _ = os.Getwd()
	}
	if abs, err := filepath.Abs(dir); err == nil {
		return abs
	}
	return dir
}

// browserDisplayWarning is the pre-start notice for browser MCP servers in a
// session whose display is masked (run.network proxy-only or scrim): the
// masking is deliberate (a process with the display can type into a
// terminal outside), so the notice says how to run them instead.
func browserDisplayWarning(servers []string) string {
	if len(servers) == 0 {
		return ""
	}
	return "MCP server " + strings.Join(servers, ", ") + " drives a browser, and the session has no display (X11 and Wayland are masked on purpose): " +
		"run it headless (Playwright MCP --headless, chrome-devtools-mcp --headless), " +
		"or declare it under mcp.servers with display: true so scrim starts it outside the session with your display"
}
