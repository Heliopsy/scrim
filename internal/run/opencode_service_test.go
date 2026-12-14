// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/fsview"
)

// OpenCode 2 attaches to a background service of the user's by default, and
// that service sends the model requests with its own configuration: the
// preset runs it with a server of its own, placed where OpenCode 2.0 and 2.1
// take the flag, and harmless to OpenCode 1.
func TestOpenCodeOwnServer(t *testing.T) {
	openCode2(t)
	for _, c := range []struct{ args, want []string }{
		{nil, []string{"--standalone=true"}},
		{[]string{"run", "fix it"}, []string{"run", "--standalone=true", "fix it"}},
		{[]string{"run", "-m", "anthropic/claude-sonnet-4-6", "fix it"}, []string{"run", "--standalone=true", "-m", "anthropic/claude-sonnet-4-6", "fix it"}},
		{[]string{"mini"}, []string{"mini", "--standalone=true"}},
		{[]string{"api", "/session"}, []string{"api", "--standalone=true", "/session"}},
		{[]string{"session", "list"}, []string{"session", "list", "--standalone=true"}},
		{[]string{"auth", "login", "anthropic"}, []string{"auth", "login", "--standalone=true", "anthropic"}},
		{[]string{"my-project"}, []string{"--standalone=true", "my-project"}},
		{[]string{"-m", "anthropic/claude-sonnet-4-6"}, []string{"--standalone=true", "-m", "anthropic/claude-sonnet-4-6"}},
		// Commands that run no model, or their own server, are left alone.
		{[]string{"mcp", "list"}, []string{"mcp", "list"}},
		{[]string{"serve", "--port", "4096"}, []string{"serve", "--port", "4096"}},
		{[]string{"session"}, []string{"session"}},
		// Already standalone.
		{[]string{"run", "--standalone", "x"}, []string{"run", "--standalone", "x"}},
	} {
		p := mustBuild(t, input(append([]string{"opencode"}, c.args...)...))
		if got := p.Args[1:]; !slices.Equal(got, c.want) {
			t.Errorf("opencode %q: args %q, want %q", c.args, got, c.want)
		}
	}
	// A launcher keeps its arguments, with a warning; the ports stay hidden.
	in := input("./launch-opencode.sh", "run", "hi")
	in.Preset = OpenCodePreset
	p := mustBuild(t, in)
	if !slices.Equal(p.Args, []string{"./launch-opencode.sh", "run", "hi"}) || len(p.HideHostPorts) == 0 ||
		!slices.ContainsFunc(p.Warnings, func(w string) bool { return strings.Contains(w, "cannot add --standalone") }) {
		t.Errorf("launcher: args %q, hidden %v, warnings %q", p.Args, p.HideHostPorts, p.Warnings)
	}
}

// OpenCode 1 has no background service and refuses the flag on run; a
// version that cannot be read gets it.
func TestOpenCodeOwnServerVersion(t *testing.T) {
	old := openCodeMajor
	t.Cleanup(func() { openCodeMajor = old })
	for _, c := range []struct {
		major int
		err   error
		want  []string
	}{
		{1, nil, []string{"run", "hi"}},
		{2, nil, []string{"run", "--standalone=true", "hi"}},
		{3, nil, []string{"run", "--standalone=true", "hi"}},
		{0, errors.New("no version"), []string{"run", "--standalone=true", "hi"}},
	} {
		openCodeMajor = func(string, []string) (int, error) { return c.major, c.err }
		p := mustBuild(t, input("opencode", "run", "hi"))
		if !slices.Equal(p.Args[1:], c.want) {
			t.Errorf("major %d (%v): args %q, want %q", c.major, c.err, p.Args[1:], c.want)
		}
		if !slices.Contains(p.HideHostPorts, 49374) {
			t.Errorf("major %d: hidden ports %v", c.major, p.HideHostPorts)
		}
	}
	for out, want := range map[string]string{"1.19.6\n": "1", "opencode v2.5.1\n": "2", "opencode 10.0.1": "10"} {
		if m := openCodeVersion.FindStringSubmatch(out); m == nil || m[1] != want {
			t.Errorf("%q: %v, want %s", out, m, want)
		}
	}
	if m := openCodeVersion.FindStringSubmatch("error: not a version"); m != nil {
		t.Errorf("matched %v", m)
	}
}

// A server outside the session named on the command line is refused, not
// used.
func TestOpenCodeRefusesOutsideServer(t *testing.T) {
	for _, args := range [][]string{
		{"--server", "http://127.0.0.1:4096"}, {"run", "--server=http://127.0.0.1:4096", "hi"},
		{"attach", "http://127.0.0.1:4096"}, {"run", "--standalone=false", "hi"},
	} {
		_, err := Build(input(append([]string{"opencode"}, args...)...))
		if err == nil || !strings.Contains(err.Error(), "outside the session") {
			t.Errorf("opencode %q: %v", args, err)
		}
	}
}

// The ports OpenCode's background service is found on are kept out of the
// session network: the default port, the one its registration names and the
// one its service configuration sets.
func TestOpenCodeServicePortsHidden(t *testing.T) {
	dir := t.TempDir()
	state, conf := filepath.Join(dir, "state"), filepath.Join(dir, "config")
	for _, d := range []string{filepath.Join(state, "opencode"), filepath.Join(conf, "opencode")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p, body string) {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(state, "opencode", "service.json"), `{"url":"http://127.0.0.1:4567","pid":42,"password":"not-read"}`)
	write(filepath.Join(state, "opencode", "service-beta-x.json"), `{"url":"http://example.com:5555","pid":43}`)
	write(filepath.Join(conf, "opencode", "service.json"), `{"port":4568}`)
	in := input("opencode", "run", "hi")
	in.Environ = append(in.Environ, "XDG_STATE_HOME="+state, "XDG_CONFIG_HOME="+conf)
	p := mustBuild(t, in)
	if want := []uint16{4567, 4568, 49374}; !slices.Equal(p.HideHostPorts, want) {
		t.Errorf("hidden ports %v, want %v", p.HideHostPorts, want)
	}
	// Other agents hide nothing.
	if p := mustBuild(t, input("claude")); len(p.HideHostPorts) != 0 {
		t.Errorf("claude hides %v", p.HideHostPorts)
	}
}

// openCode2 makes the preset see OpenCode 2 for the rest of the test.
func openCode2(t *testing.T) {
	t.Helper()
	old := openCodeMajor
	openCodeMajor = func(string, []string) (int, error) { return 2, nil }
	t.Cleanup(func() { openCodeMajor = old })
}

func TestWithoutPorts(t *testing.T) {
	got := withoutPorts(fsview.HostPorts{V4: []uint16{22, 5432, 49374}, V6: []uint16{49374, 8080}}, []uint16{49374})
	if !slices.Equal(got.V4, []uint16{22, 5432}) || !slices.Equal(got.V6, []uint16{8080}) {
		t.Errorf("%+v", got)
	}
}
