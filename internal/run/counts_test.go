// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"slices"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/fsview"
)

// TestStartCountsAgreeWithTheirNouns checks the counts scrim run prints at
// session start: one of something is singular, any other number plural.
func TestStartCountsAgreeWithTheirNouns(t *testing.T) {
	for _, c := range []struct{ got, want string }{
		{projectNotice(1), "1 secret value in project files is redacted for this session"},
		{projectNotice(3), "3 secret values in project files are redacted for this session"},
		{notRedactedNotice([]string{".env:3 PIN"}), "1 secret value in project files is NOT redacted"},
		{notRedactedNotice([]string{".env:3 PIN", ".env:4 PIN2"}), "2 secret values in project files are NOT redacted"},
	} {
		if !strings.HasPrefix(c.got, c.want) {
			t.Errorf("got %q, want it to start with %q", c.got, c.want)
		}
	}

	view := func(overlaid, hidden int) *fsview.Plan {
		v := &fsview.Plan{Mode: fsview.ModeNamespace, Overlaid: overlaid}
		for range hidden {
			v.Entries = append(v.Entries, fsview.Entry{})
		}
		return v
	}
	env := func(n int) []EnvValue { return make([]EnvValue, n) }
	for _, c := range []struct {
		name string
		p    *Prepared
		want []string
	}{
		{"one of each", &Prepared{
			Plan: &Plan{FSView: view(1, 1), Environment: env(1)}, sshStandIns: 1,
			opts: Options{ScanProject: true, ProjectOverlay: true, EnvironmentPlaceholders: true},
		}, []string{
			"protections: 1 project file shown with placeholders, read-only",
			"protections: 1 environment variable holds a placeholder",
			"protections: namespace view, 1 path hidden, 1 ssh key shown as its public half",
		}},
		{"two of each", &Prepared{
			Plan: &Plan{FSView: view(2, 2), Environment: env(2)}, sshStandIns: 2,
			opts: Options{ScanProject: true, ProjectOverlay: true, EnvironmentPlaceholders: true},
		}, []string{
			"protections: 2 project files shown with placeholders, read-only",
			"protections: 2 environment variables hold placeholders",
			"protections: namespace view, 2 paths hidden, 2 ssh keys shown as their public half",
		}},
		{"dry run, one file and variable", &Prepared{
			Plan: &Plan{Overlay: make([]OverlayFile, 1), Environment: env(1)},
			opts: Options{ScanProject: true, ProjectOverlay: true, EnvironmentPlaceholders: true, dryRun: true},
		}, []string{
			"protections: 1 project file would be shown with placeholders",
			"protections: 1 environment variable would hold a placeholder",
		}},
		{"one variable kept", &Prepared{
			Plan: &Plan{}, envVars: env(1), opts: Options{ScanProject: true, ProjectOverlay: true},
		}, []string{
			"protections: 1 secret-looking environment variable keeps its real value: redacted from the model, watched on egress",
		}},
		{"one variable not replaced", &Prepared{
			Plan: &Plan{}, envVars: env(1), opts: Options{ScanProject: true, ProjectOverlay: true, EnvironmentPlaceholders: true},
		}, []string{
			"protections: 1 secret-looking environment variable NOT replaced: its value is only redacted",
		}},
	} {
		got := c.p.protections()
		for _, w := range c.want {
			if !slices.Contains(got, w) {
				t.Errorf("%s: no line %q in\n%s", c.name, w, strings.Join(got, "\n"))
			}
		}
	}
}
