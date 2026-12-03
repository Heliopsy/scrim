// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package run

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/fsview"
	"github.com/heliopsy/scrim/internal/leak"
)

// overlayScript reads the project's .env, tries to change it and to read a
// sibling project's .env, waits while the test replaces .env outside the
// session, and reads it again.
const overlayScript = `
cat .env; echo "--- first"
echo EXTRA=1 >> .env 2>/dev/null; echo "write=$?"
cat ../other/.env >/dev/null 2>&1; echo "sibling=$?"
cat .env.example >/dev/null 2>&1; echo "example=$?"
cat .env.local >/dev/null 2>&1; echo "unparsed=$?"
cat ../.env >/dev/null 2>&1; echo "parent=$?"
: > "$TEST_READ"
i=0; while [ ! -e "$TEST_DONE" ] && [ $i -lt 300 ]; do sleep 0.1; i=$((i+1)); done
sleep 1.5
cat .env; echo "--- second"
`

// fakePH is the harness registry's placeholder for a value.
func fakePH(v string) string {
	sum := sha256.Sum256([]byte(v))
	return "⟦scrim:project:01" + hex.EncodeToString(sum[:8]) + "⟧"
}

// TestProjectOverlayNamespace: inside the session the project's .env shows
// placeholders, is read-only, and stays covered after an editor-style save
// outside the session renames a new file over it (the keeper mounts the
// new copy); another project's .env under the home is hidden, its example
// is not. The real files never change.
func TestProjectOverlayNamespace(t *testing.T) {
	requireUserns(t)
	h := newHarness(t, true)
	reg := &registry{}
	h.api.API.SessionValues = reg.set
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	first, second := leak.Generate(leak.KindAPIKey).Value(), leak.Generate(leak.KindAPIKey).Value()
	envFile := filepath.Join(proj, ".env")
	for p, body := range map[string]string{
		envFile:                              "# settings\nexport WIDGET_API_KEY=" + first + "\nPORT=8080\n",
		filepath.Join(proj, ".env.example"):  "WIDGET_API_KEY=changeme\n",
		filepath.Join(proj, ".env.local"):    "LOCAL_TOKEN=\"" + leak.Generate(leak.KindAPIKey).Value() + "\nNEVER_CLOSED=1\n",
		filepath.Join(home, ".env"):          "PARENT_SECRET=" + leak.Generate(leak.KindAPIKey).Value() + "\n",
		filepath.Join(home, "other", ".env"): "OTHER_TOKEN=" + leak.Generate(leak.KindAPIKey).Value() + "\n",
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	marks := t.TempDir()
	done, read := filepath.Join(marks, "done"), filepath.Join(marks, "read")
	env := setEnv(baseEnv(t, "TEST_DONE="+done, "TEST_READ="+read), "HOME", home)
	go func() {
		// Wait until the agent has read the file, then save like an editor.
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(read); err == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		time.Sleep(time.Second)
		tmp := filepath.Join(proj, ".save-tmp-4913")
		_ = os.WriteFile(tmp, []byte("# settings\nexport WIDGET_API_KEY="+second+"\nPORT=8080\n"), 0o600)
		_ = os.Rename(tmp, envFile)
		_ = os.WriteFile(done, nil, 0o600)
	}()
	var out, errb syncBuf
	err := Run(context.Background(), Options{
		Command: []string{"sh", "-c", overlayScript}, Environ: env, Dir: proj, Daemon: h.daemon(),
		Stdout: &out, Stderr: &errb, RuntimeDir: t.TempDir(), ScanProject: true, ProjectOverlay: true,
		ScanInterval: time.Hour, // the replacement must be noticed without the interval
		FSView:       FSViewOptions{Mode: fsview.ModeNamespace, Hide: fsview.DefaultHide, PasswdHome: home},
		Network:      NetworkOptions{Mode: NetworkOpen},
	})
	got := out.String()
	t.Logf("session output:\n%s\nstderr:\n%s", got, errb.String())
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if strings.Contains(got, first) || strings.Contains(got, second) || strings.Contains(errb.String(), first) {
		t.Fatal("the session read a real value")
	}
	firstRead, secondRead, _ := strings.Cut(got, "--- first")
	if firstRead != "# settings\nexport WIDGET_API_KEY="+fakePH(first)+"\nPORT=8080\n" {
		t.Errorf("first read = %q", firstRead)
	}
	if !strings.Contains(secondRead, "export WIDGET_API_KEY="+fakePH(second)+"\n") {
		t.Errorf("after the save outside the session the agent read %q, want the new placeholder", secondRead)
	}
	for k, want := range map[string]string{"write": "fail", "sibling": "fail", "example": "0", "unparsed": "fail", "parent": "fail"} {
		v := lineValue(got, k)
		if want == "fail" && (v == "" || v == "0") || want == "0" && v != "0" {
			t.Errorf("%s exit %q, want %s", k, v, want)
		}
	}
	if b, _ := os.ReadFile(envFile); strings.Contains(string(b), "EXTRA") || !strings.Contains(string(b), second) {
		t.Errorf("the real .env changed")
	}
	if !strings.Contains(errb.String(), "run.network: proxy-only closes this") || !strings.Contains(errb.String(), ".env.local could not be parsed") {
		t.Errorf("scrim run did not warn about the open network or the unparsed file:\n%s", errb.String())
	}
	if !strings.Contains(errb.String(), "WIDGET_API_KEY (line 2): unbound") || !strings.Contains(errb.String(), "1 project files shown with placeholders") {
		t.Errorf("scrim run did not list the overlaid file and its binding:\n%s", errb.String())
	}
}

// lineValue returns the value of the first key=value token in out.
func lineValue(out, key string) string {
	for _, f := range strings.Fields(out) {
		if v, ok := strings.CutPrefix(f, key+"="); ok {
			return v
		}
	}
	return ""
}
