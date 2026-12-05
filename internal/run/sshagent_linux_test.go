// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package run

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/fsview"
)

// standInScript reads the hidden key and the unusable one and tries to
// change the key, inside the session.
const standInScript = `
cat "$HOME/.ssh/id_plain"; echo "--- end"
cat "$HOME/.ssh/id_broken" >/dev/null 2>&1; echo "broken=$?"
echo x >> "$HOME/.ssh/id_plain" 2>/dev/null; echo "write=$?"
`

// TestSSHKeyStandInNamespace: inside the namespace view a private key file
// scrim's agent serves reads as its public key (what ssh -i needs to pick
// the agent's key), read-only and without private material; a key file
// scrim cannot serve stays hidden. The real file never changes.
func TestSSHKeyStandInNamespace(t *testing.T) {
	requireUserns(t)
	home, pub, privPEM := sshKeyHome(t)
	h := newHarness(t, true)
	h.api.API.SSH = &sessionKeys{}
	var out, errb syncBuf
	err := Run(context.Background(), Options{
		Command: []string{"sh", "-c", standInScript}, Environ: setEnv(baseEnv(t), "HOME", home), Dir: home,
		Daemon: h.daemon(), Stdout: &out, Stderr: &errb, RuntimeDir: shortDir(t), SSHAgent: true,
		FSView:  FSViewOptions{Mode: fsview.ModeNamespace, Hide: fsview.DefaultHide, PasswdHome: home},
		Network: NetworkOptions{Mode: NetworkOpen},
	})
	got := out.String()
	t.Logf("session output:\n%s\nstderr:\n%s", got, errb.String())
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	key, _, ok := strings.Cut(got, "--- end")
	if !ok {
		t.Fatalf("no output from the session: %q", got)
	}
	checkStandIn(t, []byte(key), pub, privPEM)
	if v := lineValue(got, "broken"); v == "" || v == "0" {
		t.Errorf("the unusable key file is readable: exit %q", v)
	}
	if v := lineValue(got, "write"); v == "" || v == "0" {
		t.Errorf("the stand-in is writable: exit %q", v)
	}
	if !strings.Contains(errb.String(), "1 ssh keys shown as their public half") {
		t.Errorf("scrim run did not count the stand-in:\n%s", errb.String())
	}
	if b, _ := os.ReadFile(filepath.Join(home, ".ssh/id_plain")); string(b) != string(privPEM) {
		t.Error("the real key file changed")
	}
}
