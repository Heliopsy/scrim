// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package session

import (
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/heliopsy/scrim/internal/leak"
	fp "github.com/heliopsy/scrim/internal/testing/fakeprovider"
	"github.com/heliopsy/scrim/internal/testing/seccomptest"
	"github.com/heliopsy/scrim/test/e2e/harness"
)

// envSeccompExec makes this test binary a wrapper: it puts itself under
// the namespace part of Docker's default seccomp profile and executes its
// arguments, which inherit the filter.
const envSeccompExec = "SCRIM_E2E_SECCOMP_EXEC"

func seccompExec() int {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "seccomp wrapper: no command")
		return 2
	}
	if err := seccomptest.Install(); err != nil {
		fmt.Fprintln(os.Stderr, "seccomp wrapper:", err)
		return 2
	}
	err := syscall.Exec(os.Args[1], os.Args[1:], os.Environ()) //nolint:gosec // the binary under test
	fmt.Fprintln(os.Stderr, "seccomp wrapper:", err)
	return 2
}

// TestRunUnderDockerSeccompProfile runs the real scrim run under the
// namespace part of Docker's default seccomp profile, as in a container on
// Docker or with Kubernetes RuntimeDefault. With the defaults it refuses to
// start the agent and names the filter, the fix and run.allow-degraded;
// with run.allow-degraded it starts the agent with the home mirror and the
// open network and says why; without the filter the same session gets the
// namespace view and the scrim network.
func TestRunUnderDockerSeccompProfile(t *testing.T) {
	bin := harness.Require(t)
	if !seccomptest.Supported() {
		t.Skip("no seccomp test filter for this architecture")
	}
	provider := httptest.NewServer(fp.New(fp.Options{Responder: func(fp.Turn) fp.Reply { return fp.Reply{Text: "ok"} }}))
	t.Cleanup(provider.Close)
	d := harness.Start(t, bin, harness.Options{Upstream: provider.URL,
		Secrets: map[string]string{"api-token": leak.Generate(leak.KindAPIKey).Value()}})
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(t.TempDir(), "scrim")
	script := fmt.Sprintf("#!/bin/sh\n%s=1 exec '%s' '%s' \"$@\"\n", envSeccompExec, self, bin.Scrim)
	if err := os.WriteFile(wrapper, []byte(script), 0o700); err != nil { //nolint:gosec // an executable wrapper
		t.Fatal(err)
	}
	filtered := *d
	filtered.Bin.Scrim = wrapper
	project := t.TempDir()
	// The defaults, whatever SCRIM_E2E_RUN_NETWORK the suite runs with:
	// exec keeps the last value of a variable.
	auto := "SCRIM_RUN_NETWORK=auto"
	// The harness keeps scrim's own files outside HOME, which the home
	// mirror cannot hide: allowed here, so that only the seccomp filter
	// decides whether the session starts.
	own := "SCRIM_RUN_FS_VIEW_ALLOW_READABLE_OWN_FILES=true"
	marker := "scrim-e2e-seccomp-agent-ran"

	// Default: refused, exit 125, nothing started.
	r := filtered.Run(t, project, []string{auto, own}, "echo", marker)
	if r.Code != 125 || strings.Contains(r.Stdout, marker) {
		t.Fatalf("default under the filter: exit %d, want 125 and no agent:\n%s", r.Code, r.Output())
	}
	for _, want := range []string{"a seccomp filter refuses new namespaces", "to fix it once:", "run.allow-degraded"} {
		if !strings.Contains(r.Stderr, want) {
			t.Errorf("refusal does not say %q:\n%s", want, r.Stderr)
		}
	}

	// run.allow-degraded: the weaker session, with the reason.
	r = filtered.Run(t, project, []string{auto, own, "SCRIM_RUN_ALLOW_DEGRADED=true"}, "echo", marker)
	if r.Code != 0 || !strings.Contains(r.Stdout, marker) {
		t.Fatalf("allow-degraded under the filter: exit %d:\n%s", r.Code, r.Output())
	}
	for _, want := range []string{"protections: home mirror only", "protections: network open (", "a seccomp filter refuses new namespaces"} {
		if !strings.Contains(r.Stderr, want) {
			t.Errorf("degraded session does not say %q:\n%s", want, r.Stderr)
		}
	}

	// No filter: fully protected, with or without the setting.
	for _, extra := range [][]string{{auto}, {auto, "SCRIM_RUN_ALLOW_DEGRADED=true"}} {
		r = d.Run(t, project, extra, "echo", marker)
		if r.Code != 0 || !strings.Contains(r.Stdout, marker) {
			t.Fatalf("no filter %v: exit %d:\n%s", extra, r.Code, r.Output())
		}
		for _, want := range []string{"protections: namespace view", "protections: network scrim"} {
			if !strings.Contains(r.Stderr, want) {
				t.Errorf("no filter %v: session does not say %q:\n%s", extra, want, r.Stderr)
			}
		}
		if strings.Contains(r.Stderr, "seccomp") {
			t.Errorf("no filter %v: seccomp named:\n%s", extra, r.Stderr)
		}
	}
}
