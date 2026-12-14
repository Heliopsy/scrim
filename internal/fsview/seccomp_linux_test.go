// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package fsview

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/testing/seccomptest"
)

const envSeccompChild = "SCRIM_FSVIEW_TEST_SECCOMP"

// seccompChild installs seccomptest.DockerLike on every thread of this test
// binary, then probes as scrim run and scrim doctor do and prints both
// results as JSON.
func seccompChild() int {
	inContainer = func() bool { return os.Getenv(envSeccompChild) == "container" }
	if err := seccomptest.Install(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	out := map[string]Availability{
		"view":    Probe(context.Background(), exe),
		"network": ProbeNetwork(context.Background(), exe),
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		return 1
	}
	return 0
}

// Under the namespace part of Docker's default seccomp profile the probes
// fail, and the reason names the seccomp filter, not user namespaces in
// general, with a fix for the container's runtime.
func TestProbeUnderDockerSeccompProfile(t *testing.T) {
	if !seccomptest.Supported() {
		t.Skipf("no test filter for %s", runtime.GOARCH)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if a := Probe(context.Background(), exe); !a.Namespace {
		t.Skipf("no unprivileged user namespace here even without the filter: %s", a.Reason)
	}
	for where, fix := range map[string]string{
		"container": "podman's default profile",
		"host":      "RestrictNamespaces=",
	} {
		cmd := exec.Command(exe, "-test.run=^$") //nolint:gosec // the test binary itself
		cmd.Env = append(os.Environ(), envSeccompChild+"="+where)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: child: %v: %s", where, err, out)
		}
		var got map[string]Availability
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("%s: child output %q: %v", where, out, err)
		}
		for _, name := range []string{"view", "network"} {
			a := got[name]
			if a.Namespace {
				t.Fatalf("%s: %s: namespace available under the filter: %+v", where, name, a)
			}
			if !a.Seccomp {
				t.Errorf("%s: %s: Seccomp not set: %+v", where, name, a)
			}
			if !strings.Contains(a.Reason, "("+seccompCause+")") {
				t.Errorf("%s: %s: reason does not name seccomp: %q", where, name, a.Reason)
			}
			if !strings.Contains(a.Fix, "seccomp") || !strings.Contains(a.Fix, fix) {
				t.Errorf("%s: %s: fix does not say how to allow it (%q): %q", where, name, fix, a.Fix)
			}
			if strings.Contains(a.Reason, "AppArmor") {
				t.Errorf("%s: %s: seccomp failure blamed on AppArmor: %q", where, name, a.Reason)
			}
		}
	}
}

// Without a filter the check finds none, so other failures keep their own
// reasons.
func TestSeccompBlocksNamespacesUnfiltered(t *testing.T) {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Skip(err)
	}
	if !strings.Contains(string(b), "\nSeccomp:\t0\n") {
		t.Skip("this test runs under a seccomp filter")
	}
	if seccompBlocksNamespaces() {
		t.Error("seccompBlocksNamespaces() = true without a filter")
	}
}
