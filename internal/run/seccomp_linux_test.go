// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package run

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/fsview"
)

// seccompRefused is what the probes report in a container under Docker's
// default seccomp profile.
func seccompRefused(context.Context, string) fsview.Availability {
	return fsview.Availability{
		Reason:  "creating a user namespace is not allowed: fork/exec /usr/local/bin/scrim: operation not permitted (a seccomp filter refuses new namespaces)",
		Fix:     "run the container under a seccomp profile that allows user, mount and network namespaces",
		Seccomp: true,
	}
}

// Under a seccomp filter that refuses namespaces, the auto settings do
// not fall back on their own: scrim run refuses, naming the filter, the
// fix and run.allow-degraded; with it, the session starts in the weaker
// mode and says why.
func TestSeccompDegradedNeedsAllowDegraded(t *testing.T) {
	h := newHarness(t, true)
	ep := h.ep
	ep.ForwardProxy = "http://127.0.0.1:9791"
	// A credential file for the view to hide, so the view is probed.
	env := baseEnv(t)
	home := strings.TrimPrefix(env[1], "HOME=")
	if err := os.MkdirAll(filepath.Join(home, ".aws"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".aws", "credentials"), []byte("[default]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := func(allow bool) Options {
		return Options{Command: []string{"claude"}, Environ: env, Daemon: Fixed{Instance: &Static{EP: ep}},
			FSView:        FSViewOptions{Mode: fsview.ModeAuto, Probe: seccompRefused, Hide: []string{".aws/credentials"}},
			Network:       NetworkOptions{Mode: NetworkAuto, Probe: seccompRefused, ProbeScrim: seccompRefused},
			AllowDegraded: allow}
	}
	_, err := PrintEnv(context.Background(), opts(false))
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("default: want a refusal, got %v", err)
	}
	for _, want := range []string{"seccomp filter", "allows user, mount and network namespaces", AllowDegraded.Name()} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal does not say %q: %v", want, err)
		}
	}

	plan, err := PrintEnv(context.Background(), opts(true))
	if err != nil {
		t.Fatalf("with %s: %v", AllowDegraded.Name(), err)
	}
	if v := plan.FSView; v == nil || v.Mode != fsview.ModeHome || !strings.Contains(v.Fallback, "seccomp filter") {
		t.Errorf("view = %+v", plan.FSView)
	}
	if n := plan.Network; n == nil || n.Mode != NetworkOpen || !strings.Contains(n.Fallback, "seccomp filter") {
		t.Errorf("network = %+v", plan.Network)
	}
	warned := false
	for _, w := range plan.Warnings {
		if strings.Contains(w, "seccomp filter") && strings.Contains(w, "allows user, mount and network namespaces") {
			warned = true
		}
	}
	if !warned {
		t.Errorf("no warning names the seccomp filter and the fix: %q", plan.Warnings)
	}

	// Only the view: the network is open.
	o := opts(false)
	o.Network = NetworkOptions{Mode: NetworkOpen}
	if _, err := PrintEnv(context.Background(), o); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "filesystem view") {
		t.Errorf("view alone: want a refusal, got %v", err)
	}

	// Only the network: the view is off, the network auto.
	o = opts(false)
	o.FSView = FSViewOptions{Mode: fsview.ModeOff}
	if _, err := PrintEnv(context.Background(), o); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "network") {
		t.Errorf("network alone: want a refusal, got %v", err)
	}

	// Other causes keep falling back as before.
	other := func(context.Context, string) fsview.Availability {
		return fsview.Availability{Reason: "creating a user namespace is not allowed (user.max_user_namespaces=0)"}
	}
	o = opts(false)
	o.FSView.Probe, o.Network.Probe, o.Network.ProbeScrim = other, other, other
	if _, err := PrintEnv(context.Background(), o); err != nil {
		t.Errorf("no seccomp cause: want the fallback, got %v", err)
	}
}
