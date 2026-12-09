// SPDX-License-Identifier: AGPL-3.0-only

package dataplane

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	pb "github.com/heliopsy/scrim/internal/dataplane/dataplanev1"
)

// TestStartWithFewDescriptorsOpen starts the data plane from a process
// whose lowest free descriptor is one the child's descriptors 0 to ChildFD
// replace before exec. In `scrim doctor` that was fd 3, the channel; here
// the child test process closes its stdin so it is fd 0, which exec points
// at /dev/null. Either way /proc/self/fd/N named the wrong file and the
// kernel refused to execute it. (The Go runtime usually holds fd 3 for the
// cgroup's cpu.max, so the test cannot count on freeing that one.)
func TestStartWithFewDescriptorsOpen(t *testing.T) {
	for _, file := range []string{"0", "1"} {
		t.Run("file="+file, func(t *testing.T) {
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(exe)
			cmd.Env = append(os.Environ(), "SCRIM_DP_FEW_FDS="+file, "XDG_RUNTIME_DIR="+t.TempDir())
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
		})
	}
}

// The child side of TestStartWithFewDescriptorsOpen runs from init, before
// the test framework opens any descriptor.
func init() {
	if v := os.Getenv("SCRIM_DP_FEW_FDS"); v != "" {
		if err := startWithFewFDs(v == "1"); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
}

func startWithFewFDs(forceFile bool) error {
	if err := os.Stdin.Close(); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	img, err := os.ReadFile(exe)
	if err != nil {
		return err
	}
	b := Binary{Image: img, Sum: sha256.Sum256(img), Source: "test"}
	o := StartOptions{ExtraEnv: []string{"SCRIM_FAKE_DP=1"}, forceFile: forceFile}
	p, err := Start(b, o)
	if err != nil {
		return err
	}
	defer p.Stop(5 * time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := p.Client.Hello(ctx, &pb.HelloRequest{Protocol: Protocol}); err != nil {
		return fmt.Errorf("hello: %w", err)
	}
	return nil
}
