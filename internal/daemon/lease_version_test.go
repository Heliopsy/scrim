// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/version"
)

func TestCheckVersion(t *testing.T) {
	old := version.Version
	t.Cleanup(func() { version.Version = old })
	for _, c := range []struct {
		ours, theirs string
		refused      bool
	}{
		{"3.0.2", "2.3.0", true},
		{"3.0.2", "3.0.1", false},
		{"3.0.1-ssh.1", "3.0.0", false},
		{"v3.0.0", "v4.0.0-rc.1", true},
		{"dev", "2.3.0", false},
		{"3.0.2", "", false},
	} {
		version.Version = c.ours
		err := checkVersion(Info{PID: 42, Version: c.theirs})
		if (err != nil) != c.refused {
			t.Errorf("ours %q theirs %q: err %v, want refused %v", c.ours, c.theirs, err, c.refused)
		}
		if err != nil && (!strings.Contains(err.Error(), c.theirs) || !strings.Contains(err.Error(), "pid 42")) {
			t.Errorf("error does not name the daemon: %v", err)
		}
	}
}
