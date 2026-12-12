// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"os"
	"path/filepath"
	"strconv"

	"github.com/heliopsy/scrim/internal/fsview"
)

// sshConfigDir holds the session's copies of the system ssh client
// configuration, inside the view's directory so the keeper may mount them
// again.
const sshConfigDir = "fsview/ssh-config"

// systemSSHConfig is the system ssh client configuration: the main file and
// the directory of files it includes on Debian, Ubuntu and Fedora.
var systemSSHConfig = []string{"/etc/ssh/ssh_config", "/etc/ssh/ssh_config.d"}

// showSystemSSHConfig shows the session copies of the system ssh client
// configuration files, owned by the user. The namespace view maps only the
// user's own ID, so root-owned files appear owned by nobody inside the
// session, and OpenSSH 10 refuses an included configuration file owned by
// anyone but root or the user: every ssh and git over ssh call failed with
// "Bad owner or permissions". The files hold no secrets (they are world
// readable); a copy is read-only and is the file's content when the
// session started. It returns how many files it covered.
func showSystemSSHConfig(v *fsview.Plan, dir string) (int, error) {
	// Without a session directory (a dry run) there is nowhere to put
	// the copies; never write them relative to the working directory.
	if v == nil || v.Mode != fsview.ModeNamespace || !filepath.IsAbs(dir) {
		return 0, nil
	}
	var files []string
	for _, p := range systemSSHConfig {
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		if !st.IsDir() {
			files = append(files, p)
			continue
		}
		des, err := os.ReadDir(p)
		if err != nil {
			continue
		}
		for _, de := range des {
			files = append(files, filepath.Join(p, de.Name()))
		}
	}
	covered := map[string]bool{}
	for _, e := range v.Entries {
		covered[e.Target] = true
	}
	n := 0
	for _, f := range files {
		st, err := os.Stat(f) // through a link, as ssh reads it
		if err != nil || !st.Mode().IsRegular() || covered[f] {
			continue
		}
		data, err := os.ReadFile(f) //nolint:gosec // a fixed system path
		if err != nil {
			continue
		}
		if n == 0 {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return 0, err
			}
		}
		src := filepath.Join(dir, strconv.Itoa(n)+".conf")
		if err := writeInPlace(src, data); err != nil {
			return 0, err
		}
		v.Entries = append(v.Entries, fsview.Entry{
			Target:   f,
			Source:   src,
			Origin:   fsview.SSHConfigOrigin,
			ReadOnly: true,
		})
		n++
	}
	return n, nil
}
