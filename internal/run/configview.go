// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"os"
	"path/filepath"
	"strconv"

	"github.com/heliopsy/scrim/internal/fsview"
)

// configViewDir holds the session's copies of scrim's config files, inside
// the view's directory so the keeper may mount them again.
const configViewDir = "fsview/config"

// showReadOnlyOwn shows a read-only copy of each of scrim's own files the
// daemon lets sessions read (a config file without literal secrets) in place
// of the empty file that hides it. The agent can read its policy, and a
// repository that tracks the file sees it unchanged; a write fails, so the
// agent cannot change what scrim loads. The copy is the file's content when
// the session started. Only the namespace view can show a copy; the home
// mirror keeps the file out of the session home. It returns how many files
// it showed.
func showReadOnlyOwn(v *fsview.Plan, dir string) (int, error) {
	// Without a session directory (a dry run) there is nowhere to put
	// the copies; never write them relative to the working directory.
	if v == nil || v.Mode != fsview.ModeNamespace || !filepath.IsAbs(dir) {
		return 0, nil
	}
	n := 0
	for i, e := range v.Entries {
		if !e.Own || !e.ReadOnly || !e.Hidden() || e.Dir {
			continue
		}
		st, err := os.Stat(e.Target)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		data, err := os.ReadFile(e.Target)
		if err != nil {
			continue
		}
		if n == 0 {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return 0, err
			}
		}
		src := filepath.Join(dir, strconv.Itoa(n)+filepath.Ext(e.Target))
		if err := writeInPlace(src, data); err != nil {
			return 0, err
		}
		v.Entries[i].Source = src
		n++
	}
	return n, nil
}
