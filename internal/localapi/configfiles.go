// SPDX-License-Identifier: AGPL-3.0-only

package localapi

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/heliopsy/scrim/internal/fsperm"
)

// maxConfigFiles bounds the config files one session names.
const maxConfigFiles = 16

// CheckConfigFiles checks the config files a `scrim run` client names for
// its session, and the root it says they are in, before the daemon reads
// any of them: root is an absolute directory that belongs to the user, and
// every file is an absolute path without `..` that lies inside root, also
// once symbolic links are resolved. It returns the files cleaned. The
// daemon checks each file again when it reads it (a regular file, owned by
// the user, not writable by others).
func CheckConfigFiles(files []string, root string) ([]string, error) {
	if len(files) > maxConfigFiles {
		return nil, fmt.Errorf("more than %d config files named", maxConfigFiles)
	}
	if root == "" {
		return nil, errors.New("no root directory named for the config files (scrim run is older than the daemon; upgrade it)")
	}
	if strings.Contains(root, "..") {
		return nil, fmt.Errorf("root %s: must not contain `..`", root)
	}
	root = filepath.Clean(root)
	if !filepath.IsAbs(root) {
		return nil, fmt.Errorf("root %s: not an absolute path", root)
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, fmt.Errorf("root %s: %w", root, pathErr(err))
	}
	fi, err := os.Stat(realRoot)
	if err != nil {
		return nil, fmt.Errorf("root %s: %w", root, pathErr(err))
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("root %s: not a directory", root)
	}
	if err := fsperm.Owned(realRoot, fi); err != nil {
		return nil, fmt.Errorf("root %s: %w", root, err)
	}
	out := make([]string, 0, len(files))
	for _, f := range files {
		if strings.Contains(f, "..") {
			return nil, fmt.Errorf("config file %s: must not contain `..`", f)
		}
		p := filepath.Clean(f)
		if !filepath.IsAbs(p) {
			return nil, fmt.Errorf("config file %s: not an absolute path", f)
		}
		if !within(p, root) {
			return nil, fmt.Errorf("config file %s: not inside %s", p, root)
		}
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			return nil, fmt.Errorf("config file %s: %w", p, pathErr(err))
		}
		if !within(real, realRoot) {
			return nil, fmt.Errorf("config file %s: resolves to %s, outside %s", p, real, root)
		}
		out = append(out, p)
	}
	return out, nil
}

// within reports whether the clean absolute path p lies strictly inside
// the clean absolute directory dir.
func within(p, dir string) bool {
	if dir == string(filepath.Separator) || filepath.VolumeName(dir)+string(filepath.Separator) == dir {
		return p != dir && strings.HasPrefix(p, dir)
	}
	return strings.HasPrefix(p, dir+string(filepath.Separator))
}

func pathErr(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}
