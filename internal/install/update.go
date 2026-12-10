// SPDX-License-Identifier: AGPL-3.0-only

package install

import (
	"bufio"
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Service is a scrim service `scrim install` set up, as `scrim update`
// needs to know it: found from its unit file, which every user can read,
// unlike the system manifest.
type Service struct {
	Mode   Mode
	System bool
	// Unit is the unit or Quadlet file.
	Unit string
	// Binary is the scrim binary a user or system unit runs.
	Binary string
	// Image is the image a Quadlet container runs.
	Image string
}

// InstalledServices returns the system service under root ("" is /) and the
// user service of home ("" skips it), whichever exist.
func InstalledServices(root, home string) ([]Service, error) {
	at := func(p string) string {
		if root == "" {
			return p
		}
		return filepath.Join(root, p)
	}
	candidates := []Service{
		{Mode: ModeSystem, System: true, Unit: at(SystemUnitPath)},
		{Mode: ModeQuadlet, System: true, Unit: at(SystemQuadletPath)},
	}
	if home != "" {
		candidates = append(candidates,
			Service{Mode: ModeUser, Unit: filepath.Join(home, ".config", "systemd", "user", UnitName)},
			Service{Mode: ModeQuadlet, Unit: filepath.Join(home, ".config", "containers", "systemd", "scrim.container")})
	}
	var out []Service
	for _, s := range candidates {
		b, err := os.ReadFile(s.Unit) // #nosec G304 -- fixed unit locations
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		// Only units scrim install wrote: a unit of the same name written by
		// hand is not scrim's to restart.
		if !bytes.Contains(b, []byte("scrim install")) {
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if v, ok := strings.CutPrefix(line, "ExecStart="); ok && s.Mode != ModeQuadlet {
				s.Binary, _, _ = strings.Cut(v, " ")
			}
			if v, ok := strings.CutPrefix(line, "Image="); ok && s.Mode == ModeQuadlet {
				s.Image = v
			}
		}
		if root != "" && s.Binary != "" && s.System {
			s.Binary = at(s.Binary)
		}
		out = append(out, s)
	}
	return out, nil
}

// NoteBinaryReplaced records that the binary at path, which install wrote
// with content oldSum, now holds newSum, so `scrim uninstall` still removes
// it and `scrim install` run again still upgrades it. It changes nothing
// when the manifest does not record path with oldSum, and reports whether it
// changed the manifest.
func NoteBinaryReplaced(manifestPath, path, oldSum, newSum string) (bool, error) {
	mf, found, err := ReadManifest(manifestPath)
	if err != nil || !found {
		return false, err
	}
	for i, e := range mf.Entries {
		if e.Kind == KindFile && e.Target == path && e.SHA256 == oldSum {
			mf.Entries[i].SHA256 = newSum
			return true, writeManifest(manifestPath, mf)
		}
	}
	return false, nil
}
