// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/heliopsy/scrim/internal/fsview"
	"github.com/heliopsy/scrim/internal/profiles"
)

// checkSeatbelt applies a generated profile once before the agent starts;
// tests on hosts without sandbox-exec replace it.
var checkSeatbelt = fsview.CheckSeatbeltProfile

// seatbeltView generates the Seatbelt view's profile (macOS) and writes it
// into the session directory outside a dry run. On macOS without a working
// sandbox-exec it adds the loud warning that the home mirror leaves absolute
// paths readable.
func (p *Prepared) seatbeltView(ctx context.Context, rendered *profiles.Rendered) error {
	o := p.opts
	v := p.Plan.FSView
	if v == nil {
		return nil
	}
	if v.Mode == fsview.ModeHome && runtime.GOOS == "darwin" && v.Fallback != "" {
		p.Plan.Warnings = append(p.Plan.Warnings, "WARNING: filesystem view: the Seatbelt view is unavailable ("+v.Fallback+
			"), so the agent can read every hidden file and scrim's own files by their absolute paths")
		return nil
	}
	if v.Mode != fsview.ModeSeatbelt {
		return nil
	}
	var paths []string
	if rendered != nil {
		for _, pv := range rendered.Paths {
			paths = append(paths, pv.Home)
		}
	}
	prof, err := fsview.SeatbeltProfile(fsview.SeatbeltInput{
		Homes: v.Homes, Hide: o.FSView.Hide, Paths: paths, Entries: v.Entries,
		Deny: append(append([]string(nil), o.FSView.ControlSockets...), o.FSView.ControlFiles...), Sockets: o.FSView.ControlSockets,
	})
	if err != nil {
		return refused("session filesystem view: %v", err)
	}
	covered := map[string]bool{}
	for _, e := range v.Entries {
		covered[e.Target] = true
	}
	for _, h := range v.Homes {
		for _, rel := range paths {
			covered[filepath.Join(h, filepath.FromSlash(rel))] = true
		}
	}
	for _, c := range append(slices.Clone(o.FSView.ControlSockets), o.FSView.ControlFiles...) {
		covered[c] = true
	}
	p.Plan.Warnings = append(p.Plan.Warnings, fmt.Sprintf("filesystem view: seatbelt (sandbox-exec profile): %s and %s "+
		"cannot be read, written or connected to by the agent or anything it starts, by any path; not covered: %s",
		count(len(covered), "path", "paths"), count(len(o.FSView.Hide), "run.fs-view-hide pattern", "run.fs-view-hide patterns"), strings.Join(v.Gaps, "; ")))
	if o.dry() {
		return nil
	}
	if err := checkSeatbelt(ctx, prof); err != nil {
		return refused("session filesystem view: %v", err)
	}
	if _, err := v.WriteSeatbelt(prof); err != nil {
		return refused("writing the Seatbelt profile failed: %v", err)
	}
	return nil
}

// wrapSeatbelt starts cmd under sandbox-exec with the session's profile.
// sandbox-exec executes the agent in place, so the session stays bound to
// the same process; the profile holds for every process the agent starts.
func wrapSeatbelt(cmd *exec.Cmd, v *fsview.Plan) {
	cmd.Path, cmd.Args = fsview.SeatbeltArgs(v.SeatbeltProfilePath(), cmd.Path, cmd.Args)
}
