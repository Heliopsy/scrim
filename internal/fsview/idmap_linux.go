// SPDX-License-Identifier: AGPL-3.0-only

package fsview

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Rootless podman in the session (design D9). The session's user namespace
// maps the user's own ID and its subordinate ranges, written by the host's
// setuid newuidmap and newgidmap from outside the session. Inside, podman
// creates user namespaces of its own and calls newuidmap and newgidmap to
// map them; those are scrim helpers (this executable under those names)
// that ask the keeper, which holds CAP_SETUID and CAP_SETGID in the
// session's user namespace, to write the maps. The kernel lets the keeper
// write only maps of user namespaces whose parent is the session's, with
// IDs mapped in it: nothing the host's newuidmap would not allow.

// EnvIDMapSocket names the keeper's ID map socket for the newuidmap and
// newgidmap helpers.
const EnvIDMapSocket = "SCRIM_IDMAP_SOCKET"

// idmapRequest asks the keeper to write a uid_map or gid_map.
type idmapRequest struct {
	PID  int    `json:"pid"`
	Kind string `json:"kind"` // uid or gid
	Map  string `json:"map"`
}

// SubordinateRanges reads the user's subordinate IDs from /etc/subuid and
// /etc/subgid, as newuidmap does: lines name:start:count or uid:start:count.
// Without ranges in either file there are none.
func SubordinateRanges(name string, uid, gid int) (uids, gids []IDRange) {
	return readRanges("/etc/subuid", name, uid), readRanges("/etc/subgid", name, gid)
}

func readRanges(path, name string, id int) []IDRange {
	f, err := os.Open(path) //nolint:gosec // a system file
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	return parseRanges(bufio.NewScanner(f), name, id)
}

func parseRanges(sc *bufio.Scanner, name string, id int) []IDRange {
	var out []IDRange
	for sc.Scan() {
		parts := strings.Split(strings.TrimSpace(sc.Text()), ":")
		if len(parts) != 3 || (parts[0] != name && parts[0] != strconv.Itoa(id)) {
			continue
		}
		start, err1 := strconv.ParseUint(parts[1], 10, 32)
		count, err2 := strconv.ParseUint(parts[2], 10, 32)
		if err1 != nil || err2 != nil || count == 0 || start <= uint64(id) && uint64(id) < start+count {
			continue
		}
		out = append(out, IDRange{Start: uint32(start), Count: uint32(count)})
	}
	return out
}

// Mapped reports whether every range is mapped in the user namespace whose
// map file (/proc/self/uid_map, gid_map) is path: newuidmap can only map
// IDs its own namespace has.
func Mapped(path string, ranges []IDRange) bool {
	data, err := os.ReadFile(path) //nolint:gosec // a proc file
	if err != nil {
		return false
	}
	type ext struct{ start, count uint64 }
	var have []ext
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 {
			continue
		}
		start, err1 := strconv.ParseUint(f[0], 10, 32)
		count, err2 := strconv.ParseUint(f[2], 10, 33)
		if err1 == nil && err2 == nil {
			have = append(have, ext{start, count})
		}
	}
	for _, r := range ranges {
		ok := false
		for _, h := range have {
			if uint64(r.Start) >= h.start && uint64(r.Start)+uint64(r.Count) <= h.start+h.count {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// mapArgs are newuidmap's arguments after the pid: the own ID, then each
// range, mapped to themselves.
func mapArgs(own int, ranges []IDRange) []string {
	args := []string{strconv.Itoa(own), strconv.Itoa(own), "1"}
	for _, r := range ranges {
		s := strconv.FormatUint(uint64(r.Start), 10)
		args = append(args, s, s, strconv.FormatUint(uint64(r.Count), 10))
	}
	return args
}

// writeIDMaps maps the session's user namespace (process pid) with the
// host's newuidmap and newgidmap.
func writeIDMaps(pid int, c *Containers) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, m := range []struct {
		tool   string
		own    int
		ranges []IDRange
	}{{"newuidmap", os.Getuid(), c.UIDs}, {"newgidmap", os.Getgid(), c.GIDs}} {
		args := append([]string{strconv.Itoa(pid)}, mapArgs(m.own, m.ranges)...)
		out, err := exec.CommandContext(ctx, m.tool, args...).CombinedOutput() //nolint:gosec // the system's ID mapping tools
		if err != nil {
			return fmt.Errorf("mapping the session's user namespace with %s failed: %w: %s", m.tool, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// serveIDMaps listens on path and writes the ID maps the newuidmap and
// newgidmap helpers ask for, until the keeper exits.
func serveIDMaps(path string) error {
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveIDMap(c)
		}
	}()
	return nil
}

func serveIDMap(c net.Conn) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	var req idmapRequest
	reply := "ok"
	if err := json.NewDecoder(c).Decode(&req); err != nil {
		reply = "malformed request"
	} else if err := writeMap(req); err != nil {
		reply = err.Error()
	}
	_, _ = c.Write([]byte(reply))
}

// writeMap writes one map; the kernel checks the keeper may.
func writeMap(req idmapRequest) error {
	if req.PID <= 0 || (req.Kind != "uid" && req.Kind != "gid") {
		return errors.New("bad request")
	}
	for _, line := range strings.Split(strings.TrimSpace(req.Map), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 {
			return errors.New("bad map")
		}
		for _, n := range f {
			if _, err := strconv.ParseUint(n, 10, 32); err != nil {
				return errors.New("bad map")
			}
		}
	}
	p := filepath.Join("/proc", strconv.Itoa(req.PID), req.Kind+"_map")
	if err := os.WriteFile(p, []byte(strings.TrimSpace(req.Map)+"\n"), 0); err != nil {
		return fmt.Errorf("writing %s: %w", p, err)
	}
	return nil
}

// idmapShim is newuidmap or newgidmap inside the session: pid then
// triples of inside, outside and count, as the real tools take them.
func idmapShim() int {
	name := filepath.Base(os.Args[0])
	args := os.Args[1:]
	if len(args) < 4 || (len(args)-1)%3 != 0 {
		_, _ = fmt.Fprintf(os.Stderr, "usage: %s <pid> <inside> <outside> <count> [...]\n", name)
		return 1
	}
	pid, err := strconv.Atoi(args[0])
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "%s: bad pid %q\n", name, args[0])
		return 1
	}
	var lines []string
	for i := 1; i < len(args); i += 3 {
		lines = append(lines, strings.Join(args[i:i+3], " "))
	}
	req := idmapRequest{PID: pid, Kind: "uid", Map: strings.Join(lines, "\n")}
	if name == "newgidmap" {
		req.Kind = "gid"
	}
	c, err := net.DialTimeout("unix", os.Getenv(EnvIDMapSocket), 5*time.Second)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "%s: scrim's session keeper is not reachable: %v\n", name, err)
		return 1
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
		return 1
	}
	buf := make([]byte, 4096)
	n, _ := c.Read(buf)
	if got := string(buf[:n]); got != "ok" {
		_, _ = fmt.Fprintf(os.Stderr, "%s: %s\n", name, got)
		return 1
	}
	return 0
}
