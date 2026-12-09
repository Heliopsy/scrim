// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/heliopsy/scrim/internal/fsview"
)

// Rootless podman in the session network (specs/interception "Containers
// in the session", design D9): the session's user namespace maps the
// user's subordinate IDs, podman finds scrim's newuidmap and newgidmap
// first on PATH, and its configuration points at a store of the session's
// own, with the user's store as a read-only image store. Its containers'
// traffic leaves through pasta or slirp4netns in the session's network
// namespace, so it goes through scrim like any other connection.

// Session files of the containers configuration.
const (
	containersDir   = "containers"
	idmapSocketName = "idmap.sock"
)

// planContainers maps the subordinate IDs into the session when the user
// has some and the host has newuidmap and newgidmap; otherwise it says why
// podman cannot run in the session.
func (p *Prepared) planContainers(n *NetworkPlan) {
	u, err := user.Current()
	if err != nil {
		n.NoContainers = "the current user cannot be looked up"
		return
	}
	for _, tool := range []string{"newuidmap", "newgidmap"} {
		if _, err := exec.LookPath(tool); err != nil {
			n.NoContainers = tool + " is not installed (package uidmap or shadow-utils)"
			return
		}
	}
	uids, gids := fsview.SubordinateRanges(u.Username, os.Getuid(), os.Getgid())
	if len(uids) == 0 || len(gids) == 0 {
		n.NoContainers = "the user has no subordinate IDs in /etc/subuid and /etc/subgid"
		return
	}
	if !fsview.Mapped("/proc/self/uid_map", uids) || !fsview.Mapped("/proc/self/gid_map", gids) {
		n.NoContainers = "scrim run itself runs in a user namespace that does not map the subordinate IDs"
		return
	}
	socket := filepath.Join(p.Dir, idmapSocketName)
	if p.opts.dry() {
		socket = filepath.Join("<session-dir>", idmapSocketName)
	} else if len(socket) > 100 {
		n.NoContainers = "the session directory's path is too long for a Unix socket"
		return
	}
	n.Containers = &fsview.Containers{UIDs: uids, GIDs: gids, Socket: socket}
	if p.opts.dry() {
		return
	}
	if err := p.writeContainersConfig(n.Containers); err != nil {
		n.Containers, n.NoContainers = nil, "writing the session's containers configuration failed: "+err.Error()
	}
}

// writeContainersConfig writes the helpers, containers.conf and
// storage.conf of the session and points the session's environment at
// them.
func (p *Prepared) writeContainersConfig(c *fsview.Containers) error {
	env := envMap(p.opts.environ())
	dir := filepath.Join(p.Dir, containersDir)
	bin := filepath.Join(dir, "bin")
	for _, d := range []string{bin, filepath.Join(dir, "run"), filepath.Join(dir, "tmp"), filepath.Join(dir, "libpod", "tmp")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	for _, tool := range []string{"newuidmap", "newgidmap"} {
		if err := os.Symlink(exe, filepath.Join(bin, tool)); err != nil {
			return err
		}
	}
	cache := env["XDG_CACHE_HOME"]
	if cache == "" {
		cache = filepath.Join(env["HOME"], ".cache")
	}
	graph := filepath.Join(cache, "scrim", "sessions", p.Session.ID, "containers")
	if err := os.MkdirAll(graph, 0o700); err != nil {
		return err
	}
	p.containersRoot = graph
	// The user's own image store is not shared: podman takes a write lock
	// on an additional image store, which a store in use outside refuses.
	storage := storageConf(filepath.Join(dir, "run"), graph)
	conf := containersConf(filepath.Join(dir, "tmp"), filepath.Join(p.Dir, FileBundle))
	if err := os.WriteFile(filepath.Join(dir, "storage.conf"), []byte(storage), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "containers.conf"), []byte(conf), 0o600); err != nil {
		return err
	}
	p.setPlanVar("CONTAINERS_STORAGE_CONF", filepath.Join(dir, "storage.conf"), "podman: the session's own store, removed when the session ends")
	p.setPlanVar("CONTAINERS_CONF_OVERRIDE", filepath.Join(dir, "containers.conf"), "podman: no systemd user manager, scrim's CA in containers")
	p.setPlanVar(fsview.EnvIDMapSocket, c.Socket, "podman: scrim's newuidmap and newgidmap")
	if rt := env["XDG_RUNTIME_DIR"]; rt != "" {
		c.Binds = append(c.Binds, fsview.Bind{Source: filepath.Join(dir, "libpod"), Target: filepath.Join(rt, "libpod")})
	}
	path := bin
	if old := p.planValue("PATH"); old != "" {
		path += string(filepath.ListSeparator) + old
	}
	p.setPlanVar("PATH", path, "scrim's newuidmap and newgidmap first, for podman in the session")
	return nil
}

// storageConf is the session's storage.conf.
func storageConf(runroot, graph string) string {
	return fmt.Sprintf("[storage]\ndriver = \"overlay\"\nrunroot = %s\ngraphroot = %s\n", strconv.Quote(runroot), strconv.Quote(graph))
}

// containersConf is the session's containers.conf override: no systemd
// user manager to talk to, logs and events in files, and scrim's CA bundle
// in every container so TLS clients trust the interception.
func containersConf(tmp, bundle string) string {
	var mounts []string
	for _, dst := range []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"} {
		mounts = append(mounts, strconv.Quote("type=bind,source="+bundle+",destination="+dst+",ro"))
	}
	// http_proxy = false: the session's proxy variables name its own
	// loopback, which a container's network does not reach; the
	// container's connections leave through the session network instead
	// and are redirected to scrim like any other.
	return "[containers]\n" +
		"http_proxy = false\n" +
		"log_driver = \"k8s-file\"\n" +
		"mounts = [" + strings.Join(mounts, ", ") + "]\n" +
		"env = [\"SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt\"]\n\n" +
		"[engine]\n" +
		"cgroup_manager = \"cgroupfs\"\n" +
		"events_logger = \"file\"\n" +
		"tmp_dir = " + strconv.Quote(tmp) + "\n"
}

// removeContainersRoot removes the session's container store. Its files
// belong to subordinate IDs, so it is removed inside podman's user
// namespace.
func (p *Prepared) removeContainersRoot() {
	if p.containersRoot == "" {
		return
	}
	root := p.containersRoot
	p.containersRoot = ""
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if podman, err := exec.LookPath("podman"); err == nil {
		_ = exec.CommandContext(ctx, podman, "unshare", "rm", "-rf", root).Run() //nolint:gosec // podman from PATH, the session's own directory
	}
	if err := os.RemoveAll(root); err != nil && p.opts.Log != nil {
		p.opts.Log.Warn("removing the session's container store failed", "dir", root, "error", err)
	}
}

// setPlanVar sets name in the session's environment, replacing an earlier
// setting.
func (p *Prepared) setPlanVar(name, value, why string) {
	for i, v := range p.Plan.Set {
		if v.Name == name {
			p.Plan.Set[i] = Var{Name: name, Value: value, Why: why}
			return
		}
	}
	p.Plan.Set = append(p.Plan.Set, Var{Name: name, Value: value, Why: why})
}

// planValue is name's value in the session's environment: set by the plan,
// else inherited.
func (p *Prepared) planValue(name string) string {
	for _, v := range p.Plan.Set {
		if v.Name == name && !v.Secret {
			return v.Value
		}
	}
	return envMap(p.opts.environ())[name]
}
