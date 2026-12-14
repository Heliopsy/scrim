// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package fsview

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/heliopsy/scrim/internal/apparmor"
)

// HelperName is argv[0] of the scrim executable started to set up the
// namespace view; ProbeName of the one that only checks it can.
const (
	HelperName = "scrim-fsview"
	ProbeName  = "scrim-fsview-probe"
	// KeeperName is the process that stays in the session's namespaces to
	// cover a path again after it was replaced outside the session.
	KeeperName = "scrim-fsview-keeper"
)

// Status bytes on the helper's status pipe: ready is written just before
// the agent is executed (the pipe then closes on exec), failed precedes an
// error message, skipped precedes the target of an entry that no longer
// existed when it was to be mounted, ended by a NUL byte.
const (
	statusReady   = 'R'
	statusFailed  = 'E'
	statusSkipped = 'S'
	probeOK       = "scrim-fsview-ok"
)

// Inherited descriptors in the helper. fdNet, present with a network
// namespace only, is a Unix socket the listening sockets go back on.
const (
	fdSpec   = 3
	fdStatus = 4
	fdNet    = 5
	// fdKeep, present with a view, is the keeper's end of its channel to
	// scrim run; the keeper gets it as descriptor 3.
	fdKeep     = 6
	fdKeeperIn = 3
)

// probeNetArg asks the probe to check the network namespace as well;
// probeRedirectArg also the routes and nftables table of the scrim network.
const (
	probeNetArg      = "net"
	probeRedirectArg = "redirect"
)

// maxListeners bounds the listening sockets one helper hands back.
const maxListeners = 32

// spec is what the helper receives on fdSpec.
type spec struct {
	Path    string   `json:"path"`
	Args    []string `json:"args"`
	Mounts  []mount  `json:"mounts"`
	Network *Network `json:"network,omitempty"`
	// KeepDir, set with a view, starts the keeper; it mounts only sources
	// inside this directory.
	KeepDir string `json:"keep_dir,omitempty"`
	// ReadOnly are directories made read-only, with every mount below
	// them, before the program runs ([WrapReadOnly]); Dir is then entered
	// as its working directory.
	ReadOnly []DirRef `json:"read_only_dirs,omitempty"`
	Dir      *DirRef  `json:"dir,omitempty"`
}

// mount is one bind mount of the namespace view.
type mount struct {
	Source string `json:"source"`
	Target string `json:"target"`
	// ReadOnly remounts the bind read-only (hidden paths, overlays).
	ReadOnly bool `json:"read_only,omitempty"`
}

// mounts turns entries into the mounts of the namespace view: the
// replacement, or the hidden file or directory, over each target.
func (p *Plan) mounts(entries []Entry) []mount {
	out := make([]mount, 0, len(entries))
	for _, e := range entries {
		m := mount{Source: e.Source, Target: e.Target, ReadOnly: e.ReadOnly}
		if e.Hidden() {
			m.Source, m.ReadOnly = filepath.Join(p.dir, hiddenFile), true
			if e.Dir {
				m.Source = filepath.Join(p.dir, hiddenDir)
			}
		}
		out = append(out, m)
	}
	return out
}

// Main runs the helper when this process was started as one, and never
// returns then. Call it first thing in main and in TestMain.
func Main() {
	switch filepath.Base(os.Args[0]) {
	case HelperName:
		os.Exit(helper())
	case ProbeName:
		os.Exit(probe())
	case KeeperName:
		os.Exit(keeper())
	case "newuidmap", "newgidmap":
		if os.Getenv(EnvIDMapSocket) != "" {
			os.Exit(idmapShim())
		}
	}
}

// probe checks it can make the mount tree private and bind-mount a file in
// its new namespace: what the helper does.
func probe() int {
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "making the mount tree private: %v\n", err)
		return 1
	}
	exe, err := os.Executable()
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "%v\n", err)
		return 1
	}
	if err := unix.Mount(exe, exe, "", unix.MS_BIND, ""); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "bind mount: %v\n", err)
		return 1
	}
	if len(os.Args) > 1 && os.Args[1] == probeNetArg {
		if err := loopbackUp(); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "%v\n", err)
			return 1
		}
		fd, err := listenFD(Listen{Addr: "127.0.0.1:0"})
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "%v\n", err)
			return 1
		}
		_ = unix.Close(fd)
		if len(os.Args) > 2 && os.Args[2] == probeRedirectArg {
			if err := installRedirect(&Redirect{Egress: 1, DNS: 53}); err != nil {
				_, _ = fmt.Fprintf(os.Stderr, "installing the session's nftables redirect failed: %v\n", err)
				return 1
			}
			if err := defaultRoutes(true); err != nil {
				_, _ = fmt.Fprintf(os.Stderr, "adding the session's routes failed: %v\n", err)
				return 1
			}
		}
	}
	_, _ = fmt.Fprintln(os.Stdout, probeOK)
	return 0
}

func helper() int {
	statusOut := os.NewFile(fdStatus, "status")
	fail := func(format string, a ...any) int {
		if statusOut != nil {
			_, _ = statusOut.Write(append([]byte{statusFailed}, fmt.Sprintf(format, a...)...))
		}
		return 125
	}
	in := os.NewFile(fdSpec, "spec")
	if in == nil || statusOut == nil {
		return fail("the filesystem view helper was started without its descriptors")
	}
	data, err := io.ReadAll(in)
	_ = in.Close()
	if err != nil {
		return fail("reading the view: %v", err)
	}
	var s spec
	if err := json.Unmarshal(data, &s); err != nil || s.Path == "" || len(s.Args) == 0 {
		return fail("the filesystem view helper got no usable view")
	}
	// The thread that drops the capabilities is the one that executes the
	// agent.
	runtime.LockOSThread()
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fail("making the session's mount tree private failed: %v", err)
	}
	for _, m := range s.Mounts {
		skipped, err := cover(m)
		if err != nil {
			return fail("%v", err)
		}
		if skipped {
			rec := append(append([]byte{statusSkipped}, m.Target...), 0)
			if _, err := statusOut.Write(rec); err != nil {
				return 125
			}
		}
	}
	if s.KeepDir != "" {
		// startKeeper closes the helper's end: the agent never inherits it.
		idmap := ""
		if s.Network != nil && s.Network.Containers != nil {
			idmap = s.Network.Containers.Socket
		}
		if err := startKeeper(s.KeepDir, idmap); err != nil {
			return fail("starting the filesystem view's keeper failed: %v", err)
		}
	}
	if s.Network != nil {
		if msg := network(s.Network); msg != "" {
			return fail("%s", msg)
		}
	}
	for _, d := range s.ReadOnly {
		if err := readOnly(d); err != nil {
			return fail("making %s read-only failed: %v", d.Path, err)
		}
	}
	if s.Dir != nil {
		// The working directory was entered before the mounts; enter it
		// again so it is the read-only one where it lies below one.
		if err := enter(*s.Dir); err != nil {
			return fail("entering %s failed: %v", s.Dir.Path, err)
		}
	}
	// The agent runs with no capability: it cannot unmount the view, and
	// the kernel locks the mounts against a namespace it creates itself.
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil {
		return fail("dropping capabilities failed: %v", err)
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fail("setting no_new_privs failed: %v", err)
	}
	unix.CloseOnExec(fdStatus)
	if _, err := statusOut.Write([]byte{statusReady}); err != nil {
		return 125
	}
	err = unix.Exec(s.Path, s.Args, os.Environ())
	// The ready byte is already written; a second message follows it.
	return fail("starting %s failed: %v", s.Args[0], err)
}

// cover mounts m like bindMount, except that a target which no longer
// exists is skipped (skipped true, err nil): it was removed after the view
// was planned, as build and temporary directories are, and there is nothing
// left to hide. Any other failure is an error, and so is a missing source
// over a target that still exists. A target created again later is a
// covered path that changed, which the keeper covers.
func cover(m mount) (skipped bool, err error) {
	err = bindMount(m)
	if err == nil || !vanished(err) {
		return false, err
	}
	if _, serr := os.Stat(m.Target); serr != nil && vanished(serr) {
		return true, nil
	}
	return false, err
}

// vanished reports whether err says a path, or a directory on it, does not
// exist.
func vanished(err error) bool {
	return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR)
}

// bindMount mounts m.Source over m.Target, read-only when m asks.
func bindMount(m mount) error {
	if err := unix.Mount(m.Source, m.Target, "", unix.MS_BIND, ""); err != nil {
		return fmt.Errorf("mounting the session's view over %s failed: %w", m.Target, err)
	}
	if !m.ReadOnly {
		return nil
	}
	// Keep the flags the kernel locked (nosuid, nodev, ...) and add rdonly.
	flags := uintptr(0)
	var st unix.Statfs_t
	if err := unix.Statfs(m.Target, &st); err == nil {
		for stf, msf := range map[int64]uintptr{unix.ST_NOSUID: unix.MS_NOSUID, unix.ST_NODEV: unix.MS_NODEV,
			unix.ST_NOEXEC: unix.MS_NOEXEC, unix.ST_NOATIME: unix.MS_NOATIME, unix.ST_NODIRATIME: unix.MS_NODIRATIME,
			unix.ST_RELATIME: unix.MS_RELATIME} {
			if st.Flags&stf != 0 {
				flags |= msf
			}
		}
	}
	if err := unix.Mount("", m.Target, "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY|flags, ""); err != nil {
		return fmt.Errorf("making %s read-only in the session's view failed: %w", m.Target, err)
	}
	return nil
}

// readOnly makes d read-only in this mount namespace: a recursive clone of
// the mount tree at d, set read-only throughout, is mounted over d itself.
// Source and target are the descriptor opened and checked here, never the
// path again, so a link swapped in after the check is not followed. The
// read-only flag is locked against a less privileged namespace the program
// creates (mount_setattr and open_tree, Linux 5.12).
func readOnly(d DirRef) error {
	fd, err := openDir(d)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	tree, err := unix.OpenTree(fd, "", unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC|unix.AT_RECURSIVE|unix.AT_EMPTY_PATH)
	if err != nil {
		return fmt.Errorf("cloning the mount: %w", err)
	}
	defer func() { _ = unix.Close(tree) }()
	attr := unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY}
	if err := unix.MountSetattr(tree, "", unix.AT_EMPTY_PATH|unix.AT_RECURSIVE, &attr); err != nil {
		return fmt.Errorf("setting it read-only: %w", err)
	}
	if err := unix.MoveMount(tree, "", fd, "", unix.MOVE_MOUNT_F_EMPTY_PATH|unix.MOVE_MOUNT_T_EMPTY_PATH); err != nil {
		return fmt.Errorf("mounting it: %w", err)
	}
	return nil
}

// The keeper (specs/credential-injection "Covered paths replaced outside the
// session"). A file renamed over a covered path outside the session, as an
// editor saves, or deleted and created again, detaches the session's mount
// on it: the kernel removes mounts on a dentry that is unlinked in another
// mount namespace, and the session would read the new real file. The keeper
// stays in the session's user and mount namespaces with CAP_SYS_ADMIN there
// and mounts the cover again when scrim run asks. It runs detached from the
// agent (its own session, reparented away from the agent), its standard
// streams are /dev/null, it is not dumpable, and the agent cannot ptrace it
// (it holds a capability the agent does not); its channel is held by it and
// scrim run only. When the channel closes it exits.

// keepRequest asks the keeper to make sure each mount covers its target, or
// to replace the host ports of the session network's redirect.
// ID is echoed in the reply, so an answer that arrives after its request
// timed out is never taken for the answer to a later one.
type keepRequest struct {
	ID     uint64  `json:"id"`
	Mounts []mount `json:"mounts,omitempty"`
	// HostPorts, when set, replaces the redirect's host ports.
	HostPorts *HostPorts `json:"host_ports,omitempty"`
}

// keepReply says which mounts of request ID failed, and which targets were
// skipped because they no longer exist.
type keepReply struct {
	ID      uint64   `json:"id"`
	Errors  []string `json:"errors,omitempty"`
	Skipped []string `json:"skipped,omitempty"`
}

// startKeeper starts the keeper in the helper's namespaces, detached: the
// first keeper process starts the second and exits, so the agent (which
// replaces the helper) never has it as a child.
func startKeeper(dir, idmap string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "detach", dir, idmap) //nolint:gosec // scrim's own executable
	cmd.Args[0] = KeeperName
	keep := os.NewFile(fdKeep, "keep")
	if keep == nil {
		return errors.New("the keeper's channel is missing")
	}
	defer func() { _ = keep.Close() }()
	// The keeper must hold nothing else of the helper's: the status pipe
	// held open would keep scrim run waiting for the agent's start.
	closeOnExecExcept(fdKeep)
	cmd.Env = []string{}
	cmd.ExtraFiles = []*os.File{keep}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd.Run()
}

// closeOnExecExcept marks every descriptor above stderr close-on-exec,
// except keep.
func closeOnExecExcept(keep int) {
	des, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return
	}
	for _, de := range des {
		fd, err := strconv.Atoi(de.Name())
		if err != nil || fd <= 2 || fd == keep {
			continue
		}
		unix.CloseOnExec(fd)
	}
}

func keeper() int {
	if len(os.Args) != 4 {
		return 2
	}
	switch os.Args[1] {
	case "detach":
		exe, err := os.Executable()
		if err != nil {
			return 1
		}
		cmd := exec.Command(exe, "serve", os.Args[2], os.Args[3]) //nolint:gosec // scrim's own executable
		cmd.Args[0] = KeeperName
		cmd.Env = []string{}
		closeOnExecExcept(fdKeeperIn)
		cmd.ExtraFiles = []*os.File{os.NewFile(fdKeeperIn, "keep")}
		if err := cmd.Start(); err != nil {
			return 1
		}
		_ = cmd.Process.Release()
		return 0
	case "serve":
		_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
		_ = unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
		if os.Args[3] != "" {
			if err := serveIDMaps(os.Args[3]); err != nil {
				return 1
			}
		}
		serveKeeper(fdKeeperIn, os.Args[2])
		return 0
	}
	return 2
}

func serveKeeper(fd int, dir string) {
	buf := make([]byte, 1<<20)
	for {
		n, err := unix.Read(fd, buf)
		if err == unix.EINTR {
			continue
		}
		if err != nil || n == 0 {
			return
		}
		var req keepRequest
		var reply keepReply
		if err := json.Unmarshal(buf[:n], &req); err != nil {
			reply.Errors = append(reply.Errors, "malformed request")
		}
		reply.ID = req.ID
		if req.HostPorts != nil {
			if err := setHostPorts(req.HostPorts); err != nil {
				reply.Errors = append(reply.Errors, err.Error())
			}
		}
		for _, m := range req.Mounts {
			skipped, err := ensure(m, dir)
			switch {
			case err != nil:
				reply.Errors = append(reply.Errors, err.Error())
			case skipped:
				reply.Skipped = append(reply.Skipped, m.Target)
			}
		}
		out, _ := json.Marshal(reply)
		if _, err := unix.Write(fd, out); err != nil {
			return
		}
	}
}

// ensure mounts m again unless its target already shows its source. A
// target that does not exist, or disappears while it is mounted, has
// nothing to cover; skipped reports it.
func ensure(m mount, dir string) (skipped bool, err error) {
	src := filepath.Clean(m.Source)
	if !filepath.IsAbs(src) || !strings.HasPrefix(src, filepath.Clean(dir)+string(filepath.Separator)) {
		return false, fmt.Errorf("%s: source outside the view's directory", m.Target)
	}
	var ss, ts unix.Stat_t
	if err := unix.Stat(src, &ss); err != nil {
		return false, fmt.Errorf("%s: %w", m.Target, err)
	}
	if err := unix.Stat(m.Target, &ts); err != nil {
		return vanished(err), nil // gone: nothing to cover
	}
	if ss.Dev == ts.Dev && ss.Ino == ts.Ino {
		return false, nil
	}
	if (ss.Mode&unix.S_IFMT == unix.S_IFDIR) != (ts.Mode&unix.S_IFMT == unix.S_IFDIR) {
		// A directory where a file was, or the other way round: cover it
		// with the matching hidden kind instead of failing open.
		hidden := filepath.Join(filepath.Clean(dir), hiddenFile)
		if ts.Mode&unix.S_IFMT == unix.S_IFDIR {
			hidden = filepath.Join(filepath.Clean(dir), hiddenDir)
		}
		return cover(mount{Source: hidden, Target: m.Target, ReadOnly: true})
	}
	return cover(m)
}

// enter makes d the working directory, after checking it is the directory
// the caller resolved.
func enter(d DirRef) error {
	fd, err := openDir(d)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	// Through the path again, so a read-only mount just placed over it is
	// the one entered, then checked once more.
	if err := unix.Chdir(d.Path); err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Stat(".", &st); err != nil {
		return err
	}
	if st.Dev != d.Dev || st.Ino != d.Ino {
		return errors.New("it changed after it was checked")
	}
	return nil
}

// openDir opens d's path and checks it is still the directory the caller
// found there.
func openDir(d DirRef) (int, error) {
	fd, err := unix.Open(d.Path, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	if st.Dev != d.Dev || st.Ino != d.Ino {
		_ = unix.Close(fd)
		return -1, errors.New("it changed after it was checked")
	}
	return fd, nil
}

// network sets up the agent's network namespace: the launcher sockets
// masked, loopback up, the listeners bound and sent back on fdNet. It
// returns why it failed, or "".
func network(n *Network) string {
	for _, m := range n.Mask {
		if err := mask(m); err != nil {
			return fmt.Sprintf("masking %s for the agent failed: %v", m, err)
		}
	}
	if n.Containers != nil {
		// Best effort: without them podman fails in the session, the
		// session itself does not.
		for _, b := range n.Containers.Binds {
			if os.MkdirAll(b.Target, 0o700) == nil {
				_ = unix.Mount(b.Source, b.Target, "", unix.MS_BIND, "")
			}
		}
	}
	if err := loopbackUp(); err != nil {
		return err.Error()
	}
	if n.Redirect != nil {
		// The redirect first: routes without it leave connections hanging.
		if err := installRedirect(n.Redirect); err != nil {
			return fmt.Sprintf("installing the agent's network redirect failed: %v", err)
		}
		if err := defaultRoutes(n.Redirect.IPv6); err != nil {
			return fmt.Sprintf("routing the agent's network namespace through loopback failed: %v", err)
		}
	}
	if len(n.Listen) > maxListeners {
		return fmt.Sprintf("%d listeners asked for, at most %d", len(n.Listen), maxListeners)
	}
	var fds []int
	defer func() {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
	}()
	var bound []Listen
	for _, l := range n.Listen {
		fd, err := listenFD(l)
		if err != nil {
			if l.Optional {
				continue
			}
			return fmt.Sprintf("listening on %s in the agent's network namespace failed: %v", l.Addr, err)
		}
		fds = append(fds, fd)
		bound = append(bound, Listen{Addr: l.Addr, UDP: l.UDP})
	}
	payload, err := json.Marshal(bound)
	if err != nil {
		return err.Error()
	}
	var oob []byte
	if len(fds) > 0 {
		oob = unix.UnixRights(fds...)
	}
	if err := unix.Sendmsg(fdNet, payload, oob, nil, 0); err != nil {
		return fmt.Sprintf("handing the listeners to scrim run failed: %v", err)
	}
	_ = unix.Close(fdNet)
	return ""
}

// mask covers path for the agent: a directory by an empty read-only tmpfs,
// anything else by /dev/null. A path that does not exist is skipped, and so
// is one inside a directory the view already hid (mode 0000): the agent
// cannot reach it either.
func mask(path string) error {
	st, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) || errors.Is(err, unix.ENOTDIR) {
		return nil
	}
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		// Cover what it leads to; a dangling link leads nowhere.
		if path, err = filepath.EvalSymlinks(path); err != nil {
			return nil //nolint:nilerr // nothing to cover
		}
		if st, err = os.Stat(path); err != nil {
			return nil //nolint:nilerr // nothing to cover
		}
	}
	if st.IsDir() {
		return unix.Mount("scrim-masked", path, "tmpfs", unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "size=4k,mode=0500")
	}
	return unix.Mount("/dev/null", path, "", unix.MS_BIND, "")
}

// loopbackUp brings lo up in a new network namespace.
func loopbackUp() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("opening a socket in the agent's network namespace failed: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return fmt.Errorf("reading the loopback interface failed: %w", err)
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP | unix.IFF_RUNNING)
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr); err != nil {
		return fmt.Errorf("bringing the loopback interface up failed: %w", err)
	}
	return nil
}

// listenFD binds and listens on a loopback TCP address.
func listenFD(l Listen) (int, error) {
	ap, err := netAddrPort(l.Addr)
	if err != nil {
		return -1, err
	}
	family := unix.AF_INET6
	var sa unix.Sockaddr = &unix.SockaddrInet6{Port: int(ap.Port()), Addr: ap.Addr().As16()}
	if ap.Addr().Is4() {
		family = unix.AF_INET
		sa = &unix.SockaddrInet4{Port: int(ap.Port()), Addr: ap.Addr().As4()}
	}
	typ := unix.SOCK_STREAM
	if l.UDP {
		typ = unix.SOCK_DGRAM
	}
	fd, err := unix.Socket(family, typ|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	if family == unix.AF_INET6 {
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1)
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
	if l.Transparent {
		level, opt := unix.SOL_IP, unix.IP_TRANSPARENT
		if family == unix.AF_INET6 {
			level, opt = unix.SOL_IPV6, unix.IPV6_TRANSPARENT
		}
		if err := unix.SetsockoptInt(fd, level, opt, 1); err != nil {
			_ = unix.Close(fd)
			return -1, fmt.Errorf("transparent listener: %w", err)
		}
	}
	if err := unix.Bind(fd, sa); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	if l.UDP {
		return fd, nil
	}
	if err := unix.Listen(fd, unix.SOMAXCONN); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// Probe reports whether exe, started as the probe in a new user and mount
// namespace, can set up the view on this host.
func Probe(ctx context.Context, exe string) Availability {
	return probeWith(ctx, exe, false)
}

// ProbeNetwork reports whether exe can also start the agent in a network
// namespace of its own with loopback up (run.network: proxy-only).
func ProbeNetwork(ctx context.Context, exe string) Availability {
	return probeWith(ctx, exe, true)
}

// ProbeScrimNetwork is ProbeNetwork for the scrim network: the namespace
// also gets its routes over loopback and the nftables redirect, which a
// kernel without nf_tables refuses.
func ProbeScrimNetwork(ctx context.Context, exe string) Availability {
	return probeWith(ctx, exe, true, probeRedirectArg)
}

func probeWith(ctx context.Context, exe string, withNet bool, extra ...string) Availability {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var out, errb bytes.Buffer
	cmd := exec.CommandContext(ctx, exe) //nolint:gosec // scrim's own executable
	cmd.Args = []string{ProbeName}
	if withNet {
		cmd.Args = append(cmd.Args, probeNetArg)
		cmd.Args = append(cmd.Args, extra...)
	}
	cmd.Env = []string{}
	cmd.Stdout, cmd.Stderr = &out, &errb
	cmd.SysProcAttr = sysProcAttr(withNet)
	err := cmd.Run()
	if err == nil && strings.TrimSpace(out.String()) == probeOK {
		return Availability{Namespace: true}
	}
	reason := strings.TrimSpace(errb.String())
	switch {
	case err != nil && reason == "":
		reason = err.Error()
	case err == nil:
		reason = "the probe did not run as the filesystem view helper"
	}
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EINVAL) {
		reason = "creating a user namespace is not allowed: " + reason
	}
	return unavailable(reason, permissionDenied(err, errb.String()), apparmor.Host{}, exe)
}

// permissionDenied reports whether the probe failed for lack of
// permission: the clone or the ID mapping refused, or a mount in the new
// namespace denied.
func permissionDenied(err error, stderr string) bool {
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		return true
	}
	s := strings.ToLower(stderr)
	return strings.Contains(s, "permission denied") || strings.Contains(s, "operation not permitted")
}

// unavailable is the Availability of a failed probe: the reason with its
// cause, and the fix when the cause is a seccomp filter or the AppArmor
// restriction.
func unavailable(reason string, denied bool, h apparmor.Host, exe string) Availability {
	if seccompBlocksNamespaces() {
		return Availability{Reason: reason + " (" + seccompCause + ")", Fix: seccompFix(), Seccomp: true}
	}
	if denied {
		if d, err := h.Diagnose(exe); err == nil {
			return Availability{Reason: reason + " (" + d.Cause + ")", Fix: d.Fix}
		}
	}
	if b, err := os.ReadFile("/proc/sys/user/max_user_namespaces"); err == nil && strings.TrimSpace(string(b)) == "0" {
		return Availability{Reason: reason + " (user.max_user_namespaces=0)"}
	}
	if b, err := os.ReadFile("/proc/sys/kernel/unprivileged_userns_clone"); err == nil && strings.TrimSpace(string(b)) == "0" {
		return Availability{Reason: reason + " (kernel.unprivileged_userns_clone=0)"}
	}
	return Availability{Reason: reason}
}

func sysProcAttr(withNet bool) *syscall.SysProcAttr {
	return sysProcAttrFor(withNet, false)
}

// sysProcAttrFor is sysProcAttr; with subordinate set, the user namespace
// is created without ID maps, which scrim run writes with the host's
// newuidmap and newgidmap before the helper reads its spec, and the helper
// (and so the keeper) also holds CAP_SETUID and CAP_SETGID to write the
// maps of user namespaces the session creates.
func sysProcAttrFor(withNet, subordinate bool) *syscall.SysProcAttr {
	uid, gid := os.Getuid(), os.Getgid()
	a := &syscall.SysProcAttr{
		Cloneflags:                 syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
		UidMappings:                []syscall.SysProcIDMap{{ContainerID: uid, HostID: uid, Size: 1}},
		GidMappings:                []syscall.SysProcIDMap{{ContainerID: gid, HostID: gid, Size: 1}},
		GidMappingsEnableSetgroups: false,
		AmbientCaps:                []uintptr{unix.CAP_SYS_ADMIN},
		// The helper execs the agent, which keeps this: a session whose
		// scrim run is gone has lost its bridges and its way out, so it
		// ends instead of hanging on connections nothing serves.
		Pdeathsig: syscall.SIGKILL,
	}
	if withNet {
		a.Cloneflags |= syscall.CLONE_NEWNET
		a.AmbientCaps = append(a.AmbientCaps, unix.CAP_NET_ADMIN, unix.CAP_NET_BIND_SERVICE)
	}
	if subordinate {
		a.UidMappings, a.GidMappings = nil, nil
		a.AmbientCaps = append(a.AmbientCaps, unix.CAP_SETUID, unix.CAP_SETGID)
	}
	return a
}

// Launch is a command wrapped by [Wrap].
type Launch struct {
	mu           sync.Mutex // the keeper's channel and skipped
	keepID       uint64     // the last request sent to the keeper
	cmd          *exec.Cmd
	data         []byte      // the spec, written by Started when maps come first
	containers   *Containers // ID maps Started writes first
	spec, status *os.File    // the parent's ends
	net          *os.File    // the parent's end of fdNet, with a network
	keep         *os.File    // the parent's end of the keeper's channel, with a view
	plan         *Plan
	child        []*os.File
	listeners    []Listener
	skipped      []string // targets not mounted because they were gone
}

// Wrap turns cmd (Path the resolved agent, Args its command line) into a
// start of the helper exe in a new user and mount namespace, which mounts
// the plan's entries and then executes the agent in place. With n, the
// namespace has its own network as well (see [Network]). p may be nil when
// n is not. Call Started right after cmd.Start, and Close when done.
func Wrap(cmd *exec.Cmd, exe string, p *Plan, n *Network) (*Launch, error) {
	if n == nil && (p == nil || p.Mode != ModeNamespace) {
		return nil, errors.New("the plan is not a namespace view")
	}
	if p != nil && p.Mode != ModeNamespace {
		p = nil
	}
	s := spec{Path: cmd.Path, Args: cmd.Args, Network: n}
	if p != nil {
		s.Mounts = p.mounts(p.Entries)
		s.KeepDir = p.dir
	} else if n != nil && n.KeeperDir != "" {
		s.KeepDir = n.KeeperDir
	}
	var containers *Containers
	if n != nil {
		containers = n.Containers
	}
	l, err := launch(cmd, exe, s, n != nil, s.KeepDir != "", p, containers)
	if err != nil {
		return nil, err
	}
	cmd.SysProcAttr = sysProcAttrFor(n != nil, containers != nil)
	return l, nil
}

// launch hands s to the helper on a pipe and points cmd at the helper. With
// p it also opens the keeper's channel.
func launch(cmd *exec.Cmd, exe string, s spec, withNet, keep bool, p *Plan, containers *Containers) (*Launch, error) {
	data, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	specR, specW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	statusR, statusW, err := os.Pipe()
	if err != nil {
		_ = specR.Close()
		_ = specW.Close()
		return nil, err
	}
	l := &Launch{cmd: cmd, containers: containers, spec: specW, status: statusR, child: []*os.File{specR, statusW}}
	if len(cmd.ExtraFiles) > 0 {
		l.Close()
		return nil, errors.New("the filesystem view cannot wrap a command with extra descriptors")
	}
	if withNet {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			l.Close()
			return nil, fmt.Errorf("creating the listener channel failed: %w", err)
		}
		l.net = os.NewFile(uintptr(fds[0]), "net")
		l.child = append(l.child, os.NewFile(uintptr(fds[1]), "net-child"))
	}
	if keep {
		if !withNet {
			l.child = append(l.child, nil) // no fdNet
		}
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
		if err != nil {
			l.Close()
			return nil, fmt.Errorf("creating the keeper's channel failed: %w", err)
		}
		if err := unix.SetNonblock(fds[1], false); err != nil {
			l.Close()
			return nil, err
		}
		l.keep = os.NewFile(uintptr(fds[0]), "keep")
		l.plan = p
		l.child = append(l.child, os.NewFile(uintptr(fds[1]), "keep-child"))
	}
	if containers == nil {
		go l.writeSpec(data)
	} else {
		l.data = data
	}
	cmd.Path, cmd.Args = exe, []string{HelperName}
	cmd.ExtraFiles = l.child
	return l, nil
}

// WrapReadOnly turns cmd into a start of the helper exe in a mount
// namespace of its own, which makes dirs read-only, enters dir when it is
// set, and then executes cmd's program in place with no capabilities. The
// rest of the file system is unchanged. cmd keeps its process attributes
// (process group, credentials, parent-death signal). When scrim is root or
// cmd switches users, the namespace is a mount namespace of the initial
// user namespace, set up by the helper as cmd's user holding CAP_SYS_ADMIN
// until it executes the program; otherwise it is a user and mount
// namespace that maps only scrim's own user, as for [Wrap]. Call Started
// right after cmd.Start, and Close when done.
func WrapReadOnly(cmd *exec.Cmd, exe string, dirs []DirRef, dir *DirRef) (*Launch, error) {
	if len(dirs) == 0 {
		return nil, errors.New("no read-only directories")
	}
	a := syscall.SysProcAttr{}
	if cmd.SysProcAttr != nil {
		a = *cmd.SysProcAttr
	}
	a.Cloneflags |= syscall.CLONE_NEWNS
	a.AmbientCaps = append(a.AmbientCaps, unix.CAP_SYS_ADMIN)
	if a.Credential == nil && os.Geteuid() != 0 {
		userns := sysProcAttr(false)
		a.Cloneflags |= userns.Cloneflags
		a.UidMappings, a.GidMappings, a.GidMappingsEnableSetgroups = userns.UidMappings, userns.GidMappings, false
	}
	l, err := launch(cmd, exe, spec{Path: cmd.Path, Args: cmd.Args, ReadOnly: dirs, Dir: dir}, false, false, nil, nil)
	if err != nil {
		return nil, err
	}
	cmd.SysProcAttr = &a
	return l, nil
}

// Started waits until the helper executed the agent, or returns why it did
// not.
func (l *Launch) Started() error {
	for _, f := range l.child {
		_ = f.Close()
	}
	l.child = nil
	if l.containers != nil {
		if err := writeIDMaps(l.cmd.Process.Pid, l.containers); err != nil {
			_ = l.spec.Close()
			_ = l.status.Close()
			return err
		}
		l.writeSpec(l.data)
	}
	b, err := io.ReadAll(l.status)
	_ = l.status.Close()
	if err != nil {
		return fmt.Errorf("reading the filesystem view helper's status: %w", err)
	}
	for len(b) > 0 && b[0] == statusSkipped {
		end := bytes.IndexByte(b, 0)
		if end < 0 {
			return errors.New("the filesystem view helper sent a malformed status")
		}
		l.mu.Lock()
		l.skipped = append(l.skipped, string(b[1:end]))
		l.mu.Unlock()
		b = b[end+1:]
	}
	switch {
	case len(b) == 0:
		return errors.New("the filesystem view helper did not run (the executable does not call fsview.Main)")
	case b[0] == statusReady && len(b) == 1:
		if l.net != nil {
			return l.receive()
		}
		return nil
	case b[0] == statusReady:
		b = b[1:]
	}
	return errors.New(strings.TrimPrefix(string(b), string(rune(statusFailed))))
}

// writeSpec hands the spec to the helper and closes the pipe.
func (l *Launch) writeSpec(data []byte) {
	_, _ = l.spec.Write(data)
	_ = l.spec.Close()
}

// receive takes the listening sockets the helper sent before it executed
// the agent. The message is already queued: it never waits.
func (l *Launch) receive() error {
	buf := make([]byte, 64*1024)
	oob := make([]byte, unix.CmsgSpace(4*maxListeners))
	n, oobn, _, _, err := unix.Recvmsg(int(l.net.Fd()), buf, oob, unix.MSG_DONTWAIT|unix.MSG_CMSG_CLOEXEC)
	if err != nil {
		return fmt.Errorf("the helper handed over no listeners for the agent's network namespace: %w", err)
	}
	var fds []int
	if oobn > 0 {
		msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
		if err != nil {
			return fmt.Errorf("reading the listeners: %w", err)
		}
		for _, m := range msgs {
			got, err := unix.ParseUnixRights(&m)
			if err != nil {
				return fmt.Errorf("reading the listeners: %w", err)
			}
			fds = append(fds, got...)
		}
	}
	var addrs []Listen
	if err := json.Unmarshal(buf[:n], &addrs); err != nil || len(addrs) != len(fds) {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
		return errors.New("the helper handed over a malformed listener list")
	}
	for i, fd := range fds {
		f := os.NewFile(uintptr(fd), "listener")
		got := Listener{Addr: addrs[i].Addr}
		var err error
		if addrs[i].UDP {
			got.Packet, err = net.FilePacketConn(f)
		} else {
			got.Listener, err = net.FileListener(f)
		}
		_ = f.Close()
		if err != nil {
			for _, fd := range fds[i+1:] {
				_ = unix.Close(fd)
			}
			return fmt.Errorf("using the listener for %s: %w", addrs[i].Addr, err)
		}
		l.listeners = append(l.listeners, got)
	}
	return nil
}

// Listeners are the listening sockets bound inside the agent's network
// namespace, valid after Started returned nil. Close closes them.
func (l *Launch) Listeners() []Listener { return l.listeners }

// Ensure asks the keeper to cover each entry's target again if it no longer
// shows the view (it was replaced outside the session), and waits for the
// answer. It fails when the session has no keeper or the keeper is gone.
func (l *Launch) Ensure(entries []Entry) error {
	if l.keep == nil || l.plan == nil {
		return errors.New("the session's view has no keeper")
	}
	if len(entries) == 0 {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.keepID++
	reply, err := keeperExchange(l.keep, keepRequest{ID: l.keepID, Mounts: l.plan.mounts(entries)}, keeperTimeout)
	if err != nil {
		return err
	}
	l.skipped = append(l.skipped, reply.Skipped...)
	if len(reply.Errors) > 0 {
		return errors.New(strings.Join(reply.Errors, "; "))
	}
	return nil
}

// Skipped returns the covered targets not mounted, at the start or by
// Ensure, because they no longer existed, and forgets them.
func (l *Launch) Skipped() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.skipped
	l.skipped = nil
	return out
}

// SetHostPorts replaces the loopback ports of the host that the session
// network's redirect sends to the egress listener when nothing in the
// session serves them. It fails when the session has no keeper or the
// keeper is gone; the ports set before stay.
func (l *Launch) SetHostPorts(p HostPorts) error {
	if l.keep == nil {
		return errors.New("the session has no keeper")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.keepID++
	reply, err := keeperExchange(l.keep, keepRequest{ID: l.keepID, HostPorts: &p}, keeperTimeout)
	if err != nil {
		return err
	}
	if len(reply.Errors) > 0 {
		return errors.New(strings.Join(reply.Errors, "; "))
	}
	return nil
}

// keeperTimeout is how long Ensure waits for the keeper's answer.
var keeperTimeout = 10 * time.Second

// keeperExchange sends req on the keeper's channel and waits for the reply
// that carries req's ID. Replies to earlier requests that timed out are
// read and dropped: a late answer, an empty error list included, must
// never pass for this request's.
func keeperExchange(keep *os.File, req keepRequest, timeout time.Duration) (keepReply, error) {
	data, err := json.Marshal(req)
	if err != nil {
		return keepReply{}, err
	}
	_ = keep.SetDeadline(time.Now().Add(timeout))
	if _, err := keep.Write(data); err != nil {
		return keepReply{}, fmt.Errorf("the filesystem view's keeper is gone: %w", err)
	}
	buf := make([]byte, 64*1024)
	for {
		n, err := keep.Read(buf)
		if err != nil {
			return keepReply{}, fmt.Errorf("the filesystem view's keeper did not answer: %w", err)
		}
		var reply keepReply
		if err := json.Unmarshal(buf[:n], &reply); err != nil {
			return keepReply{}, errors.New("the filesystem view's keeper sent a malformed answer")
		}
		if reply.ID == req.ID {
			return reply, nil
		}
	}
}

// Close releases the descriptors and closes the listeners.
func (l *Launch) Close() {
	for _, f := range append(l.child, l.spec, l.status, l.net, l.keep) {
		if f != nil {
			_ = f.Close()
		}
	}
	for _, ln := range l.listeners {
		if ln.Listener != nil {
			_ = ln.Listener.Close()
		}
		if ln.Packet != nil {
			_ = ln.Packet.Close()
		}
	}
	l.child, l.listeners = nil, nil
}

// netAddrPort parses an IP host:port.
func netAddrPort(addr string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("%q is not an IP address and port: %w", addr, err)
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
}

// seccompCause names a seccomp filter as the reason the namespaces are
// unavailable.
const seccompCause = "a seccomp filter refuses new namespaces, as the default profiles of Docker and containerd do " +
	"for a container without CAP_SYS_ADMIN"

// seccompBlocksNamespaces reports whether a seccomp filter on this process
// refuses clone with CLONE_NEWUSER, as Docker's default profile does for a
// container without CAP_SYS_ADMIN (and containerd's RuntimeDefault, which
// is derived from it). CLONE_NEWUSER with CLONE_FS is invalid, and the
// kernel answers EINVAL before any permission or namespace check, so the
// call never creates a process; any other answer came from the filter.
// Filters are inherited, so the probe's child had the same one.
var seccompBlocksNamespaces = func() bool {
	_, _, e := unix.RawSyscall6(unix.SYS_CLONE, unix.CLONE_NEWUSER|unix.CLONE_FS, 0, 0, 0, 0, 0)
	return e != 0 && e != unix.EINVAL
}

// seccompFix is the fix for a seccomp filter that refuses namespaces: in
// a container, a profile that allows them; elsewhere, starting outside the
// sandbox or service that applies the filter.
func seccompFix() string {
	if inContainer() {
		return "run the container under a seccomp profile that allows user, mount and network namespaces: " +
			"podman's default profile does, Docker's and containerd's (Kubernetes RuntimeDefault) do not; " +
			"pass one that does with --security-opt seccomp=<file> or a Localhost seccompProfile, " +
			"see docs/install.md, \"Containers: seccomp and the namespace view\""
	}
	return "start scrim run outside the sandbox or service whose seccomp filter refuses namespaces " +
		"(for example systemd's RestrictNamespaces=), or allow user, mount and network namespaces in it"
}

// inContainer reports whether scrim runs in a container: podman's and
// Docker's marker files, or a Kubernetes pod's environment.
var inContainer = func() bool {
	for _, f := range []string{"/run/.containerenv", "/.dockerenv"} {
		if _, err := os.Stat(f); err == nil {
			return true
		}
	}
	return os.Getenv("KUBERNETES_SERVICE_HOST") != ""
}
