// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package mcpbroker

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/heliopsy/scrim/internal/testing/fakemcp"
)

// envReadEnviron makes the test binary read /proc/<pid>/environ and print
// "read" when it holds the fake server's token variable, else "denied".
const envReadEnviron = "SCRIM_TEST_READ_ENVIRON"

func readEnviron(pid string) int {
	b, err := os.ReadFile("/proc/" + pid + "/environ")
	if err == nil && strings.Contains(string(b), fakemcp.EnvToken+"=") {
		_, _ = os.Stdout.WriteString("read\n")
	} else {
		_, _ = os.Stdout.WriteString("denied\n")
	}
	return 0
}

// serverPID asks the fake server for its pid and uid.
func serverPID(t *testing.T, c *client) (int, string) {
	t.Helper()
	text := resultText(t, c.call(1, "tools/call", "whoami"))
	_, after, _ := strings.Cut(text, "pid=")
	pid, err := strconv.Atoi(strings.Fields(after)[0])
	if err != nil {
		t.Fatalf("whoami: %q", text)
	}
	_, uid, _ := strings.Cut(text, "uid=")
	return pid, strings.Fields(uid)[0]
}

// reader runs the environ check as a process of the session: with attr's
// credentials or namespaces.
func reader(t *testing.T, pid int, attr *syscall.SysProcAttr) (string, error) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self) // #nosec G204 -- the test binary
	cmd.Env = []string{envReadEnviron + "=" + strconv.Itoa(pid)}
	cmd.SysProcAttr = attr
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

// TestSameUserServerEnviron pins what docs/limitations.md says about a
// server that runs as the agent's own user (as: scrim, with scrim under that
// user): a process of that user in the server's user namespace reads the
// server's environment from /proc, and one inside a user namespace of its
// own (what the namespace view and the proxy-only network give the session)
// does not, because the kernel's ptrace check for /proc/<pid>/environ wants
// the same user namespace or CAP_SYS_PTRACE in the server's. If this test
// fails, the docs are wrong.
func TestSameUserServerEnviron(t *testing.T) {
	r := newBroker(t, nil, "")
	c := r.connect(t, session("s-env"), "fake")
	pid, _ := serverPID(t, c)
	if got, err := reader(t, pid, nil); err != nil || got != "read" {
		t.Fatalf("a same-user process sharing the server's user namespace got %q, %v; update docs/limitations.md", got, err)
	}
	uid, gid := os.Getuid(), os.Getgid()
	got, err := reader(t, pid, &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: uid, HostID: uid, Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: gid, HostID: gid, Size: 1}},
	})
	if err != nil {
		t.Skipf("user namespaces are not available here: %v", err)
	}
	if got != "denied" {
		t.Fatalf("a same-user process in a user namespace of its own got %q reading the server's environment; update docs/limitations.md", got)
	}
}

// TestSeparateUserServer runs the broker as root with as: exec-user, the
// way a system service runs it: the server runs as exec.user and a process
// of the calling agent's user cannot read its environment. It needs root,
// so it runs in a container (test/exec/separate-user.sh); elsewhere it is
// skipped.
func TestSeparateUserServer(t *testing.T) {
	execUID, agentUID := os.Getenv("SCRIM_TEST_EXEC_UID"), os.Getenv("SCRIM_TEST_AGENT_UID")
	if os.Geteuid() != 0 || execUID == "" || agentUID == "" {
		t.Skip("needs root and SCRIM_TEST_EXEC_UID, SCRIM_TEST_AGENT_UID; run test/exec/separate-user.sh")
	}
	auid, _ := strconv.Atoi(agentUID)
	r := newBrokerAs(t, nil, "", AsExecUser, execUID)
	caller := session("s-sep")
	caller.Peer.UID = uint32(auid) //nolint:gosec // test
	c := r.connect(t, caller, "fake")
	pid, uid := serverPID(t, c)
	if uid != execUID {
		t.Fatalf("the server runs as uid %s, want exec.user %s", uid, execUID)
	}
	got, err := reader(t, pid, &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(auid), Gid: uint32(auid), Groups: []uint32{}}}) //nolint:gosec // test
	if err != nil {
		t.Fatal(err)
	}
	if got != "denied" {
		t.Fatalf("the agent's user read the server's environment: %q", got)
	}
}
