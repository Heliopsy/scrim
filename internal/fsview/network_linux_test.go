// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package fsview

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables"
)

// envNetChild makes the test binary the agent of TestNetworkNamespace: it
// dials each address in the variable's value and prints what came back.
const envNetChild = "SCRIM_FSVIEW_TEST_NET"

// envNetChildWait makes the agent wait a second before dialling, for the
// test to set the host ports.
const envNetChildWait = "SCRIM_FSVIEW_TEST_NET_WAIT"

// netChild dials "tcp:<addr>" and "unix:<path>" targets, one result line
// each: "ok <greeting>" or "fail <error>".
func netChild() int {
	if os.Getenv(envNetChildWait) != "" {
		time.Sleep(time.Second)
	}
	for _, target := range strings.Split(os.Getenv(envNetChild), ",") {
		network, addr, _ := strings.Cut(target, ":")
		c, err := net.DialTimeout(network, addr, 3*time.Second)
		if err != nil {
			fmt.Printf("%s fail %v\n", target, err)
			continue
		}
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if network == "udp" {
			_, _ = c.Write([]byte("ping"))
		}
		line, err := bufio.NewReader(c).ReadString('\n')
		_ = c.Close()
		if err != nil {
			fmt.Printf("%s fail %v\n", target, err)
			continue
		}
		fmt.Printf("%s ok %s", target, line)
	}
	return 0
}

func requireNetns(t *testing.T) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if a := ProbeNetwork(context.Background(), exe); !a.Namespace {
		if os.Getenv("SCRIM_TEST_REQUIRE_USERNS") == "1" {
			t.Fatalf("network namespaces required: %s", a.Reason)
		}
		t.Skipf("no unprivileged network namespace here: %s", a.Reason)
	}
}

// greet serves one line on every connection to ln.
func greet(t *testing.T, ln net.Listener, line string) {
	t.Helper()
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte(line + "\n"))
			_ = c.Close()
		}
	}()
}

// TestNetworkNamespace: an agent in the network namespace reaches the
// address scrim run serves (through the handed-over listener), not another
// loopback listener of the host, and not a masked Unix socket, whether the
// socket itself or its directory is masked.
func TestNetworkNamespace(t *testing.T) {
	requireNetns(t)
	served, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	greet(t, served, "host-side")
	other, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	greet(t, other, "other")
	dir, err := os.MkdirTemp("", "scrim-netns-") // short: Unix socket paths
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	bus := filepath.Join(dir, "bus")
	if err := os.Mkdir(filepath.Join(dir, "podman"), 0o700); err != nil {
		t.Fatal(err)
	}
	podman := filepath.Join(dir, "podman", "podman.sock")
	visible := filepath.Join(dir, "visible")
	for _, p := range []string{bus, podman, visible} {
		ln, err := net.Listen("unix", p)
		if err != nil {
			t.Fatal(err)
		}
		greet(t, ln, "unix")
	}

	exe, _ := os.Executable()
	targets := []string{"tcp:" + served.Addr().String(), "tcp:" + other.Addr().String(), "unix:" + bus, "unix:" + podman, "unix:" + visible}
	cmd := exec.Command(exe)
	cmd.Env = []string{envNetChild + "=" + strings.Join(targets, ",")}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	l, err := Wrap(cmd, exe, nil, &Network{
		Listen: []Listen{{Addr: served.Addr().String()}, {Addr: "[::1]:1", Optional: true}},
		Mask:   []string{bus, filepath.Join(dir, "podman"), filepath.Join(dir, "absent")},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if err := l.Started(); err != nil {
		_ = cmd.Wait()
		t.Fatalf("started: %v\n%s", err, errb.String())
	}
	lns := l.Listeners()
	if len(lns) == 0 || lns[0].Addr != served.Addr().String() {
		t.Fatalf("listeners = %+v", lns)
	}
	for _, ln := range lns {
		greet(t, ln.Listener, "bridged")
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("agent: %v\n%s", err, errb.String())
	}
	got := out.String()
	t.Logf("agent saw:\n%s", got)
	want := map[string]string{
		targets[0]: "ok bridged", // the namespace's own listener, not the host's
		targets[1]: "fail",
		targets[2]: "fail",
		targets[3]: "fail",
		targets[4]: "ok unix",
	}
	for target, prefix := range want {
		if !strings.Contains(got, target+" "+prefix) {
			t.Errorf("%s: want %q", target, prefix)
		}
	}
}

// TestNetworkListenFailsClosed: a listener that cannot be bound inside the
// namespace refuses the start, and the agent never runs.
func TestNetworkListenFailsClosed(t *testing.T) {
	requireNetns(t)
	exe, _ := os.Executable()
	cmd := exec.Command(exe)
	cmd.Env = []string{envNetChild + "=tcp:127.0.0.1:1"}
	var out bytes.Buffer
	cmd.Stdout = &out
	l, err := Wrap(cmd, exe, nil, &Network{Listen: []Listen{{Addr: "192.0.2.1:80"}}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	err = l.Started()
	_ = cmd.Wait()
	if err == nil || !strings.Contains(err.Error(), "192.0.2.1:80") {
		t.Fatalf("want a refusal naming the address, got %v", err)
	}
	if out.Len() != 0 {
		t.Errorf("the agent ran: %q", out.String())
	}
}

// TestNetworkRedirect: with a redirect, a TCP connection to any address
// that is not loopback reaches the egress listener and a DNS query to any
// address (a loopback stub included) the DNS listener; other UDP is
// rejected. Loopback stays the namespace's own: a closed port refuses the
// connection instead of reaching the egress listener, unless the host
// listens on it, when it reaches the egress listener. Without IPv6 an IPv6
// connection fails at once, so clients fall back to IPv4.
func TestNetworkRedirect(t *testing.T) {
	requireNetns(t)
	for _, v6 := range []bool{false, true} {
		t.Run(fmt.Sprintf("ipv6=%v", v6), func(t *testing.T) { testNetworkRedirect(t, v6) })
	}
}

func testNetworkRedirect(t *testing.T, v6 bool) {
	exe, _ := os.Executable()
	targets := []string{"tcp:203.0.113.10:5432", "tcp:[2001:db8::1]:443", "udp:192.0.2.53:53", "udp:192.0.2.53:123",
		"tcp:127.0.0.1:2", "tcp:[::1]:2", "tcp:127.0.0.2:5432", "udp:127.0.0.53:53",
		"tcp:127.0.0.1:5433", "tcp:[::1]:5433", "tcp:[::1]:5434"}
	cmd := exec.Command(exe)
	cmd.Env = []string{envNetChild + "=" + strings.Join(targets, ","), envNetChildWait + "=1"}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	l, err := Wrap(cmd, exe, nil, &Network{
		Listen: []Listen{{Addr: "127.0.0.1:1", Transparent: true}, {Addr: "[::1]:1", Optional: true, Transparent: true},
			{Addr: "127.0.0.1:53", UDP: true}},
		Redirect:  &Redirect{Egress: 1, DNS: 53, IPv6: v6},
		KeeperDir: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if err := l.Started(); err != nil {
		_ = cmd.Wait()
		t.Fatalf("started: %v\n%s", err, errb.String())
	}
	// The host listens on 5433 (both families) and 5434 (IPv6): nothing in
	// the namespace does, so those go to the egress listener.
	if err := l.SetHostPorts(HostPorts{V4: []uint16{5433}, V6: []uint16{5433, 5434}}); err != nil {
		t.Fatalf("host ports: %v", err)
	}
	for _, ln := range l.Listeners() {
		if ln.Packet != nil {
			go func(pc net.PacketConn) {
				buf := make([]byte, 512)
				for {
					_, from, err := pc.ReadFrom(buf)
					if err != nil {
						return
					}
					_, _ = pc.WriteTo([]byte("dns\n"), from)
				}
			}(ln.Packet)
			continue
		}
		greet(t, ln.Listener, "egress")
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("agent: %v\n%s", err, errb.String())
	}
	got := out.String()
	t.Logf("agent saw:\n%s", got)
	want := map[string]string{
		targets[0]:  "ok egress",
		targets[1]:  "fail dial tcp [2001:db8::1]:443: connect: network is unreachable",
		targets[2]:  "ok dns",
		targets[3]:  "fail",
		targets[4]:  "fail dial tcp 127.0.0.1:2: connect: connection refused",
		targets[5]:  "fail dial tcp [::1]:2: connect: connection refused",
		targets[6]:  "fail dial tcp 127.0.0.2:5432: connect: connection refused",
		targets[7]:  "ok dns",
		targets[8]:  "ok egress",
		targets[9]:  "ok egress",
		targets[10]: "ok egress",
	}
	if v6 {
		want[targets[1]] = "ok egress"
	}
	for target, prefix := range want {
		if !strings.Contains(got, target+" "+prefix) {
			t.Errorf("%s: want %q", target, prefix)
		}
	}
}

// TestProbeScrimNetwork: where the network namespace works, its routes and
// nftables redirect install too (CI runs on kernels with nf_tables).
func TestProbeScrimNetwork(t *testing.T) {
	requireNetns(t)
	exe, _ := os.Executable()
	if a := ProbeScrimNetwork(context.Background(), exe); !a.Namespace {
		t.Fatalf("scrim network probe: %s", a.Reason)
	}
}

// envNFTChild makes the test binary the child of TestRedirectReadBack, in a
// network namespace of its own with CAP_NET_ADMIN there.
const envNFTChild = "SCRIM_FSVIEW_TEST_NFT"

// nftChild prints one line per check of the redirect's read-back.
func nftChild() int {
	c, err := nftables.New()
	if err != nil {
		fmt.Printf("conn fail %v\n", err)
		return 0
	}
	report := func(what string, err error) {
		if err != nil {
			fmt.Printf("%s fail %v\n", what, err)
			return
		}
		fmt.Printf("%s ok\n", what)
	}
	// What a batch the kernel dropped leaves: no table at all.
	report("dropped", checkRedirect(c, map[string]int{"redirect": 1}))
	report("install", installRedirect(&Redirect{Egress: 1, DNS: 53}))
	n := len(redirectRules(&Redirect{Egress: 1, DNS: 53}))
	report("short", checkRedirect(c, map[string]int{"redirect": n + 1}))
	return 0
}

// TestRedirectReadBack: installing the redirect reads the table back, and
// a table the kernel did not keep, or kept in part, is an error. The
// netlink library reports success for a batch the kernel aborted when an
// expression's module could not be loaded (the AppArmor VM's kernel without
// nft_reject_inet): the session then had routes and no redirect, and every
// connection out of it hung.
func TestRedirectReadBack(t *testing.T) {
	requireNetns(t)
	exe, _ := os.Executable()
	cmd := exec.Command(exe)
	cmd.Env = []string{envNFTChild + "=1"}
	cmd.SysProcAttr = sysProcAttr(true)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	got := string(out)
	t.Logf("child:\n%s", got)
	for _, want := range []string{
		"dropped fail the kernel did not keep the nftables table (chain redirect:",
		"install ok",
		"short fail the kernel did not keep the nftables table (chain redirect: ",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q", want)
		}
	}
}
