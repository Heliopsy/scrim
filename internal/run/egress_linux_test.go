// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package run

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// TestResolvers: the nameservers of resolv.conf as host:port, the local
// stub when there are none.
func TestResolvers(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(conf, []byte("# comment\nnameserver 10.0.0.1\nnameserver fd00::1\nnameserver bogus\nsearch lan\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, want := resolvers(conf), []string{"10.0.0.1:53", "[fd00::1]:53"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if got, want := resolvers(filepath.Join(dir, "absent")), []string{"127.0.0.53:53"}; !reflect.DeepEqual(got, want) {
		t.Errorf("no resolv.conf: got %q, want %q", got, want)
	}
}

// TestRefusedReply: the reply keeps the query's ID and questions and says
// REFUSED.
func TestRefusedReply(t *testing.T) {
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("value.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	out := refusedReply(dnsmessage.Header{ID: 0x1234, RecursionDesired: true}, []dnsmessage.Question{q})
	var p dnsmessage.Parser
	h, err := p.Start(out)
	if err != nil {
		t.Fatal(err)
	}
	qs, err := p.AllQuestions()
	if err != nil {
		t.Fatal(err)
	}
	if h.ID != 0x1234 || !h.Response || h.RCode != dnsmessage.RCodeRefused || len(qs) != 1 || qs[0].Name.String() != "value.example." {
		t.Errorf("reply %+v %+v", h, qs)
	}
}

// TestContainersConfigFiles: the session's podman uses its own store and
// run directory, no systemd, no proxy variables, and scrim's CA.
func TestContainersConfigFiles(t *testing.T) {
	s := storageConf("/s/run", "/c/containers")
	for _, want := range []string{`runroot = "/s/run"`, `graphroot = "/c/containers"`, `driver = "overlay"`} {
		if !strings.Contains(s, want) {
			t.Errorf("storage.conf lacks %s:\n%s", want, s)
		}
	}
	c := containersConf("/s/tmp", "/s/ca.pem")
	for _, want := range []string{`http_proxy = false`, `cgroup_manager = "cgroupfs"`, `events_logger = "file"`, `tmp_dir = "/s/tmp"`,
		`source=/s/ca.pem,destination=/etc/ssl/certs/ca-certificates.crt,ro`} {
		if !strings.Contains(c, want) {
			t.Errorf("containers.conf lacks %s:\n%s", want, c)
		}
	}
}

// TestSessionListeners: egress and DNS on both halves of loopback, IPv6
// optional, DNS over TCP and UDP, each with its own key.
func TestSessionListeners(t *testing.T) {
	keys := map[string]string{}
	for _, l := range sessionListeners() {
		if _, dup := keys[l.key()]; dup {
			t.Errorf("duplicate key %s", l.key())
		}
		keys[l.key()] = l.role
		if strings.HasPrefix(l.Addr, "[::1]") != l.Optional {
			t.Errorf("%s: optional = %v", l.Addr, l.Optional)
		}
	}
	want := map[string]string{
		"127.0.0.1:1": roleEgress, "127.0.0.1:53": roleDNS, "udp 127.0.0.1:53": roleDNS,
		"[::1]:1": roleEgress, "[::1]:53": roleDNS, "udp [::1]:53": roleDNS,
	}
	if !reflect.DeepEqual(keys, want) {
		t.Errorf("got %v, want %v", keys, want)
	}
}

// TestHostLoopbackPorts: listening sockets on loopback or every address
// count, per family; connected sockets and other addresses do not.
func TestHostLoopbackPorts(t *testing.T) {
	dir := t.TempDir()
	head := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	tcp := head +
		"   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1\n" + // 127.0.0.1:8080
		"   1: 00000000:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 2\n" + // 0.0.0.0:5432
		"   2: 3500007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 3\n" + // 127.0.0.53:53
		"   3: 0101A8C0:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 4\n" + // 192.168.1.1:22
		"   4: 0100007F:2328 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 5\n" // established
	tcp6 := head +
		"   0: 00000000000000000000000001000000:0BB8 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 6\n" + // [::1]:3000
		"   1: 00000000000000000000000000000000:1F40 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 7\n" + // [::]:8000
		"   2: 0000000000000000FFFF00000100007F:1F41 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 8\n" // [::ffff:127.0.0.1]:8001
	if err := os.WriteFile(filepath.Join(dir, "tcp"), []byte(tcp), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tcp6"), []byte(tcp6), 0o600); err != nil {
		t.Fatal(err)
	}
	got := hostLoopbackPorts(dir)
	if fmt.Sprint(got.V4) != "[53 5432 8000 8001 8080]" || fmt.Sprint(got.V6) != "[3000 8000]" {
		t.Errorf("host ports: v4 %v v6 %v", got.V4, got.V6)
	}
}
