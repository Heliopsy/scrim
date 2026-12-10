// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package run

import (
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
