// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package run

import (
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// dnsAnswer builds a DNS answer for name with the given addresses.
func dnsAnswer(t *testing.T, name string, addrs ...netip.Addr) []byte {
	t.Helper()
	n := dnsmessage.MustNewName(name + ".")
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	if err := b.StartAnswers(); err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		h := dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET, TTL: 60}
		var err error
		if a.Is4() {
			err = b.AResource(h, dnsmessage.AResource{A: a.As4()})
		} else {
			err = b.AAAAResource(h, dnsmessage.AAAAResource{AAAA: a.As16()})
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestSessionNamesOutliveTheDNSAnswer: an address keeps the name the
// session's DNS gave it for as long as the session lives, so a pooled
// connection opened hours after the lookup is still named (and a host grant
// such as connection://github.com:22 still matches it). The memory has no
// clock: before it, names expired 10 minutes after the answer.
func TestSessionNamesOutliveTheDNSAnswer(t *testing.T) {
	s := &sessionNet{names: newNameMemory(0), checked: map[string]bool{}}
	gh := netip.MustParseAddr("140.82.121.4")
	v6 := netip.MustParseAddr("2606:50c0:8000::153")
	s.remember(dnsAnswer(t, "GitHub.com", gh, v6))
	if got := s.nameOf(gh); got != "github.com" {
		t.Errorf("name of %s = %q, want github.com", gh, got)
	}
	if got := s.nameOf(netip.AddrFrom16(gh.As16())); got != "github.com" {
		t.Errorf("name of the v4-mapped address = %q", got)
	}
	if got := s.nameOf(v6); got != "github.com" {
		t.Errorf("name of %s = %q", v6, got)
	}
	// A later answer for the same address names it from then on.
	s.remember(dnsAnswer(t, "lb.github.com", gh))
	if got := s.nameOf(gh); got != "lb.github.com" {
		t.Errorf("after a newer answer: %q", got)
	}
}

// TestNameMemoryIsABoundedLRU: past its cap the memory forgets the address
// used least recently, never more than the cap.
func TestNameMemoryIsABoundedLRU(t *testing.T) {
	n := newNameMemory(3)
	a := func(i byte) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, i}) }
	n.put(a(1), "one.example")
	n.put(a(2), "two.example")
	n.put(a(3), "three.example")
	if n.get(a(1)) != "one.example" { // 1 is now the most recent
		t.Fatal("lost a(1) under the cap")
	}
	n.put(a(4), "four.example") // evicts 2, the least recent
	if got := n.get(a(2)); got != "" {
		t.Errorf("a(2) kept past the cap: %q", got)
	}
	for i, want := range map[byte]string{1: "one.example", 3: "three.example", 4: "four.example"} {
		if got := n.get(a(i)); got != want {
			t.Errorf("a(%d) = %q, want %q", i, got, want)
		}
	}
	n.put(a(3), "renamed.example") // a newer name, no growth
	if n.len() != 3 || n.get(a(3)) != "renamed.example" {
		t.Errorf("len %d, a(3) = %q", n.len(), n.get(a(3)))
	}
	if newNameMemory(0).max != maxSessionNames {
		t.Error("zero cap does not take the default")
	}
}
