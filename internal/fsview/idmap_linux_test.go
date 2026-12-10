// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package fsview

import (
	"bufio"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestParseRanges: lines are matched by name or numeric ID; malformed
// lines, empty ranges and ranges holding the user's own ID are skipped.
func TestParseRanges(t *testing.T) {
	in := strings.Join([]string{
		"other:200000:65536",
		"alice:100000:65536",
		"1000:300000:1000",
		"alice:bad:10",
		"alice:400000:0",
		"alice:500:1000", // holds 1000, the user's own ID
		"alice:1:2:3",
	}, "\n")
	got := parseRanges(bufio.NewScanner(strings.NewReader(in)), "alice", 1000)
	want := []IDRange{{100000, 65536}, {300000, 1000}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

// TestMapped: a range counts as mapped only when one extent of the map
// holds all of it.
func TestMapped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "uid_map")
	if err := os.WriteFile(path, []byte("         0       1000          1\n    100000     100000      65536\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		ranges []IDRange
		want   bool
	}{
		{[]IDRange{{100000, 65536}}, true},
		{[]IDRange{{100000, 65537}}, false},
		{[]IDRange{{0, 1}, {100000, 10}}, true},
		{[]IDRange{{200000, 1}}, false},
		{nil, true},
	}
	for _, c := range cases {
		if got := Mapped(path, c.ranges); got != c.want {
			t.Errorf("Mapped(%+v) = %v, want %v", c.ranges, got, c.want)
		}
	}
	if Mapped(filepath.Join(t.TempDir(), "absent"), nil) {
		t.Error("an unreadable map counts as mapped")
	}
}

// TestMapArgs: the own ID first, then each range mapped to itself.
func TestMapArgs(t *testing.T) {
	got := mapArgs(1000, []IDRange{{100000, 65536}})
	want := []string{"1000", "1000", "1", "100000", "100000", "65536"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
