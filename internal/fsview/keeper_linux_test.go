// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package fsview

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestKeeperExchangeDropsLateReplies: a keeper answer that arrives after
// its request timed out is not taken for the answer to the next request.
// The late answer has no errors; the next request's answer has one, and
// Ensure must see it (a failed re-cover never passes for a success).
func TestKeeperExchangeDropsLateReplies(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	// The parent's end is non-blocking, as in Wrap, so deadlines apply.
	if err := unix.SetNonblock(fds[0], true); err != nil {
		t.Fatal(err)
	}
	parent, child := os.NewFile(uintptr(fds[0]), "keep"), os.NewFile(uintptr(fds[1]), "keep-child")
	defer func() { _ = parent.Close(); _ = child.Close() }()

	// The keeper is slow on the first request, then answers both.
	release := make(chan struct{})
	go func() {
		buf := make([]byte, 4096)
		var ids []uint64
		for range 2 {
			n, err := child.Read(buf)
			if err != nil {
				return
			}
			var req keepRequest
			_ = json.Unmarshal(buf[:n], &req)
			ids = append(ids, req.ID)
			if len(ids) == 1 {
				<-release
			}
		}
		late, _ := json.Marshal(keepReply{ID: ids[0]})
		_, _ = child.Write(late)
		failed, _ := json.Marshal(keepReply{ID: ids[1], Errors: []string{"re-cover failed"}})
		_, _ = child.Write(failed)
	}()

	if _, err := keeperExchange(parent, keepRequest{ID: 1}, 200*time.Millisecond); err == nil {
		t.Fatal("the first request did not time out")
	}
	close(release)
	reply, err := keeperExchange(parent, keepRequest{ID: 2}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if reply.ID != 2 || len(reply.Errors) != 1 {
		t.Fatalf("the second request got %+v, want its own answer with the error", reply)
	}
}
