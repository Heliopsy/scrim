// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"container/list"
	"net/netip"
	"sync"
)

// maxSessionNames bounds how many addresses a session's DNS names are kept
// for. Past it the address looked up least recently is forgotten first.
const maxSessionNames = 16384

// nameMemory maps addresses to the name the session's DNS last gave them,
// for as long as the session lives (specs/interception "Session DNS"). It
// does not follow the answers' TTLs: an agent's HTTP and ssh clients keep
// connections and resolved addresses far longer than a DNS answer lives, and
// a connection named by its bare IP no longer matches a host grant. A newer
// answer for an address replaces its name; the memory is a bounded LRU.
type nameMemory struct {
	mu  sync.Mutex
	max int
	m   map[netip.Addr]*list.Element
	lru list.List // of *nameEntry, most recent first
}

type nameEntry struct {
	addr netip.Addr
	name string
}

func newNameMemory(maxEntries int) *nameMemory {
	if maxEntries <= 0 {
		maxEntries = maxSessionNames
	}
	return &nameMemory{max: maxEntries, m: map[netip.Addr]*list.Element{}}
}

// put names a.
func (n *nameMemory) put(a netip.Addr, name string) {
	a = a.Unmap()
	n.mu.Lock()
	defer n.mu.Unlock()
	if e, ok := n.m[a]; ok {
		e.Value.(*nameEntry).name = name
		n.lru.MoveToFront(e)
		return
	}
	n.m[a] = n.lru.PushFront(&nameEntry{addr: a, name: name})
	for n.lru.Len() > n.max {
		last := n.lru.Back()
		n.lru.Remove(last)
		delete(n.m, last.Value.(*nameEntry).addr)
	}
}

// get is the name last given to a, or "".
func (n *nameMemory) get(a netip.Addr) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	e, ok := n.m[a.Unmap()]
	if !ok {
		return ""
	}
	n.lru.MoveToFront(e)
	return e.Value.(*nameEntry).name
}

// len is how many addresses are named.
func (n *nameMemory) len() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.lru.Len()
}
