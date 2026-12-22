package jump

import (
	"container/list"
	"net"
	"net/netip"
	"slices"
	"sync"
)

const (
	// maxKnownSources is how many addresses that have logged in are
	// remembered, and maxPendingKnown how many of their connections may be
	// waiting to log in.
	maxKnownSources = 256
	maxPendingKnown = 64
)

// pending tracks connections that have not yet logged in, which anyone on the
// network can open. No one source may hold more than perSource of them, and
// when a pool is full its oldest is closed to make room. Sources that have
// logged in before have a pool of their own, so that a flood from strangers,
// however fast, cannot push them out.
type pending struct {
	total     int // strangers
	perSource int

	mu        sync.Mutex
	strangers list.List // of *waiting, oldest first
	trusted   list.List
	sources   map[string]int

	known      map[string]bool
	knownOrder []string // least recently logged in first
}

type waiting struct {
	conn   net.Conn
	source string
	pool   *list.List
}

// source groups addresses that one client can cheaply use: a single IPv4
// address, or an IPv6 /64.
func source(a net.Addr) string {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return a.String()
	}
	addr := ap.Addr().Unmap()
	if addr.Is6() {
		if prefix, err := addr.Prefix(64); err == nil {
			return prefix.String()
		}
	}
	return addr.String()
}

// trust remembers that a has logged in. It is kept only in memory.
func (p *pending) trust(a net.Addr) {
	p.mu.Lock()
	defer p.mu.Unlock()
	src := source(a)
	if p.known == nil {
		p.known = map[string]bool{}
	}
	if p.known[src] {
		i := slices.Index(p.knownOrder, src)
		p.knownOrder = slices.Delete(p.knownOrder, i, i+1)
	}
	p.known[src] = true
	p.knownOrder = append(p.knownOrder, src)
	if len(p.knownOrder) > maxKnownSources {
		delete(p.known, p.knownOrder[0])
		p.knownOrder = slices.Delete(p.knownOrder, 0, 1)
	}
}

// add admits c, returning a function to call once it has logged in or failed.
// It reports false if c's source already holds its share.
func (p *pending) add(c net.Conn) (done func(), ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	src := source(c.RemoteAddr())
	if p.sources[src] >= p.perSource {
		return nil, false
	}
	pool, limit := &p.strangers, p.total
	if p.known[src] {
		pool, limit = &p.trusted, maxPendingKnown
	}
	if pool.Len() >= limit {
		oldest := pool.Front()
		_ = oldest.Value.(*waiting).conn.Close()
		p.remove(oldest)
	}
	if p.sources == nil {
		p.sources = map[string]int{}
	}
	p.sources[src]++
	e := pool.PushBack(&waiting{c, src, pool})
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.remove(e)
	}, true
}

// remove forgets e. It does nothing if e was already evicted.
func (p *pending) remove(e *list.Element) {
	w := e.Value.(*waiting)
	if w.conn == nil {
		return
	}
	w.pool.Remove(e)
	if p.sources[w.source]--; p.sources[w.source] == 0 {
		delete(p.sources, w.source)
	}
	w.conn = nil
}
