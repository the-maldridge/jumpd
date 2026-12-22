package jump

import (
	"container/list"
	"net"
	"net/netip"
	"sync"
)

// pending tracks connections that have not yet logged in, which anyone on the
// network can open. No one source may hold more than perSource of them, and
// when total are held the oldest is closed to make room, so that stalling
// clients cannot keep out one that logs in promptly.
type pending struct {
	total     int
	perSource int

	mu      sync.Mutex
	order   list.List // of *waiting, oldest first
	sources map[string]int
}

type waiting struct {
	conn   net.Conn
	source string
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

// add admits c, returning a function to call once it has logged in or failed.
// It reports false if c's source already holds its share.
func (p *pending) add(c net.Conn) (done func(), ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	src := source(c.RemoteAddr())
	if p.sources[src] >= p.perSource {
		return nil, false
	}
	if p.order.Len() >= p.total {
		oldest := p.order.Front()
		_ = oldest.Value.(*waiting).conn.Close()
		p.remove(oldest)
	}
	if p.sources == nil {
		p.sources = map[string]int{}
	}
	p.sources[src]++
	e := p.order.PushBack(&waiting{c, src})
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
	p.order.Remove(e)
	if p.sources[w.source]--; p.sources[w.source] == 0 {
		delete(p.sources, w.source)
	}
	w.conn = nil
}
