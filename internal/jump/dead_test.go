package jump

import (
	"io"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// silent accepts connections and reads them, but never sends or hangs up.
func silent(t *testing.T) string {
	l := listen(t)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
			go io.Copy(io.Discard, c)
		}
	}()
	return l.Addr().String()
}

// forwarding counts the server goroutines still serving a forward.
func forwarding() int {
	buf := make([]byte, 1<<20)
	return strings.Count(string(buf[:runtime.Stack(buf, true)]), "jump.(*Server).forward(")
}

// freezer relays to addr until frozen, then drops everything while leaving both
// connections open, like a client behind a link that has died.
func freezer(t *testing.T, addr string) (string, *atomic.Bool) {
	l := listen(t)
	frozen := &atomic.Bool{}
	go func() {
		a, err := l.Accept()
		if err != nil {
			return
		}
		b, err := net.Dial("tcp", addr)
		if err != nil {
			return
		}
		t.Cleanup(func() { a.Close(); b.Close() })
		relay := func(dst, src net.Conn) {
			buf := make([]byte, 4096)
			for {
				n, err := src.Read(buf)
				if err != nil || frozen.Load() {
					return
				}
				if _, err := dst.Write(buf[:n]); err != nil {
					return
				}
			}
		}
		go relay(a, b)
		go relay(b, a)
	}()
	return l.Addr().String(), frozen
}

func TestClosedChannelReleasesForward(t *testing.T) {
	key := newSigner(t)
	dest := silent(t)
	client, err := dial(startWith(t, key, dest, func(s *Server) { s.maxForwards = 1 }), "alice", key)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	first, err := client.Dial("tcp", dest)
	if err != nil {
		t.Fatal(err)
	}
	first.Close()
	eventually(t, "the forward to be released", func() bool {
		c, err := client.Dial("tcp", dest)
		if err != nil {
			return false
		}
		c.Close()
		return true
	})
}

func TestDisconnectReleasesForward(t *testing.T) {
	key := newSigner(t)
	dest := silent(t)
	client, err := dial(start(t, key, dest), "alice", key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Dial("tcp", dest); err != nil {
		t.Fatal(err)
	}
	client.Close()
	eventually(t, "the forward to be released", func() bool { return forwarding() == 0 })
}

func TestUnresponsiveClientIsDropped(t *testing.T) {
	key := newSigner(t)
	dest := silent(t)
	addr := startWith(t, key, dest, func(s *Server) {
		s.aliveInterval, s.aliveTimeout = 100*time.Millisecond, 500*time.Millisecond
	})
	relay, frozen := freezer(t, addr)
	client, err := dial(relay, "alice", key)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Dial("tcp", dest); err != nil {
		t.Fatal(err)
	}
	// A client that answers is kept.
	time.Sleep(time.Second)
	if forwarding() != 1 {
		t.Fatal("a responsive client was dropped")
	}
	frozen.Store(true)
	eventually(t, "the client to be dropped", func() bool { return forwarding() == 0 })
}
