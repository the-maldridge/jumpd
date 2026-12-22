package jump

import (
	"bufio"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"
)

// connectFrom opens a connection from a loopback address and reports whether
// the server greeted it, which it only does for connections it admits.
func connectFrom(t *testing.T, ip, addr string) (net.Conn, bool) {
	t.Helper()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}, Timeout: 2 * time.Second}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	banner, err := bufio.NewReader(c).ReadString('\n')
	return c, err == nil && strings.HasPrefix(banner, "SSH-2.0-")
}

func TestStalledLoginsFromOneSource(t *testing.T) {
	addr := start(t, newSigner(t), "")
	for i := range maxPendingPerSource {
		if _, ok := connectFrom(t, "127.0.0.1", addr); !ok {
			t.Fatalf("connection %d refused", i)
		}
	}
	if _, ok := connectFrom(t, "127.0.0.1", addr); ok {
		t.Error("one source exceeded its share")
	}
	if _, ok := connectFrom(t, "127.0.0.2", addr); !ok {
		t.Error("another source is locked out")
	}
}

func TestFullPendingEvictsOldest(t *testing.T) {
	l := listen(t)
	s := New(newSigner(t), oneUser{key: newSigner(t).PublicKey()}, slog.New(slog.DiscardHandler))
	s.pending.total = 2
	go s.Serve(l)

	oldest, ok := connectFrom(t, "127.0.0.1", l.Addr().String())
	if !ok {
		t.Fatal("first connection refused")
	}
	for _, ip := range []string{"127.0.0.2", "127.0.0.3"} {
		if _, ok := connectFrom(t, ip, l.Addr().String()); !ok {
			t.Fatalf("%s refused", ip)
		}
	}
	// The rest of the handshake arrives, then the close.
	oldest.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4096)
	for {
		if _, err := oldest.Read(buf); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Error("oldest connection was not closed")
			}
			return
		}
	}
}

func TestSource(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1:5":          "192.0.2.1",
		"[::ffff:192.0.2.1]:5": "192.0.2.1",
		"[2001:db8:1:2::9]:5":  "2001:db8:1:2::/64",
	} {
		a, err := net.ResolveTCPAddr("tcp", in)
		if err != nil {
			t.Fatal(err)
		}
		if got := source(a); got != want {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
	}
}
