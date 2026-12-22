package jump

import (
	"fmt"
	"net"
	"testing"
	"time"
)

// An address that has logged in before must not be pushed out by strangers.
func TestFloodCannotEvictKnownSource(t *testing.T) {
	key := newSigner(t)
	addr := startWith(t, key, "", func(s *Server) { s.pending.total = 2 })
	client, err := dial(addr, "alice", key)
	if err != nil {
		t.Fatal(err)
	}
	client.Close()

	mine, ok := connectFrom(t, "127.0.0.1", addr)
	if !ok {
		t.Fatal("refused")
	}
	for i := range 10 {
		if _, ok := connectFrom(t, fmt.Sprintf("127.0.0.%d", i+2), addr); !ok {
			t.Fatalf("stranger %d refused", i)
		}
	}
	// Read what is left of the handshake: a timeout means still open.
	mine.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 4096)
	for {
		if _, err := mine.Read(buf); err != nil {
			if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
				t.Errorf("connection from a known source was closed: %v", err)
			}
			return
		}
	}
}

func TestKnownSourcesAreBounded(t *testing.T) {
	p := &pending{}
	for i := range maxKnownSources + 10 {
		p.trust(&net.TCPAddr{IP: net.IPv4(10, 0, byte(i>>8), byte(i)), Port: 1})
	}
	if len(p.known) != maxKnownSources || len(p.knownOrder) != maxKnownSources {
		t.Errorf("remembering %d sources", len(p.known))
	}
}
