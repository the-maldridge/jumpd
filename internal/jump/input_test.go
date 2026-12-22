package jump

import (
	"bufio"
	"bytes"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// Extended data has no meaning on a forward. If it is not read, the library
// holds up to a whole window of it, at a large cost per tiny packet.
func TestExtendedDataIsDiscarded(t *testing.T) {
	key := newSigner(t)
	dest := target(t)
	client, err := dial(start(t, key, dest), "alice", key)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ch, reqs, err := client.OpenChannel("direct-tcpip", forwardRequest(t, dest))
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	go func() {
		for range reqs {
		}
	}()
	done := make(chan error, 1)
	go func() {
		// More than the window, so this only returns if it is consumed.
		_, err := ch.Stderr().Write(make([]byte, 8<<20))
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("extended data is being buffered")
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// The library quotes what an unauthenticated client offered in its errors.
func TestLogLinesAreBounded(t *testing.T) {
	logs := &lockedBuffer{}
	l := listen(t)
	s := New(newSigner(t), oneUser{key: newSigner(t).PublicKey()}, slog.New(slog.NewTextHandler(logs, nil)))
	go s.Serve(l)

	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "SSH-2.0-x\r\n")
	if _, err := bufio.NewReader(c).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	kexInit := append([]byte{20}, make([]byte, 16)...)
	kexInit = str(kexInit, []byte(strings.Repeat("\x01", 200<<10)))
	for range 9 {
		kexInit = str(kexInit, []byte("x"))
	}
	c.Write(frame(append(kexInit, 0, 0, 0, 0, 0), 8, 0))

	eventually(t, "the failure to be logged", func() bool { return strings.Contains(logs.String(), "login failed") })
	if n := len(logs.String()); n > 2048 {
		t.Errorf("logged %d bytes for one failed login", n)
	}
}
