package jump

import (
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// blackhole is an address whose accept queue is full, so that dials to it hang.
func blackhole(t *testing.T) string {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(fd) })
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Listen(fd, 0); err != nil {
		t.Fatal(err)
	}
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	addr := (&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: sa.(*syscall.SockaddrInet4).Port}).String()
	for range 4 {
		if c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond); err == nil {
			t.Cleanup(func() { c.Close() })
		}
	}
	return addr
}

func TestDisconnectCancelsDials(t *testing.T) {
	key := newSigner(t)
	dest := blackhole(t)
	client, err := dial(start(t, key, dest), "alice", key)
	if err != nil {
		t.Fatal(err)
	}
	for range 4 {
		go client.Dial("tcp", dest)
	}
	eventually(t, "the dials to start", func() bool { return forwarding() == 4 })
	client.Close()
	eventually(t, "the dials to be cancelled", func() bool { return forwarding() == 0 })
}

// A destination that stops sending must still receive what the client sends.
func TestDestinationHalfClose(t *testing.T) {
	key := newSigner(t)
	l := listen(t)
	got := make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.(*net.TCPConn).CloseWrite()
		b, _ := io.ReadAll(c)
		got <- string(b)
	}()
	client, err := dial(start(t, key, l.Addr().String()), "alice", key)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	c, err := client.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("read: %v, want EOF", err)
	}
	if _, err := c.Write([]byte("upload")); err != nil {
		t.Fatal(err)
	}
	c.Close()
	select {
	case s := <-got:
		if s != "upload" {
			t.Errorf("destination received %q", s)
		}
	case <-time.After(3 * time.Second):
		t.Error("destination never saw the end of the upload")
	}
}

// forwardRequest is the payload of a direct-tcpip channel open for dest.
func forwardRequest(t *testing.T, dest string) []byte {
	t.Helper()
	a, err := net.ResolveTCPAddr("tcp", dest)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.Marshal(&struct {
		Host       string
		Port       uint32
		OriginHost string
		OriginPort uint32
	}{a.IP.String(), uint32(a.Port), "x", 1})
}
