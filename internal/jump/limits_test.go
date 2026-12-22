package jump

import (
	"log/slog"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// startWith starts a server for alice after letting tune change its limits.
func startWith(t *testing.T, user ssh.Signer, allowed string, tune func(*Server)) string {
	t.Helper()
	l := listen(t)
	s := New(newSigner(t), oneUser{user.PublicKey(), allowed}, slog.New(slog.DiscardHandler))
	tune(s)
	go s.Serve(l)
	return l.Addr().String()
}

// eventually retries ok, for state the server updates after the client returns.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for " + what)
		}
	}
}

// usable reports whether the server keeps the connection open.
func usable(c *ssh.Client) bool {
	_, _, err := c.SendRequest("ping", true, nil)
	return err == nil
}

func TestConnectionsPerUser(t *testing.T) {
	key := newSigner(t)
	addr := startWith(t, key, "", func(s *Server) { s.maxConns = 1 })
	first, err := dial(addr, "alice", key)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if !usable(first) {
		t.Fatal("first connection refused")
	}
	if second, err := dial(addr, "alice", key); err == nil {
		defer second.Close()
		if usable(second) {
			t.Error("second connection was kept")
		}
	}
	first.Close()
	eventually(t, "the slot to be freed", func() bool {
		c, err := dial(addr, "alice", key)
		if err != nil {
			return false
		}
		defer c.Close()
		return usable(c)
	})
}

func TestForwardsPerConnection(t *testing.T) {
	key := newSigner(t)
	dest := target(t)
	client, err := dial(startWith(t, key, dest, func(s *Server) { s.maxForwards = 1 }), "alice", key)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	first, err := client.Dial("tcp", dest)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := client.Dial("tcp", dest); err == nil {
		c.Close()
		t.Error("second forward was accepted")
	}
	first.Close()
	eventually(t, "the slot to be freed", func() bool {
		c, err := client.Dial("tcp", dest)
		if err != nil {
			return false
		}
		c.Close()
		return true
	})
}
