package jump

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"testing"

	"golang.org/x/crypto/ssh"
)

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type oneUser struct {
	key  ssh.PublicKey
	dest string
}

func (o oneUser) Allowed(user, dest string) bool {
	return user == "alice" && dest == o.dest
}

func (o oneUser) Check(user string, key ssh.PublicKey) error {
	if user == "alice" && bytes.Equal(key.Marshal(), o.key.Marshal()) {
		return nil
	}
	return errors.New("denied")
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// target accepts connections and echoes what it reads.
func target(t *testing.T) string {
	l := listen(t)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
	return l.Addr().String()
}

func start(t *testing.T, user ssh.Signer, allowed string) string {
	l := listen(t)
	s := New(newSigner(t), oneUser{user.PublicKey(), allowed}, slog.New(slog.DiscardHandler))
	go s.Serve(l)
	return l.Addr().String()
}

func dial(addr, user string, key ssh.Signer) (*ssh.Client, error) {
	return ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(key)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	})
}

func TestForwarding(t *testing.T) {
	key := newSigner(t)
	allowed, denied := target(t), target(t)
	client, err := dial(start(t, key, allowed), "alice", key)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	c, err := client.Dial("tcp", allowed)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "ping" {
		t.Fatalf("echo: got %q err=%v", got, err)
	}

	if _, err := client.Dial("tcp", denied); err == nil {
		t.Error("forwarded to a destination that is not allowed")
	}
	if _, err := client.NewSession(); err == nil {
		t.Error("opened a session")
	}
	if _, err := client.Listen("tcp", "127.0.0.1:0"); err == nil {
		t.Error("remote forwarding was accepted")
	}
}

func TestLoginRefused(t *testing.T) {
	key := newSigner(t)
	addr := start(t, key, "")
	if c, err := dial(addr, "alice", newSigner(t)); err == nil {
		c.Close()
		t.Error("wrong key logged in")
	}
	if c, err := dial(addr, "bob", key); err == nil {
		c.Close()
		t.Error("wrong user logged in")
	}
}
