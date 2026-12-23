package jump

import (
	"io"
	"log/slog"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"jumpd/internal/config"
	"jumpd/internal/users"
)

// forger offers one key and signs as something else would, which is all that
// somebody who has only seen a public key can do.
type forger struct {
	public ssh.PublicKey
	sign   func(io.Reader, []byte) (*ssh.Signature, error)
	signed *int
}

func (f forger) PublicKey() ssh.PublicKey { return f.public }

func (f forger) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	*f.signed++
	return f.sign(r, data)
}

// Which keys may log in is no secret, so jumpd rests on the library checking
// that the client holds the private half.
func TestSignatureRequired(t *testing.T) {
	key, other := newSigner(t), newSigner(t)
	addr := start(t, key, "")
	for name, sign := range map[string]func(io.Reader, []byte) (*ssh.Signature, error){
		"signed by another key": other.Sign,
		"signed over other data": func(r io.Reader, data []byte) (*ssh.Signature, error) {
			return key.Sign(r, append([]byte("x"), data...))
		},
		"empty signature": func(io.Reader, []byte) (*ssh.Signature, error) {
			return &ssh.Signature{Format: ssh.KeyAlgoED25519}, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			signed := 0
			c, err := dial(addr, "alice", forger{key.PublicKey(), sign, &signed})
			if err == nil {
				c.Close()
				t.Fatal("logged in without the private key")
			}
			// Otherwise the server never had a signature to refuse.
			if signed == 0 {
				t.Fatalf("no signature was sent: %v", err)
			}
		})
	}
}

func TestOnlyPublicKeys(t *testing.T) {
	addr := start(t, newSigner(t), "")
	// The client only tries methods the server says it will take.
	var tried []string
	c, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            "alice",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Auth: []ssh.AuthMethod{
			ssh.PasswordCallback(func() (string, error) {
				tried = append(tried, "password")
				return "secret", nil
			}),
			ssh.KeyboardInteractive(func(string, string, []string, []bool) ([]string, error) {
				tried = append(tried, "keyboard-interactive")
				return nil, nil
			}),
		},
	})
	if err == nil {
		c.Close()
		t.Fatal("logged in without a key")
	}
	if len(tried) != 0 {
		t.Errorf("the server offered %v", tried)
	}
}

// A connection is withdrawn according to the key that proved itself, not one
// that was only offered earlier on the same connection.
func TestRecheckUsesAuthenticatedKey(t *testing.T) {
	offered, proved, spare := newSigner(t), newSigner(t), newSigner(t)
	cfg := &config.Config{
		Destinations: map[string][]string{"there": {"127.0.0.1:1"}},
		Users:        map[string]config.User{},
	}
	keys := func(signers ...ssh.Signer) {
		var lines []string
		for _, s := range signers {
			lines = append(lines, string(ssh.MarshalAuthorizedKey(s.PublicKey())))
		}
		cfg.Users["alice"] = config.User{Keys: lines, Destinations: []string{"there"}}
	}
	keys(offered, proved)
	store, err := users.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	l := listen(t)
	s := New(newSigner(t), store, slog.New(slog.DiscardHandler))
	go s.Serve(l)

	// A signature of a kind that is not accepted is refused without ending
	// the connection, as a wrong one would, so a second key can be tried.
	signed := 0
	unusable := func(io.Reader, []byte) (*ssh.Signature, error) {
		return &ssh.Signature{Format: "unusable"}, nil
	}
	client, err := ssh.Dial("tcp", l.Addr().String(), &ssh.ClientConfig{
		User:            "alice",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Auth: []ssh.AuthMethod{ssh.PublicKeys(
			forger{offered.PublicKey(), unusable, &signed}, proved,
		)},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if signed == 0 {
		t.Fatal("the first key was never tried")
	}
	closed := make(chan struct{})
	go func() {
		client.Wait()
		close(closed)
	}()
	recheck := func() {
		if err := store.Update(cfg); err != nil {
			t.Fatal(err)
		}
		s.Recheck()
	}

	keys(proved, spare)
	recheck()
	select {
	case <-closed:
		t.Fatal("closed for losing a key it did not log in with")
	case <-time.After(300 * time.Millisecond):
	}
	keys(offered, spare)
	recheck()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("kept after losing the key it logged in with")
	}
}
