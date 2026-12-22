package users

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"golang.org/x/crypto/ssh"

	"jumpd/internal/config"
)

func newKey(t *testing.T) (ssh.PublicKey, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k, string(ssh.MarshalAuthorizedKey(k))
}

func TestStore(t *testing.T) {
	aliceKey, aliceLine := newKey(t)
	bobKey, bobLine := newKey(t)
	c := &config.Config{
		Destinations: map[string][]string{
			"lab":  {"lab1:22"},
			"mgmt": {"switch:22"},
		},
		Users: map[string]config.User{
			"alice": {Keys: []string{aliceLine}, Destinations: []string{"lab", "mgmt"}},
			"bob":   {Keys: []string{bobLine}, Destinations: []string{"lab"}},
		},
	}
	s, err := New(c)
	if err != nil {
		t.Fatal(err)
	}

	if s.Check("alice", aliceKey) != nil || s.Check("bob", bobKey) != nil {
		t.Error("listed key refused")
	}
	if s.Check("alice", bobKey) == nil || s.Check("carol", aliceKey) == nil {
		t.Error("unlisted key accepted")
	}
	if !s.Allowed("alice", "switch:22") || !s.Allowed("bob", "lab1:22") {
		t.Error("listed destination refused")
	}
	if s.Allowed("bob", "switch:22") || s.Allowed("carol", "lab1:22") {
		t.Error("unlisted destination allowed")
	}

	delete(c.Users, "bob")
	if err := s.Update(c); err != nil {
		t.Fatal(err)
	}
	if s.Check("bob", bobKey) == nil || s.Allowed("bob", "lab1:22") {
		t.Error("removed user still has access")
	}
}
