package users

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

func newKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestCheck(t *testing.T) {
	first, second, restricted, other := newKey(t), newKey(t), newKey(t), newKey(t)
	root := t.TempDir()
	d := Dir(filepath.Join(root, "users"))
	if err := os.Mkdir(string(d), 0o700); err != nil {
		t.Fatal(err)
	}
	data := "# laptop and desktop\n" +
		string(ssh.MarshalAuthorizedKey(first)) +
		string(ssh.MarshalAuthorizedKey(second)) +
		`from="10.0.0.1" ` + string(ssh.MarshalAuthorizedKey(restricted))
	if err := os.WriteFile(filepath.Join(string(d), "alice"), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	// A file outside the directory must not be reachable by a crafted name.
	if err := os.WriteFile(filepath.Join(root, "outside"), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		user string
		key  ssh.PublicKey
		ok   bool
	}{
		{"first key", "alice", first, true},
		{"second key", "alice", second, true},
		{"key with options", "alice", restricted, false},
		{"unlisted key", "alice", other, false},
		{"unknown user", "bob", first, false},
		{"path traversal", "../outside", first, false},
	} {
		if err := d.Check(tc.user, tc.key); (err == nil) != tc.ok {
			t.Errorf("%s: err=%v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}
