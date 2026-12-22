package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f test"

func load(t *testing.T, data string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "jumpd.yml")
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

func TestLoad(t *testing.T) {
	c, err := load(t, `
destinations:
  lab: ["lab1.example.net:22"]
users:
  alice:
    keys: ["`+key+`"]
    destinations: [lab]
`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":22" || c.HostKey == "" {
		t.Errorf("defaults not applied: %+v", c)
	}
	if len(c.Users["alice"].Keys) != 1 || len(c.Destinations["lab"]) != 1 {
		t.Errorf("unexpected config: %+v", c)
	}
}

func TestLoadRejects(t *testing.T) {
	for name, data := range map[string]string{
		"unknown field":    "listne: ':22'",
		"duplicate user":   "users:\n  a: {}\n  a: {}",
		"bad user name":    "users:\n  'A B': {}",
		"bad key":          "users:\n  a: {keys: [nonsense]}",
		"key with options": "users:\n  a: {keys: ['from=\"10.0.0.1\" " + key + "']}",
		"two keys in one":  "users:\n  a: {keys: [\"" + key + "\\n" + key + "\"]}",
		"missing list":     "users:\n  a: {destinations: [nope]}",
		"missing port":     "destinations:\n  lab: [lab1]",
		"empty host":       "destinations:\n  lab: [':22']",
		"port too large":   "destinations:\n  lab: ['lab1:99999']",
		"port zero":        "destinations:\n  lab: ['lab1:0']",
		"port name":        "destinations:\n  lab: ['lab1:ssh']",
	} {
		if _, err := load(t, data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A certificate would be matched as an opaque key, ignoring its expiry and
// principals.
func TestLoadRejectsCertificates(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{Key: signer.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"a"}}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))
	if _, err := load(t, "users:\n  a: {keys: ['"+line+"']}"); err == nil {
		t.Error("certificate accepted as a key")
	}
}
