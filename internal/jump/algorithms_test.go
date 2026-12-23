package jump

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestOldKeyExchangeRefused(t *testing.T) {
	key := newSigner(t)
	addr := start(t, key, "")
	for _, kex := range []string{ssh.InsecureKeyExchangeDH14SHA1, ssh.InsecureKeyExchangeDH1SHA1, ssh.InsecureKeyExchangeDHGEXSHA1} {
		c, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
			Config:          ssh.Config{KeyExchanges: []string{kex}},
			User:            "alice",
			Auth:            []ssh.AuthMethod{ssh.PublicKeys(key)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		})
		if err == nil {
			c.Close()
			t.Errorf("negotiated %s", kex)
		}
	}
}

// An RSA key may log in, but not by signing with SHA-1.
func TestSHA1SignatureRefused(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	addr := start(t, signer, "")
	for algo, want := range map[string]bool{ssh.KeyAlgoRSA: false, ssh.KeyAlgoRSASHA256: true, ssh.KeyAlgoRSASHA512: true} {
		only, err := ssh.NewSignerWithAlgorithms(signer.(ssh.AlgorithmSigner), []string{algo})
		if err != nil {
			t.Fatal(err)
		}
		c, err := dial(addr, "alice", only)
		if err == nil {
			c.Close()
		}
		if got := err == nil; got != want {
			t.Errorf("%s: logged in %v, want %v (%v)", algo, got, want, err)
		}
	}
}
