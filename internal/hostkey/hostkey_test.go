package hostkey

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadCreatesThenReuses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "host")
	first, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", info.Mode().Perm())
	}
	second, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.PublicKey().Marshal(), second.PublicKey().Marshal()) {
		t.Fatal("host key changed between loads")
	}
}

func TestLoadKeepsBadFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "host")
	if err := os.WriteFile(path, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error for an unparsable key")
	}
	if data, _ := os.ReadFile(path); string(data) != "garbage" {
		t.Fatal("existing file was overwritten")
	}
}
