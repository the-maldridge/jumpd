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

func TestRecheck(t *testing.T) {
	key, other := newSigner(t), newSigner(t)
	line := func(s ssh.Signer) string { return string(ssh.MarshalAuthorizedKey(s.PublicKey())) }
	keep, drop := target(t), target(t)

	for _, tc := range []struct {
		name string
		edit func(*config.Config)
		// whether the connection and each forward should survive
		conn, keep, drop bool
	}{
		{"nothing changed", func(*config.Config) {}, true, true, true},
		{"user removed", func(c *config.Config) { delete(c.Users, "alice") }, false, false, false},
		{"key replaced", func(c *config.Config) {
			c.Users["alice"] = config.User{Keys: []string{line(other)}, Destinations: []string{"keep", "drop"}}
		}, false, false, false},
		{"destination removed", func(c *config.Config) {
			c.Users["alice"] = config.User{Keys: []string{line(key)}, Destinations: []string{"keep"}}
		}, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{
				Destinations: map[string][]string{"keep": {keep}, "drop": {drop}},
				Users: map[string]config.User{
					"alice": {Keys: []string{line(key)}, Destinations: []string{"keep", "drop"}},
				},
			}
			store, err := users.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			l := listen(t)
			s := New(newSigner(t), store, slog.New(slog.DiscardHandler))
			go s.Serve(l)
			client, err := dial(l.Addr().String(), "alice", key)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()

			open := func(dest string) io.ReadWriter {
				c, err := client.Dial("tcp", dest)
				if err != nil {
					t.Fatal(err)
				}
				return c
			}
			// echoes reports whether a forward still carries data.
			echoes := func(c io.ReadWriter) bool {
				if _, err := c.Write([]byte("x")); err != nil {
					return false
				}
				_, err := io.ReadFull(c, make([]byte, 1))
				return err == nil
			}
			kept, dropped := open(keep), open(drop)
			if !echoes(kept) || !echoes(dropped) {
				t.Fatal("forwards do not work before the change")
			}

			tc.edit(cfg)
			if err := store.Update(cfg); err != nil {
				t.Fatal(err)
			}
			s.Recheck()
			time.Sleep(300 * time.Millisecond)

			if got := usable(client); got != tc.conn {
				t.Errorf("connection usable=%v, want %v", got, tc.conn)
			}
			if got := echoes(kept); got != tc.keep {
				t.Errorf("kept forward working=%v, want %v", got, tc.keep)
			}
			if got := echoes(dropped); got != tc.drop {
				t.Errorf("dropped forward working=%v, want %v", got, tc.drop)
			}
		})
	}
}
