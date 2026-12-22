// Package users answers who may log in and where each of them may connect.
package users

import (
	"errors"
	"sync/atomic"

	"golang.org/x/crypto/ssh"

	"jumpd/internal/config"
)

// ErrDenied is returned for every refused key, so that a client cannot tell an
// unknown user from a wrong key.
var ErrDenied = errors.New("denied")

type grant struct {
	keys         map[string]bool
	destinations map[string]bool
}

// Store holds the current users. It is safe to Update while it is in use.
type Store struct {
	grants atomic.Pointer[map[string]grant]
}

// New returns a store holding the users of c.
func New(c *config.Config) (*Store, error) {
	s := &Store{}
	return s, s.Update(c)
}

// Update replaces every user at once. On error the previous users remain.
func (s *Store) Update(c *config.Config) error {
	grants := map[string]grant{}
	for name, user := range c.Users {
		g := grant{keys: map[string]bool{}, destinations: map[string]bool{}}
		for _, line := range user.Keys {
			key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
			if err != nil {
				return err
			}
			g.keys[string(key.Marshal())] = true
		}
		for _, list := range user.Destinations {
			for _, dest := range c.Destinations[list] {
				g.destinations[dest] = true
			}
		}
		grants[name] = g
	}
	s.grants.Store(&grants)
	return nil
}

// Check returns nil if key is listed for user.
func (s *Store) Check(user string, key ssh.PublicKey) error {
	if !(*s.grants.Load())[user].keys[string(key.Marshal())] {
		return ErrDenied
	}
	return nil
}

// Allowed reports whether user may connect to dest.
func (s *Store) Allowed(user, dest string) bool {
	return (*s.grants.Load())[user].destinations[dest]
}
