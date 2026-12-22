// Package users decides which public keys may log in as which user.
package users

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"

	"golang.org/x/crypto/ssh"
)

// ErrDenied is returned for every refused key, so that a client cannot tell an
// unknown user from a wrong key.
var ErrDenied = errors.New("denied")

var validName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// Dir is a directory holding one authorized_keys file per user, named for
// that user.
type Dir string

// Check returns nil if key is listed for user. The file is read on every call,
// so edits apply to the next login. Keys that carry options are ignored,
// because a restriction such as from= must never be silently dropped.
func (d Dir) Check(user string, key ssh.PublicKey) error {
	if !validName.MatchString(user) {
		return ErrDenied
	}
	data, err := os.ReadFile(filepath.Join(string(d), user))
	if err != nil {
		return ErrDenied
	}
	for _, line := range bytes.Split(data, []byte("\n")) {
		known, _, options, _, err := ssh.ParseAuthorizedKey(line)
		if err != nil || len(options) > 0 {
			continue
		}
		if bytes.Equal(known.Marshal(), key.Marshal()) {
			return nil
		}
	}
	return ErrDenied
}
