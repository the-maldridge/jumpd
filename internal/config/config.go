// Package config loads the jumpd YAML configuration:
//
//	listen: ":22"
//	host_key: /var/lib/jumpd/host_ed25519
//	destinations:
//	  lab:
//	    - lab1.example.net:22
//	    - 192.0.2.10:22
//	users:
//	  alice:
//	    keys:
//	      - ssh-ed25519 AAAA... alice@laptop
//	    destinations: [lab]
package config

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"

	"github.com/goccy/go-yaml"
	"golang.org/x/crypto/ssh"
)

var validName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// Config is the whole of the configuration file.
type Config struct {
	Listen  string `yaml:"listen"`
	HostKey string `yaml:"host_key"`
	// Destinations are named lists of host:port strings, matched exactly as
	// a client asks for them.
	Destinations map[string][]string `yaml:"destinations"`
	Users        map[string]User     `yaml:"users"`
}

// User is someone who may log in, and where they may go.
type User struct {
	// Keys are authorized_keys lines without options.
	Keys []string `yaml:"keys"`
	// Destinations names lists from Config.Destinations. A user with none
	// can log in but reach nothing.
	Destinations []string `yaml:"destinations"`
}

// Load reads and validates the file at path. Unknown keys are errors.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- path is from the command line
	if err != nil {
		return nil, err
	}
	c := &Config{
		Listen:  ":22",
		HostKey: "/var/lib/jumpd/host_ed25519",
	}
	if err := yaml.UnmarshalWithOptions(data, c, yaml.Strict()); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func (c *Config) validate() error {
	for list, dests := range c.Destinations {
		for _, dest := range dests {
			host, port, err := net.SplitHostPort(dest)
			// Clients send a number, so a named port would never match.
			n, perr := strconv.ParseUint(port, 10, 16)
			if err != nil || host == "" || perr != nil || n == 0 {
				return fmt.Errorf("destination list %q: %q is not host:port", list, dest)
			}
		}
	}
	for name, user := range c.Users {
		if !validName.MatchString(name) {
			return fmt.Errorf("user %q: invalid name", name)
		}
		for i, line := range user.Keys {
			key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(line))
			if err != nil {
				return fmt.Errorf("user %q: key %d: %w", name, i+1, err)
			}
			// Keys are matched byte for byte, which would ignore a
			// certificate's expiry and principals.
			if _, ok := key.(*ssh.Certificate); ok {
				return fmt.Errorf("user %q: key %d: certificates are not supported", name, i+1)
			}
			// Restrictions such as from= are not implemented, and must
			// not be silently dropped.
			if len(options) > 0 {
				return fmt.Errorf("user %q: key %d: options are not supported", name, i+1)
			}
			if len(bytes.TrimSpace(rest)) > 0 {
				return fmt.Errorf("user %q: key %d: more than one line", name, i+1)
			}
		}
		for _, list := range user.Destinations {
			if _, ok := c.Destinations[list]; !ok {
				return fmt.Errorf("user %q: unknown destination list %q", name, list)
			}
		}
	}
	return nil
}
