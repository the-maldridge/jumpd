// Command jumpd is an SSH jump host: public key login and TCP forwarding to
// listed destinations, with no shell.
package main

import (
	"flag"
	"log/slog"
	"net"
	"os"
	"strings"

	"jumpd/internal/hostkey"
	"jumpd/internal/jump"
	"jumpd/internal/users"
)

func main() {
	listen := flag.String("listen", ":22", "address to listen on")
	keys := flag.String("keys", "/etc/jumpd/users", "directory with one authorized_keys file per user")
	hostKey := flag.String("hostkey", "/var/lib/jumpd/host_ed25519", "host key, created if missing")
	allow := flag.String("allow", "", "comma separated host:port destinations; empty denies all")
	flag.Parse()

	if err := run(*listen, *keys, *hostKey, *allow); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(listen, keys, hostKey, allow string) error {
	var allowed []string
	for _, dest := range strings.Split(allow, ",") {
		dest = strings.TrimSpace(dest)
		if dest == "" {
			continue
		}
		// A destination without a port would never match, so fail loudly.
		if _, _, err := net.SplitHostPort(dest); err != nil {
			return err
		}
		allowed = append(allowed, dest)
	}
	if len(allowed) == 0 {
		slog.Warn("no destinations are allowed: every forward will be refused")
	}

	signer, err := hostkey.Load(hostKey)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	slog.Info("listening", "addr", l.Addr(), "destinations", len(allowed))
	return jump.New(signer, users.Dir(keys), allowed, slog.Default()).Serve(l)
}
