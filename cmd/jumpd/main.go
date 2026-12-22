// Command jumpd is an SSH jump host: public key login and TCP forwarding to
// listed destinations, with no shell. SIGHUP reloads users and destinations,
// and closes connections and forwards that are no longer permitted.
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"jumpd/internal/config"
	"jumpd/internal/hostkey"
	"jumpd/internal/jump"
	"jumpd/internal/users"
)

func main() {
	path := flag.String("config", "", "path to the YAML config file")
	flag.Parse()
	if *path == "" {
		fmt.Fprintln(os.Stderr, "usage: jumpd -config FILE")
		os.Exit(2)
	}
	// run only returns when something has failed.
	slog.Error("fatal", "err", run(*path))
	os.Exit(1)
}

func run(path string) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	store, err := users.New(cfg)
	if err != nil {
		return err
	}
	signer, err := hostkey.Load(cfg.HostKey)
	if err != nil {
		return err
	}

	srv := jump.New(signer, store, slog.Default())
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go reload(path, store, srv, cfg, hup)

	l, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	slog.Info("listening", "addr", l.Addr(), "users", len(cfg.Users))
	return srv.Serve(l)
}

// reload applies the users and destinations of the file on each signal. A file
// that does not load leaves the running configuration in place.
func reload(path string, store *users.Store, srv *jump.Server, running *config.Config, signals <-chan os.Signal) {
	for range signals {
		next, err := config.Load(path)
		if err == nil {
			err = store.Update(next)
		}
		if err != nil {
			slog.Error("reload failed, keeping the previous configuration", "err", err)
			continue
		}
		srv.Recheck()
		if next.Listen != running.Listen || next.HostKey != running.HostKey {
			slog.Warn("listen and host_key changes need a restart")
		}
		slog.Info("reloaded", "users", len(next.Users))
	}
}
