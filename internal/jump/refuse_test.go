package jump

import (
	"context"
	"log/slog"
	"runtime"
	"strings"
	"testing"
	"time"
)

// slowWarnings stands in for a log pipe that is slow to take a warning, which
// widens the window in which a refused client can send more.
type slowWarnings struct{ slog.Handler }

func (slowWarnings) Enabled(context.Context, slog.Level) bool { return true }
func (h slowWarnings) WithAttrs([]slog.Attr) slog.Handler     { return h }
func (slowWarnings) Handle(_ context.Context, r slog.Record) error {
	if r.Level >= slog.LevelWarn {
		time.Sleep(300 * time.Millisecond)
	}
	return nil
}

func TestNoLeakFromRefusedConnection(t *testing.T) {
	key := newSigner(t)
	addr := startWith(t, key, "", func(s *Server) {
		s.maxConns = 0
		s.log = slog.New(slowWarnings{slog.DiscardHandler})
	})
	client, err := dial(addr, "alice", key)
	if err != nil {
		t.Fatal(err)
	}
	for range 40 {
		go client.OpenChannel("x", nil)
	}
	time.Sleep(time.Second)
	client.Close()

	eventually(t, "the channel opens to be consumed", func() bool {
		buf := make([]byte, 8<<20)
		return !strings.Contains(string(buf[:runtime.Stack(buf, true)]), "handleChannelOpen(")
	})
}
