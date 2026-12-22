package jump

import (
	"errors"
	"log/slog"
	"net"
	"testing"
)

// flaky fails a few times, as a listener out of file descriptors would, and
// then reports that it has been closed.
type flaky struct{ calls int }

func (f *flaky) Accept() (net.Conn, error) {
	f.calls++
	if f.calls <= 3 {
		return nil, errors.New("too many open files")
	}
	return nil, net.ErrClosed
}
func (f *flaky) Close() error   { return nil }
func (f *flaky) Addr() net.Addr { return &net.TCPAddr{} }

func TestServeSurvivesAcceptErrors(t *testing.T) {
	f := &flaky{}
	s := New(newSigner(t), oneUser{key: newSigner(t).PublicKey()}, slog.New(slog.DiscardHandler))
	if err := s.Serve(f); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Serve returned %v, want net.ErrClosed", err)
	}
	if f.calls != 4 {
		t.Fatalf("Accept called %d times, want 4", f.calls)
	}
}
