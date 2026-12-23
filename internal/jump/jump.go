// Package jump serves SSH connections that may only forward TCP to listed
// destinations, which is what `ssh -J` needs and no more.
package jump

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	loginTimeout = 30 * time.Second
	dialTimeout  = 10 * time.Second
	// Limits on connections that have not yet logged in.
	maxPending          = 128
	maxPendingPerSource = 10
	// Limits on what one logged in user can consume.
	maxConnsPerUser    = 32
	maxForwardsPerConn = 16
	// A client is asked for a sign of life every aliveInterval, and dropped
	// if it has not answered within aliveTimeout.
	aliveInterval = 30 * time.Second
	aliveTimeout  = time.Minute
	// drainTimeout is how long data already received from a client has to
	// reach the destination once its channel has closed.
	drainTimeout = 10 * time.Second
)

// Policy decides who may log in and where they may connect.
type Policy interface {
	// Check returns nil if key may log in as user.
	Check(user string, key ssh.PublicKey) error
	// Allowed reports whether user may connect to the host:port dest.
	Allowed(user, dest string) bool
}

// Server is a jump host.
type Server struct {
	config  *ssh.ServerConfig
	policy  Policy
	log     *slog.Logger
	pending pending

	maxConns    int // per user
	maxForwards int // per connection

	aliveInterval time.Duration
	aliveTimeout  time.Duration

	mu       sync.Mutex
	conns    map[string]int // logged in connections by user
	sessions map[*session]struct{}
}

// New returns a server that admits and forwards only as policy allows.
func New(hostKey ssh.Signer, policy Policy, log *slog.Logger) *Server {
	s := &Server{
		policy:        policy,
		log:           log,
		pending:       pending{total: maxPending, perSource: maxPendingPerSource},
		maxConns:      maxConnsPerUser,
		maxForwards:   maxForwardsPerConn,
		aliveInterval: aliveInterval,
		aliveTimeout:  aliveTimeout,
		conns:         map[string]int{},
		sessions:      map[*session]struct{}{},
	}
	s.config = &ssh.ServerConfig{
		Config: ssh.Config{
			// guard.go needs ciphers that do not encrypt packet lengths.
			Ciphers:      []string{ssh.CipherAES128GCM, ssh.CipherAES256GCM},
			KeyExchanges: keyExchanges(),
		},
		// The supported set leaves out ssh-rsa, which signs with SHA-1.
		PublicKeyAuthAlgorithms: ssh.SupportedAlgorithms().PublicKeyAuths,
		MaxAuthTries:            6,
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if err := policy.Check(c.User(), key); err != nil {
				return nil, err
			}
			// Carried on the connection, since the callback also runs for
			// keys the client offers but never proves it holds.
			return &ssh.Permissions{Extensions: map[string]string{"key": string(key.Marshal())}}, nil
		},
	}
	s.config.AddHostKey(hostKey)
	return s
}

// keyExchanges is the library's default list without what it considers
// insecure, so that it keeps up with the library in both directions.
func keyExchanges() []string {
	var c ssh.Config
	c.SetDefaults()
	insecure := ssh.InsecureAlgorithms().KeyExchanges
	return slices.DeleteFunc(slices.Clone(c.KeyExchanges), func(k string) bool {
		return slices.Contains(insecure, k)
	})
}

// Serve accepts connections until l is closed. Other errors, such as running
// out of file descriptors, pass with time, so they are retried with backoff.
func (s *Server) Serve(l net.Listener) error {
	var backoff time.Duration
	for {
		c, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return err
		}
		if err != nil {
			backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
			s.log.Warn("accept failed, retrying", "err", err, "in", backoff)
			time.Sleep(backoff)
			continue
		}
		backoff = 0
		done, ok := s.pending.add(c)
		if !ok {
			_ = c.Close()
			continue
		}
		go s.handle(c, done)
	}
}

// handle serves one connection. loggedIn releases its pre-login slot.
func (s *Server) handle(c net.Conn, loggedIn func()) {
	defer c.Close()
	// Without the deadline a silent client could hold a slot forever.
	if err := c.SetDeadline(time.Now().Add(loginTimeout)); err != nil {
		loggedIn()
		s.log.Warn("set login deadline", "from", c.RemoteAddr(), "err", err)
		return
	}
	guarded := &guard{Conn: c}
	conn, chans, reqs, err := ssh.NewServerConn(guarded, s.config)
	loggedIn()
	if err != nil {
		s.log.Info("login failed", "from", c.RemoteAddr(), "err", clip(err.Error()))
		return
	}
	guarded.loggedIn.Store(true)
	s.pending.trust(c.RemoteAddr())
	log := s.log.With("from", c.RemoteAddr(), "user", conn.User())
	if err := c.SetDeadline(time.Time{}); err != nil {
		log.Warn("clear login deadline", "err", err)
		refuse(conn, chans, reqs)
		return
	}
	if !s.acquire(conn.User()) {
		log.Warn("too many connections for user", "limit", s.maxConns)
		refuse(conn, chans, reqs)
		return
	}
	defer s.release(conn.User())
	key, err := ssh.ParsePublicKey([]byte(conn.Permissions.Extensions["key"]))
	if err != nil {
		log.Error("read back the login key", "err", err)
		refuse(conn, chans, reqs)
		return
	}
	sess := &session{user: conn.User(), key: key, conn: conn, forwards: map[*forward]struct{}{}}
	defer s.track(sess)()
	// The key may have been revoked while the login was in progress.
	if s.policy.Check(sess.user, sess.key) != nil {
		refuse(conn, chans, reqs)
		return
	}
	log.Info("login", "key", ssh.FingerprintSHA256(key))

	// Discarding global requests refuses remote (-R) forwarding.
	go ssh.DiscardRequests(reqs)
	gone := make(chan struct{})
	defer close(gone)
	go s.keepAlive(conn, gone, log)
	forwards := make(chan struct{}, s.maxForwards)
	// The user's slot is held until the forwards have ended, so that
	// reconnecting does not get around the limit on them.
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	defer running.Wait()
	defer cancel()
	for nc := range chans {
		// Refusing every other channel type rules out shells, exec and sftp.
		if nc.ChannelType() != "direct-tcpip" {
			_ = nc.Reject(ssh.Prohibited, "forwarding only")
			continue
		}
		select {
		case forwards <- struct{}{}:
			running.Go(func() {
				defer func() { <-forwards }()
				s.forward(ctx, sess, nc, log)
			})
		default:
			_ = nc.Reject(ssh.ResourceShortage, "too many forwards")
		}
	}
}

// keepAlive closes conn if the client stops answering, which frees what a
// client that vanished without closing its connection would otherwise hold.
func (s *Server) keepAlive(conn ssh.Conn, gone <-chan struct{}, log *slog.Logger) {
	tick := time.NewTicker(s.aliveInterval)
	defer tick.Stop()
	for {
		select {
		case <-gone:
			return
		case <-tick.C:
		}
		reply := make(chan error, 1)
		go func() {
			// Any reply will do, including a refusal.
			_, _, err := conn.SendRequest("keepalive@openssh.com", true, nil)
			reply <- err
		}()
		select {
		case <-gone:
			return
		case err := <-reply:
			if err != nil {
				return
			}
		case <-time.After(s.aliveTimeout):
			log.Info("client stopped responding")
			_ = conn.Close()
			return
		}
	}
}

// refuse drops a logged in connection. The library stops reading altogether,
// and cannot be freed, if what it has queued is not consumed, so a connection
// may never simply be abandoned.
func refuse(conn ssh.Conn, chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request) {
	_ = conn.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		_ = nc.Reject(ssh.Prohibited, "refused")
	}
}

// acquire counts a new connection against user, if they are under the limit.
func (s *Server) acquire(user string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns[user] >= s.maxConns {
		return false
	}
	s.conns[user]++
	return true
}

func (s *Server) release(user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conns[user]--
}

// clip bounds text that a client has had a say in, before it is logged.
func clip(s string) string {
	const limit = 256
	if len(s) <= limit {
		return s
	}
	return s[:limit] + "..."
}

// forward serves one direct-tcpip channel (RFC 4254 section 7.2).
func (s *Server) forward(ctx context.Context, sess *session, nc ssh.NewChannel, log *slog.Logger) {
	var req struct {
		Host       string
		Port       uint32
		OriginHost string
		OriginPort uint32
	}
	if err := ssh.Unmarshal(nc.ExtraData(), &req); err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, "bad request")
		return
	}
	dest := net.JoinHostPort(req.Host, strconv.FormatUint(uint64(req.Port), 10))
	if !s.policy.Allowed(sess.user, dest) {
		log.Info("destination refused", "dest", clip(dest))
		_ = nc.Reject(ssh.Prohibited, "destination not allowed")
		return
	}
	dialer := net.Dialer{Timeout: dialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", dest)
	if err != nil {
		log.Warn("connect failed", "dest", dest, "err", err)
		_ = nc.Reject(ssh.ConnectionFailed, "connect failed")
		return
	}
	defer conn.Close()
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	// Nothing reads extended data on a forward, but the library would hold
	// on to it until something did.
	go func() { _, _ = io.Copy(io.Discard, ch.Stderr()) }()
	defer s.trackForward(sess, &forward{dest: dest, close: func() {
		_ = conn.Close()
		_ = ch.Close()
	}})()
	// The destination may have been revoked while it was being dialled.
	if !s.policy.Allowed(sess.user, dest) {
		return
	}
	log.Info("forwarding", "dest", dest)

	done := make(chan struct{})
	// The requests end when the channel closes, including when the whole
	// connection is lost. The destination has to be closed then, or one that
	// never sends or hangs up would be held open for good.
	go func() {
		ssh.DiscardRequests(reqs)
		select {
		case <-done:
		case <-time.After(drainTimeout):
		}
		_ = conn.Close()
	}()
	go func() {
		defer close(done)
		// Copy and close errors are how either side hanging up looks, so
		// there is nothing to do about them.
		_, _ = io.Copy(conn, ch)
		if tcp, ok := conn.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
	}()
	// If the destination has only finished sending, the client may still
	// be uploading, so the channel stays open until that ends too.
	if _, err := io.Copy(ch, conn); err != nil {
		_ = ch.Close()
	}
	_ = ch.CloseWrite()
	<-done
}
