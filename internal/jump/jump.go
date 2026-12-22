// Package jump serves SSH connections that may only forward TCP to a fixed set
// of destinations, which is what `ssh -J` needs and no more.
package jump

import (
	"io"
	"log/slog"
	"net"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	loginTimeout = 30 * time.Second
	dialTimeout  = 10 * time.Second
	// maxPending caps connections that have not yet logged in.
	maxPending = 32
)

// Authorizer decides whether a public key may log in as a user.
type Authorizer interface {
	Check(user string, key ssh.PublicKey) error
}

// Server is a jump host.
type Server struct {
	config  *ssh.ServerConfig
	allowed map[string]bool
	log     *slog.Logger
}

// New returns a server that forwards only to the host:port strings in allowed,
// matched exactly as the client asks for them. An empty list denies everything.
func New(hostKey ssh.Signer, auth Authorizer, allowed []string, log *slog.Logger) *Server {
	s := &Server{allowed: map[string]bool{}, log: log}
	for _, dest := range allowed {
		s.allowed[dest] = true
	}
	s.config = &ssh.ServerConfig{
		MaxAuthTries: 6,
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if err := auth.Check(c.User(), key); err != nil {
				return nil, err
			}
			// Carried on the connection, since the callback also runs for
			// keys the client offers but never proves it holds.
			return &ssh.Permissions{Extensions: map[string]string{"fp": ssh.FingerprintSHA256(key)}}, nil
		},
	}
	s.config.AddHostKey(hostKey)
	return s
}

// Serve accepts connections until l fails or is closed.
func (s *Server) Serve(l net.Listener) error {
	pending := make(chan struct{}, maxPending)
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		select {
		case pending <- struct{}{}:
			go s.handle(c, pending)
		default:
			c.Close()
		}
	}
}

func (s *Server) handle(c net.Conn, pending <-chan struct{}) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(loginTimeout))
	conn, chans, reqs, err := ssh.NewServerConn(c, s.config)
	<-pending
	if err != nil {
		s.log.Info("login failed", "from", c.RemoteAddr(), "err", err)
		return
	}
	c.SetDeadline(time.Time{})
	log := s.log.With("from", c.RemoteAddr(), "user", conn.User())
	log.Info("login", "key", conn.Permissions.Extensions["fp"])

	// Discarding global requests refuses remote (-R) forwarding.
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		// Refusing every other channel type rules out shells, exec and sftp.
		if nc.ChannelType() != "direct-tcpip" {
			nc.Reject(ssh.Prohibited, "forwarding only")
			continue
		}
		go s.forward(nc, log)
	}
}

// forward serves one direct-tcpip channel (RFC 4254 section 7.2).
func (s *Server) forward(nc ssh.NewChannel, log *slog.Logger) {
	var req struct {
		Host       string
		Port       uint32
		OriginHost string
		OriginPort uint32
	}
	if err := ssh.Unmarshal(nc.ExtraData(), &req); err != nil {
		nc.Reject(ssh.ConnectionFailed, "bad request")
		return
	}
	dest := net.JoinHostPort(req.Host, strconv.FormatUint(uint64(req.Port), 10))
	if !s.allowed[dest] {
		log.Info("destination refused", "dest", dest)
		nc.Reject(ssh.Prohibited, "destination not allowed")
		return
	}
	conn, err := net.DialTimeout("tcp", dest, dialTimeout)
	if err != nil {
		log.Warn("connect failed", "dest", dest, "err", err)
		nc.Reject(ssh.ConnectionFailed, "connect failed")
		return
	}
	defer conn.Close()
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	go ssh.DiscardRequests(reqs)
	log.Info("forwarding", "dest", dest)

	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(conn, ch)
		if tcp, ok := conn.(*net.TCPConn); ok {
			tcp.CloseWrite()
		}
	}()
	io.Copy(ch, conn)
	ch.CloseWrite()
	ch.Close()
	<-done
}
