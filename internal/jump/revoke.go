package jump

import "golang.org/x/crypto/ssh"

// session is a logged in connection, tracked so that access can be withdrawn
// while it is in use. Its fields after conn are guarded by Server.mu.
type session struct {
	user string
	key  ssh.PublicKey
	conn ssh.Conn
	// forwards holds, for each open forward, how to close it.
	forwards map[*forward]struct{}
}

type forward struct {
	dest  string
	close func()
}

// Recheck applies the policy to what is already open. Call it after the policy
// changes: a connection whose key is no longer listed is closed, as is any
// forward to a destination its user may no longer reach.
func (s *Server) Recheck() {
	var closers []func()
	s.mu.Lock()
	for sess := range s.sessions {
		if s.policy.Check(sess.user, sess.key) != nil {
			s.log.Info("access revoked", "user", sess.user, "key", ssh.FingerprintSHA256(sess.key))
			closers = append(closers, func() { _ = sess.conn.Close() })
			continue
		}
		for f := range sess.forwards {
			if !s.policy.Allowed(sess.user, f.dest) {
				s.log.Info("destination revoked", "user", sess.user, "dest", f.dest)
				closers = append(closers, f.close)
			}
		}
	}
	s.mu.Unlock()
	// Closing writes to the network, so it is done without the lock, and
	// apart from the others so one stuck client cannot delay the rest.
	for _, c := range closers {
		go c()
	}
}

// track records a session or forward until the returned function is called.
// Callers must check the policy again afterwards, in case it changed between
// their first check and Recheck being able to see them.
func (s *Server) track(sess *session) (untrack func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[sess] = struct{}{}
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.sessions, sess)
	}
}

func (s *Server) trackForward(sess *session, f *forward) (untrack func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess.forwards[f] = struct{}{}
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(sess.forwards, f)
	}
}
