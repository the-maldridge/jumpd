package jump

import (
	"encoding/binary"
	"errors"
	"net"
	"sync/atomic"
)

// golang.org/x/crypto/ssh leaks its connection reader, and everything it holds,
// if a connection fails with more than 16 packets unread. Closing does not free
// it. See golang.org/issue/84167. Until that is fixed, a client that has not
// logged in may not send enough packets to get there.
//
// Delete this file, and the cipher restriction in New, once the library is
// fixed.
const maxLoginPackets = 16

const (
	msgNewKeys = 21
	gcmTagSize = 16
)

// A client must open with its version line. The library also skips any lines
// ahead of it, which RFC 4253 only allows servers to send; accepting them here
// would give the two parsers room to disagree about where packets start.
const versionPrefix = "SSH-"

var (
	errTooManyPackets = errors.New("too many packets before login")
	errPreamble       = errors.New("data before the version line")
)

// guard follows the packet framing of what a client sends until it has logged
// in. It relies on lengths being sent in the clear, which holds for the key
// exchange and for the AES-GCM ciphers, the only ones offered.
type guard struct {
	net.Conn
	loggedIn atomic.Bool

	banner    bool    // the version line has passed
	prefix    int     // bytes of versionPrefix seen
	encrypted bool    // the client has sent NEWKEYS
	packets   int     // packets begun since then
	header    [6]byte // length, padding length, message type
	have      int     // bytes of header collected
	skip      int     // bytes left in the current packet
}

func (g *guard) Read(p []byte) (int, error) {
	n, err := g.Conn.Read(p)
	if !g.loggedIn.Load() {
		if err := g.follow(p[:n]); err != nil {
			return 0, err
		}
	}
	return n, err
}

func (g *guard) follow(b []byte) error {
	for len(b) > 0 {
		if !g.banner {
			if g.prefix < len(versionPrefix) {
				if b[0] != versionPrefix[g.prefix] {
					return errPreamble
				}
				g.prefix++
			}
			g.banner = b[0] == '\n'
			b = b[1:]
			continue
		}
		if g.skip > 0 {
			k := min(g.skip, len(b))
			g.skip -= k
			b = b[k:]
			continue
		}
		// Encrypted packets show only their length.
		want := len(g.header)
		if g.encrypted {
			want = 4
		}
		k := copy(g.header[g.have:want], b)
		g.have += k
		b = b[k:]
		if g.have < want {
			return nil
		}
		g.have = 0

		length := int(binary.BigEndian.Uint32(g.header[:4]))
		if g.encrypted {
			if g.packets++; g.packets > maxLoginPackets {
				return errTooManyPackets
			}
			g.skip = length + gcmTagSize
			continue
		}
		if length < 2 {
			return errors.New("invalid packet length")
		}
		g.skip = length - 2
		g.encrypted = g.header[5] == msgNewKeys
	}
	return nil
}
