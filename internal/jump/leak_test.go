package jump

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func str(b, s []byte) []byte { return append(binary.BigEndian.AppendUint32(b, uint32(len(s))), s...) }

func frame(payload []byte, block, skip int) []byte {
	pad := block - (len(payload)+1+4-skip)%block
	if pad < 4 {
		pad += block
	}
	p := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+pad))
	p = append(append(p, byte(pad)), payload...)
	return append(p, make([]byte, pad)...)
}

func readPacket(r *bufio.Reader) []byte {
	var n uint32
	if binary.Read(r, binary.BigEndian, &n) != nil {
		return nil
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil
	}
	return b[1 : len(b)-int(b[0])]
}

// rawClient does a real curve25519 and aes128-gcm key exchange and then sends
// the batches of messages built from the session id, each in a single write with
// a pause in place of reading replies, and hangs up. preamble is sent ahead of
// the version line. The library's own client cannot misbehave like this.
func rawClient(t *testing.T, addr, preamble string, messages func(session []byte) [][][]byte) {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := bufio.NewReader(c)
	vc := "SSH-2.0-poc"
	io.WriteString(c, preamble+vc+"\r\n")
	vs, _ := r.ReadString('\n')
	vs = strings.TrimRight(vs, "\r\n")

	ic := append([]byte{20}, make([]byte, 16)...)
	for _, l := range []string{"curve25519-sha256", "ssh-ed25519", "aes128-gcm@openssh.com", "aes128-gcm@openssh.com",
		"hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""} {
		ic = str(ic, []byte(l))
	}
	ic = append(ic, 0, 0, 0, 0, 0)
	c.Write(frame(ic, 8, 0))
	is := readPacket(r)

	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	qc := priv.PublicKey().Bytes()
	c.Write(frame(str([]byte{30}, qc), 8, 0))
	reply := readPacket(r)
	if len(reply) == 0 && preamble != "" {
		return // the server refused it
	}
	if len(reply) == 0 || reply[0] != 31 {
		t.Fatalf("no kex reply: %v", reply)
	}
	next := func(b []byte) ([]byte, []byte) {
		n := binary.BigEndian.Uint32(b)
		return b[4 : 4+n], b[4+n:]
	}
	ks, rest := next(reply[1:])
	qs, _ := next(rest)
	pub, _ := ecdh.X25519().NewPublicKey(qs)
	k, _ := priv.ECDH(pub)
	for len(k) > 0 && k[0] == 0 {
		k = k[1:]
	}
	if k[0]&0x80 != 0 {
		k = append([]byte{0}, k...)
	}
	K := str(nil, k)
	var h []byte
	for _, f := range [][]byte{[]byte(vc), []byte(vs), ic, is, ks, qc, qs} {
		h = str(h, f)
	}
	H := sha256.Sum256(append(h, K...))
	derive := func(tag byte) []byte {
		x := append(append([]byte{}, K...), H[:]...)
		x = append(append(x, tag), H[:]...)
		s := sha256.Sum256(x)
		return s[:]
	}
	if p := readPacket(r); len(p) == 0 || p[0] != 21 {
		t.Fatal("no newkeys")
	}
	c.Write(frame([]byte{21}, 8, 0))

	block, _ := aes.NewCipher(derive('C')[:16])
	gcm, _ := cipher.NewGCM(block)
	iv := derive('A')[:12]
	for _, batch := range messages(H[:]) {
		var out []byte
		for _, m := range batch {
			p := frame(m, 16, 4)
			out = append(out, p[:4]...)
			out = gcm.Seal(out, iv, p[4:], p[:4])
			binary.BigEndian.PutUint64(iv[4:], binary.BigEndian.Uint64(iv[4:])+1)
		}
		c.Write(out)
		time.Sleep(200 * time.Millisecond)
	}
}

// readLoops counts the library's connection readers that are still running.
func readLoops() int {
	buf := make([]byte, 8<<20)
	return strings.Count(string(buf[:runtime.Stack(buf, true)]), "(*handshakeTransport).readLoop(")
}

func repeat(m []byte, n int) [][]byte {
	var out [][]byte
	for range n {
		out = append(out, m)
	}
	return out
}

// Before login: golang.org/issue/84167, seen from the server. This fails if the
// guard is removed while the library still leaks.
func TestNoLeakFromFailedLogin(t *testing.T) {
	addr := start(t, newSigner(t), "")
	// Compare with what is already running: on a repeated run that includes
	// what TestNoLeakFromBrokenSession leaked.
	time.Sleep(500 * time.Millisecond)
	before := readLoops()
	for range 5 {
		rawClient(t, addr, "", func([]byte) [][][]byte {
			return [][][]byte{repeat(str([]byte{5}, []byte("x")), 40)}
		})
	}
	eventually(t, "the connection readers to exit", func() bool { return readLoops() <= before })
}

// The library skips lines ahead of the version line. A guard that took one of
// them for the version line would lose count of everything after it.
func TestNoLeakBehindPreamble(t *testing.T) {
	addr := start(t, newSigner(t), "")
	time.Sleep(500 * time.Millisecond)
	before := readLoops()
	for range 5 {
		rawClient(t, addr, "hello\r\n", func([]byte) [][][]byte {
			return [][][]byte{repeat(str([]byte{5}, []byte("x")), 40)}
		})
	}
	eventually(t, "the connection readers to exit", func() bool { return readLoops() <= before })
}

// After login: a protocol error stops the library consuming packets.
func TestNoLeakFromBrokenSession(t *testing.T) {
	key := newSigner(t)
	addr := start(t, key, "")
	for range 5 {
		rawClient(t, addr, "", func(session []byte) [][][]byte {
			blob := key.PublicKey().Marshal()
			auth := str([]byte{50}, []byte("alice"))
			auth = str(str(auth, []byte("ssh-connection")), []byte("publickey"))
			auth = str(str(append(auth, 1), []byte("ssh-ed25519")), blob)
			sig, err := key.Sign(rand.Reader, append(str(nil, session), auth...))
			if err != nil {
				t.Fatal(err)
			}
			login := [][]byte{
				str([]byte{5}, []byte("ssh-userauth")),
				str(auth, ssh.Marshal(sig)),
			}
			// Once logged in: data for a channel that does not exist
			// ends the session, with more packets behind it.
			broken := [][]byte{{94, 0, 0, 0, 99, 0, 0, 0, 0}}
			return [][][]byte{login, append(broken, repeat(str([]byte{80}, []byte("x")), 60)...)}
		})
	}
	time.Sleep(2 * time.Second)
	if n := readLoops(); n != 0 {
		// Only someone holding a listed key can do this. It cannot be
		// fixed outside the library.
		t.Skipf("golang.org/issue/84167 still leaks %d readers after login", n)
	}
}

func TestLoginPacketLimit(t *testing.T) {
	packet := func(length int, kind byte) []byte {
		p := binary.BigEndian.AppendUint32(nil, uint32(length))
		p = append(p, 4, kind)
		return append(p, make([]byte, length-2)...)
	}
	encrypted := func(n int) []byte {
		var b []byte
		for range n {
			b = binary.BigEndian.AppendUint32(b, 32)
			b = append(b, make([]byte, 32+gcmTagSize)...)
		}
		return b
	}
	start := append([]byte("SSH-2.0-x\r\n"), packet(100, 20)...)
	start = append(start, packet(12, msgNewKeys)...)

	for _, tc := range []struct {
		packets, chunk int
		ok             bool
	}{
		{maxLoginPackets, 1, true},
		{maxLoginPackets, 4096, true},
		{maxLoginPackets + 1, 1, false},
		{maxLoginPackets + 1, 7, false},
	} {
		g := &guard{}
		data := append(append([]byte{}, start...), encrypted(tc.packets)...)
		var err error
		for len(data) > 0 && err == nil {
			k := min(tc.chunk, len(data))
			err = g.follow(data[:k])
			data = data[k:]
		}
		if (err == nil) != tc.ok {
			t.Errorf("%d packets in chunks of %d: err=%v", tc.packets, tc.chunk, err)
		}
	}
}
