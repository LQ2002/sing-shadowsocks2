package shadowaead_2022

import (
	"context"
	"crypto/aes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"

	C "github.com/sagernet/sing-shadowsocks2/cipher"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var replayTestMethods = []struct {
	name      string
	keyLength int
}{
	{"2022-blake3-aes-128-gcm", 16},
	{"2022-blake3-chacha20-poly1305", 32},
}

// replayTestRead reads one opened packet.
type replayTestRead func() (payload string, source M.Socksaddr, err error)

// replayTestReaders are the client's read paths; the batch ones are added in
// packet_replay_linux_test.go.
var replayTestReaders = []struct {
	name string
	open func(t *testing.T, conn *clientPacketConn) replayTestRead
}{
	{"ReadPacket", func(t *testing.T, conn *clientPacketConn) replayTestRead {
		return func() (string, M.Socksaddr, error) {
			buffer := buf.NewPacket()
			defer buffer.Release()
			// the caller's headroom has to survive a dropped packet
			const headroom = 100
			buffer.Resize(headroom, 0)
			source, err := conn.ReadPacket(buffer)
			if err == nil && buffer.Start() < headroom {
				err = errors.New("headroom lost")
			}
			return string(buffer.Bytes()), source, err
		}
	}},
	{"ReadFrom", func(t *testing.T, conn *clientPacketConn) replayTestRead {
		return func() (string, M.Socksaddr, error) {
			p := make([]byte, 2048)
			n, addr, err := conn.ReadFrom(p)
			if err != nil {
				return "", M.Socksaddr{}, err
			}
			return string(p[:n]), M.SocksaddrFromNet(addr).Unwrap(), nil
		}
	}},
	{"WaitReadPacket", func(t *testing.T, conn *clientPacketConn) replayTestRead {
		waiter, created := conn.CreateReadWaiter()
		if !created {
			t.Fatal("read waiter not created for a connected UDP socket")
		}
		waiter.InitializeReadWaiter(N.ReadWaitOptions{MTU: 2048})
		return func() (string, M.Socksaddr, error) {
			buffer, source, err := waiter.WaitReadPacket()
			if err != nil {
				return "", M.Socksaddr{}, err
			}
			defer buffer.Release()
			return string(buffer.Bytes()), source, nil
		}
	}},
}

type replayTest struct {
	t      *testing.T
	server *net.UDPConn
	client *net.UDPConn
	conn   *clientPacketConn
	read   replayTestRead
}

func runReplayTest(t *testing.T, run func(t *testing.T, test *replayTest)) {
	for _, method := range replayTestMethods {
		for _, reader := range replayTestReaders {
			t.Run(method.name+"/"+reader.name, func(t *testing.T) {
				psk := make([]byte, method.keyLength)
				_, _ = rand.Read(psk)
				client, err := NewMethod(context.Background(), method.name, C.MethodOptions{Password: base64.StdEncoding.EncodeToString(psk)})
				if err != nil {
					t.Fatal(err)
				}
				serverSocket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer serverSocket.Close()
				clientSocket, err := net.DialUDP("udp4", nil, serverSocket.LocalAddr().(*net.UDPAddr))
				if err != nil {
					t.Fatal(err)
				}
				conn := client.DialPacketConn(clientSocket).(*clientPacketConn)
				defer conn.Close()
				run(t, &replayTest{t, serverSocket, clientSocket, conn, reader.open(t, conn)})
			})
		}
	}
}

var replayTestSource = M.ParseSocksaddrHostPort("1.2.3.4", 443)

// header returns the plaintext a server sends up to and including the source
// address.
func (r *replayTest) header(clientSessionID uint64, paddingLen uint16, address []byte) []byte {
	header := []byte{HeaderTypeServer}
	header = binary.BigEndian.AppendUint64(header, uint64(time.Now().Unix()))
	header = binary.BigEndian.AppendUint64(header, clientSessionID)
	header = binary.BigEndian.AppendUint16(header, paddingLen)
	return append(header, address...)
}

func (r *replayTest) validHeader() []byte {
	return r.header(r.conn.session.sessionId, 0, []byte{1, 1, 2, 3, 4, 443 >> 8, 443 & 0xff})
}

func (r *replayTest) seal(serverSessionID, packetID uint64, header []byte, payload string) []byte {
	r.t.Helper()
	plain := append(header, payload...)
	ids := binary.BigEndian.AppendUint64(nil, serverSessionID)
	ids = binary.BigEndian.AppendUint64(ids, packetID)
	method := r.conn.method
	if method.udpCipher != nil {
		nonce := make([]byte, PacketNonceSize)
		_, _ = rand.Read(nonce)
		return method.udpCipher.Seal(nonce, nonce, append(ids, plain...), nil)
	}
	psk := method.pskList[len(method.pskList)-1]
	aead, err := method.constructor(SessionKey(psk, ids[:8], method.keySaltLength))
	if err != nil {
		r.t.Fatal(err)
	}
	sealed := aead.Seal(nil, ids[4:16], plain, nil)
	block, err := aes.NewCipher(psk)
	if err != nil {
		r.t.Fatal(err)
	}
	block.Encrypt(ids, ids)
	return append(ids, sealed...)
}

func (r *replayTest) send(packet []byte) {
	r.t.Helper()
	if _, err := r.server.WriteToUDP(packet, r.client.LocalAddr().(*net.UDPAddr)); err != nil {
		r.t.Fatal(err)
	}
	_ = r.client.SetReadDeadline(time.Now().Add(5 * time.Second))
}

func (r *replayTest) expect(name string, want string) {
	r.t.Helper()
	payload, source, err := r.read()
	if err != nil {
		r.t.Fatalf("%s: %v", name, err)
	}
	if payload != want || source != replayTestSource {
		r.t.Fatalf("%s: got %q from %v, want %q", name, payload, source, want)
	}
}

// A duplicated or replayed packet is skipped: the read that meets it returns
// the next good packet instead of an error, which would close the session.
func TestClientPacketReplaySkipped(t *testing.T) {
	runReplayTest(t, func(t *testing.T, r *replayTest) {
		first := r.seal(1, 0, r.validHeader(), "first")
		r.send(first)
		r.expect("first", "first")

		type result struct {
			payload string
			source  M.Socksaddr
			err     error
		}
		for round, want := range []string{"second", "third, longer than before"} {
			// The duplicates arrive on their own, so a batch read sees nothing
			// else; the good packet follows while the read is waiting.
			r.send(first)
			r.send(first)
			done := make(chan result, 1)
			go func() {
				payload, source, err := r.read()
				done <- result{payload, source, err}
			}()
			select {
			case got := <-done:
				t.Fatalf("round %d: read returned %q, %v on a replayed packet", round, got.payload, got.err)
			case <-time.After(50 * time.Millisecond):
			}
			r.send(r.seal(1, uint64(round+1), r.validHeader(), want))
			got := <-done
			if got.err != nil || got.payload != want || got.source != replayTestSource {
				t.Fatalf("round %d: got %q from %v, %v", round, got.payload, got.source, got.err)
			}
		}
	})
}

// Everything but a replayed packet ID is still reported.
func TestClientPacketOtherErrorsReturned(t *testing.T) {
	runReplayTest(t, func(t *testing.T, r *replayTest) {
		packet := r.seal(1, 0, r.validHeader(), "x")
		packet[len(packet)-1] ^= 0xff
		r.send(packet)
		if _, _, err := r.read(); err == nil || errors.Is(err, ErrPacketIdNotUnique) {
			t.Fatalf("broken tag: %v", err)
		}
		r.send(r.seal(1, 0, r.validHeader(), "one"))
		r.expect("session 1", "one")
		r.send(r.seal(2, 0, r.validHeader(), "two"))
		r.expect("session 2", "two")
		r.send(r.seal(3, 0, r.validHeader(), "three"))
		if _, _, err := r.read(); !errors.Is(err, ErrTooManyServerSessions) {
			t.Fatalf("third session: %v", err)
		}
	})
}

type replayTestState struct {
	remote, last          uint64
	seen                  int64
	window, lastWindow    SlidingWindow
	hasCipher, hasCipher2 bool
}

func (r *replayTest) state() replayTestState {
	s := r.conn.session
	return replayTestState{
		s.remoteSessionId, s.lastRemoteSessionId, s.lastRemoteSeen,
		s.window, s.lastWindow, s.remoteCipher != nil, s.lastRemoteCipher != nil,
	}
}

// A packet whose header does not check out is reported and leaves the
// session and its replay windows alone, whichever server session it names.
func TestClientPacketBadHeaderKeepsWindow(t *testing.T) {
	badHeaders := []struct {
		name   string
		header func(r *replayTest) []byte
	}{
		{"client session ID", func(r *replayTest) []byte {
			return r.header(r.conn.session.sessionId+1, 0, []byte{1, 1, 2, 3, 4, 1, 187})
		}},
		{"padding length", func(r *replayTest) []byte {
			return r.header(r.conn.session.sessionId, 1000, []byte{1, 1, 2, 3, 4, 1, 187})
		}},
		{"address", func(r *replayTest) []byte {
			return r.header(r.conn.session.sessionId, 0, []byte{1, 1, 2})
		}},
	}
	for _, bad := range badHeaders {
		t.Run(bad.name, func(t *testing.T) {
			runReplayTest(t, func(t *testing.T, r *replayTest) {
				reject := func(name string, serverSessionID, packetID uint64) {
					t.Helper()
					before := r.state()
					r.send(r.seal(serverSessionID, packetID, bad.header(r), ""))
					if _, _, err := r.read(); err == nil || errors.Is(err, ErrPacketIdNotUnique) || errors.Is(err, ErrTooManyServerSessions) {
						t.Fatalf("%s: %v", name, err)
					}
					if r.state() != before {
						t.Fatalf("%s: a rejected packet changed the session", name)
					}
				}
				accept := func(name string, serverSessionID, packetID uint64) {
					t.Helper()
					r.send(r.seal(serverSessionID, packetID, r.validHeader(), name))
					r.expect(name, name)
				}

				reject("no session yet", 1, 5)
				accept("same packet ID, first session", 2, 5)
				reject("current session", 2, 6)
				accept("same packet ID, current session", 2, 6)
				reject("new session", 3, 0)
				accept("another new session", 4, 0)
				reject("previous session", 2, 7)
				accept("same packet ID, previous session", 2, 7)
			})
		})
	}
}
