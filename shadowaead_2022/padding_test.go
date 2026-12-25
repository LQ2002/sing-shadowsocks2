package shadowaead_2022_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"

	C "github.com/sagernet/sing-shadowsocks2/cipher"
	"github.com/sagernet/sing-shadowsocks2/shadowaead_2022"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"

	"golang.org/x/crypto/chacha20poly1305"
)

var paddingTestMethods = []struct {
	name      string
	keyLength int
}{
	{"2022-blake3-aes-128-gcm", 16},
	{"2022-blake3-aes-256-gcm", 32},
	{"2022-blake3-chacha20-poly1305", 32},
}

// Padding length is random, and a pooled buffer is not guaranteed to be one
// of the poisoned ones, so every write path is exercised several times.
const paddingTestRounds = 20

// The padding of UDP packets must not carry what the buffer held before:
// neither the caller's headroom (WritePacket) nor a pooled buffer (WriteTo).
func TestUDPPaddingZeroed(t *testing.T) {
	for _, method := range paddingTestMethods {
		method := method
		t.Run(method.name, func(t *testing.T) {
			psk := randomBytes(method.keyLength)
			client, err := newClient(method.name, psk)
			if err != nil {
				t.Fatal(err)
			}
			wire := &datagramConn{written: make(chan []byte, 1)}
			clientConn := client.DialPacketConn(wire)
			destination := M.ParseSocksaddr("1.1.1.1:53")
			payload := []byte("query")

			for i := 0; i < paddingTestRounds; i++ {
				err = clientConn.WritePacket(newPoisonedPacket(payload), destination)
				if err != nil {
					t.Fatal(err)
				}
				packet := <-wire.written
				checkZeroPadding(t, "client WritePacket", openPacket(t, method.name, psk, packet)[1+8:])

				poisonBufferPool()
				_, err = clientConn.WriteTo(payload, destination.UDPAddr())
				if err != nil {
					t.Fatal(err)
				}
				packet = <-wire.written
				checkZeroPadding(t, "client WriteTo", openPacket(t, method.name, psk, packet)[1+8:])
			}
		})
	}
}

func TestTCPRequestPaddingZeroed(t *testing.T) {
	for _, method := range paddingTestMethods {
		method := method
		t.Run(method.name, func(t *testing.T) {
			psk := randomBytes(method.keyLength)
			client, err := newClient(method.name, psk)
			if err != nil {
				t.Fatal(err)
			}
			destination := M.ParseSocksaddr("1.1.1.1:443")
			for i := 0; i < paddingTestRounds; i++ {
				poisonBufferPool()
				wire := &streamConn{}
				_, err = client.DialConn(wire, destination)
				if err != nil {
					t.Fatal(err)
				}
				request := wire.written.Bytes()
				aead := sessionCipher(t, method.name, psk, request[:method.keyLength])
				request = request[method.keyLength:]
				nonce := make([]byte, aead.NonceSize())
				fixedLength := 1 + 8 + 2 + aead.Overhead()
				fixed, err := aead.Open(nil, nonce, request[:fixedLength], nil)
				if err != nil {
					t.Fatal(err)
				}
				nonce[0]++
				variable, err := aead.Open(nil, nonce, request[fixedLength:], nil)
				if err != nil {
					t.Fatal(err)
				}
				if len(variable) != int(binary.BigEndian.Uint16(fixed[9:])) {
					t.Fatalf("variable header length %d", len(variable))
				}
				checkZeroPadding(t, "request", variable[M.SocksaddrSerializer.AddrPortLen(destination):])
			}
		})
	}
}

// The response header repeats the salt of the request it answers. Any other
// salt must be rejected, whether it sorts before or after the real one.
func TestTCPResponseRequestSalt(t *testing.T) {
	for _, method := range paddingTestMethods {
		method := method
		t.Run(method.name, func(t *testing.T) {
			psk := randomBytes(method.keyLength)
			client, err := newClient(method.name, psk)
			if err != nil {
				t.Fatal(err)
			}
			exchange := func(changeSalt func(salt []byte)) (string, error) {
				wire := &streamConn{}
				conn, err := client.DialConn(wire, M.ParseSocksaddr("1.1.1.1:443"))
				if err != nil {
					t.Fatal(err)
				}
				requestSalt := append([]byte(nil), wire.written.Bytes()[:method.keyLength]...)
				changeSalt(requestSalt)
				wire.toRead.Write(sealResponse(t, method.name, psk, requestSalt, []byte("response")))
				data := make([]byte, 64)
				n, err := conn.Read(data)
				return string(data[:n]), err
			}

			data, err := exchange(func(salt []byte) {})
			if err != nil || data != "response" {
				t.Fatalf("matching salt: %q, %v", data, err)
			}
			_, err = exchange(func(salt []byte) {
				for i := range salt {
					if salt[i] != 0 {
						salt[i]--
						return
					}
				}
			})
			if !errors.Is(err, shadowaead_2022.ErrBadRequestSalt) {
				t.Fatalf("smaller salt: %v", err)
			}
			_, err = exchange(func(salt []byte) {
				for i := range salt {
					if salt[i] != 0xff {
						salt[i]++
						return
					}
				}
			})
			if !errors.Is(err, shadowaead_2022.ErrBadRequestSalt) {
				t.Fatalf("larger salt: %v", err)
			}
		})
	}
}

func newClient(method string, psk []byte) (C.Method, error) {
	return shadowaead_2022.NewMethod(context.Background(), method, C.MethodOptions{Password: base64.StdEncoding.EncodeToString(psk)})
}

func randomBytes(length int) []byte {
	b := make([]byte, length)
	rand.Read(b)
	return b
}

func fill(b []byte) {
	for i := range b {
		b[i] = 0xff
	}
}

// poisonBufferPool leaves recognizable garbage in the buffers that the next
// allocations of any size are served from.
func poisonBufferPool() {
	var buffers []*buf.Buffer
	for size := 64; size <= 65536; size *= 2 {
		for i := 0; i < 4; i++ {
			buffer := buf.NewSize(size)
			fill(buffer.FreeBytes())
			buffers = append(buffers, buffer)
		}
	}
	buf.ReleaseMulti(buffers)
}

// newPoisonedPacket returns a packet with garbage in its front headroom, where
// WritePacket builds the header.
func newPoisonedPacket(payload []byte) *buf.Buffer {
	const headroom = 1280
	buffer := buf.NewSize(headroom + len(payload) + 64)
	fill(buffer.FreeBytes())
	buffer.Resize(headroom, 0)
	buffer.Write(payload)
	return buffer
}

// checkZeroPadding expects a padding length followed by the padding.
func checkZeroPadding(t *testing.T, name string, header []byte) {
	t.Helper()
	paddingLen := int(binary.BigEndian.Uint16(header))
	if paddingLen == 0 {
		t.Fatalf("%s: no padding", name)
	}
	for i, b := range header[2 : 2+paddingLen] {
		if b != 0 {
			t.Fatalf("%s: padding byte %d of %d is %#x", name, i, paddingLen, b)
		}
	}
}

func sessionCipher(t *testing.T, method string, psk []byte, salt []byte) cipher.AEAD {
	t.Helper()
	key := shadowaead_2022.SessionKey(psk, salt, len(psk))
	var aead cipher.AEAD
	var err error
	if method == "2022-blake3-chacha20-poly1305" {
		aead, err = chacha20poly1305.New(key)
	} else {
		var block cipher.Block
		block, err = aes.NewCipher(key)
		if err == nil {
			aead, err = cipher.NewGCM(block)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	return aead
}

// openPacket decrypts a UDP packet and returns what follows the session ID and
// packet ID.
func openPacket(t *testing.T, method string, psk []byte, packet []byte) []byte {
	t.Helper()
	if method == "2022-blake3-chacha20-poly1305" {
		aead, err := chacha20poly1305.NewX(psk)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := aead.Open(nil, packet[:aead.NonceSize()], packet[aead.NonceSize():], nil)
		if err != nil {
			t.Fatal(err)
		}
		return plain[16:]
	}
	block, err := aes.NewCipher(psk)
	if err != nil {
		t.Fatal(err)
	}
	header := make([]byte, aes.BlockSize)
	block.Decrypt(header, packet)
	plain, err := sessionCipher(t, method, psk, header[:8]).Open(nil, header[4:], packet[aes.BlockSize:], nil)
	if err != nil {
		t.Fatal(err)
	}
	return plain
}

func sealResponse(t *testing.T, method string, psk []byte, requestSalt []byte, payload []byte) []byte {
	t.Helper()
	salt := randomBytes(len(psk))
	aead := sessionCipher(t, method, psk, salt)
	nonce := make([]byte, aead.NonceSize())
	header := []byte{shadowaead_2022.HeaderTypeServer}
	header = append(header, make([]byte, 8)...)
	binary.BigEndian.PutUint64(header[1:], uint64(time.Now().Unix()))
	header = append(header, requestSalt...)
	header = append(header, byte(len(payload)>>8), byte(len(payload)))
	response := aead.Seal(salt, nonce, header, nil)
	nonce[0]++
	return aead.Seal(response, nonce, payload, nil)
}

// streamConn is the client's TCP connection: writes are collected, reads
// return what the test queued.
type streamConn struct {
	written bytes.Buffer
	toRead  bytes.Buffer
}

func (c *streamConn) Write(p []byte) (int, error)        { return c.written.Write(p) }
func (c *streamConn) Read(p []byte) (int, error)         { return c.toRead.Read(p) }
func (c *streamConn) Close() error                       { return nil }
func (c *streamConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *streamConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (c *streamConn) SetDeadline(t time.Time) error      { return nil }
func (c *streamConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *streamConn) SetWriteDeadline(t time.Time) error { return nil }

// datagramConn is the client's connected UDP socket.
type datagramConn struct {
	net.Conn
	written chan []byte
}

func (c *datagramConn) Write(p []byte) (int, error) {
	c.written <- append([]byte(nil), p...)
	return len(p), nil
}
