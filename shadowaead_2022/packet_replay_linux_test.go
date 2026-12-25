package shadowaead_2022

import (
	"testing"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// The batch read paths for the tests in packet_replay_test.go: plain
// recvmmsg, UDP_GRO and io_uring (which falls back to the others where the
// kernel does not have it).
func init() {
	for _, variant := range []struct {
		name       string
		uring, gro bool
	}{
		{"WaitReadPackets", false, false},
		{"WaitReadPackets-gro", false, true},
		{"WaitReadPackets-uring", true, false},
	} {
		replayTestReaders = append(replayTestReaders, struct {
			name string
			open func(t *testing.T, conn *clientPacketConn) replayTestRead
		}{variant.name, func(t *testing.T, conn *clientPacketConn) replayTestRead {
			useReaders(t, variant.uring, variant.gro)
			waiter, created := conn.CreatePacketBatchReadWaiter()
			if !created {
				t.Fatal("batch read waiter not created for a connected UDP socket")
			}
			waiter.InitializeReadWaiter(N.ReadWaitOptions{MTU: 65535, BatchSize: 16})
			var (
				buffers []*buf.Buffer
				sources []M.Socksaddr
			)
			return func() (string, M.Socksaddr, error) {
				if len(buffers) == 0 {
					var err error
					buffers, sources, err = waiter.WaitReadPackets()
					if err != nil {
						return "", M.Socksaddr{}, err
					}
				}
				buffer, source := buffers[0], sources[0]
				buffers, sources = buffers[1:], sources[1:]
				defer buffer.Release()
				return string(buffer.Bytes()), source, nil
			}
		}})
	}
}
