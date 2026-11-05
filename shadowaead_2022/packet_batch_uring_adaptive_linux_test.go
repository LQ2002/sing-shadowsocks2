package shadowaead_2022

import (
	"testing"
	"time"
)

// A reader that went active must leave the timed wait after uringActiveWait
// (ETIME) and still deliver a datagram that arrives during the untimed wait.
func TestUringBatchReaderAdaptiveWait(t *testing.T) {
	saved := udpIOUringAdaptive
	udpIOUringAdaptive = true
	defer func() { udpIOUringAdaptive = saved }()

	server, client, reader, shutdown := newUringTestPair(t)
	defer shutdown()
	defer server.Close()
	defer client.Close()
	if _, err := client.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 16)
	_, clientAddr, err := server.ReadFromUDP(buffer)
	if err != nil {
		t.Fatal(err)
	}
	send := func() {
		if _, err := server.WriteTo([]byte("x"), clientAddr); err != nil {
			t.Error(err)
		}
	}
	send()
	if _, _, err = reader.WaitReadConnectedPackets(); err != nil {
		t.Fatal(err)
	}
	if !reader.adaptive {
		t.Skip("kernel lacks EXT_ARG or NO_IOWAIT")
	}
	if !reader.active {
		t.Fatal("reader not active after a completion")
	}
	timer := time.AfterFunc(uringActiveWait+300*time.Millisecond, send)
	defer timer.Stop()
	start := time.Now()
	if _, _, err = reader.WaitReadConnectedPackets(); err != nil {
		t.Fatal(err)
	}
	if waited := time.Since(start); waited < uringActiveWait {
		t.Fatalf("returned after %s, before the datagram was sent", waited)
	}
	if !reader.active {
		t.Fatal("reader not active after the second completion")
	}
}
