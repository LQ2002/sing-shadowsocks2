package shadowaead_2022

import "testing"

func TestUringWaitFlags(t *testing.T) {
	saved := udpIOUringIOWait
	defer func() { udpIOUringIOWait = saved }()

	udpIOUringIOWait = false
	if got := uringWaitFlags(featNoIOWait); got != enterGetEvents|enterNoIOWait {
		t.Fatalf("feature present: flags %#x", got)
	}
	if got := uringWaitFlags(0); got != enterGetEvents {
		t.Fatalf("feature absent (EINVAL if the flag were passed): flags %#x", got)
	}
	udpIOUringIOWait = true
	if got := uringWaitFlags(featNoIOWait); got != enterGetEvents {
		t.Fatalf("switched off: flags %#x", got)
	}
}
