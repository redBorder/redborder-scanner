package portscan

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"redborder-scanner/internal/netutil"
)

func TestTimeoutFollowsRTT(t *testing.T) {
	e := &rttEstimator{min: MinTimeout, max: 1500 * time.Millisecond}
	if got := e.timeout(); got != 1500*time.Millisecond {
		t.Fatalf("without samples: %s, want the policy timeout", got)
	}
	for i := 0; i < 10; i++ {
		e.sample(time.Millisecond)
	}
	if got := e.timeout(); got != MinTimeout {
		t.Fatalf("LAN host: %s, want %s", got, MinTimeout)
	}
	slow := &rttEstimator{min: MinTimeout, max: 1500 * time.Millisecond}
	for i := 0; i < 10; i++ {
		slow.sample(200 * time.Millisecond)
	}
	if got := slow.timeout(); got <= MinTimeout || got > 1500*time.Millisecond {
		t.Fatalf("200 ms host: %s", got)
	}
}

func TestSilentHost(t *testing.T) {
	e := &rttEstimator{min: MinTimeout, max: 1500 * time.Millisecond}
	for i := 0; i < silentProbes; i++ {
		e.miss()
	}
	if got := e.timeout(); got != silentTimeout {
		t.Fatalf("everything dropped: %s, want %s", got, silentTimeout)
	}
}

func TestTCPAdaptive(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	open := ln.Addr().(*net.TCPAddr).Port
	closed := open + 1

	var probed atomic.Int64
	d := &netutil.Dialer{Limiter: netutil.NewLimiter(0), Timeout: time.Second}
	got := TCPAdaptive(context.Background(), netip.MustParseAddr("127.0.0.1"), []int{closed, open},
		TCPOptions{Workers: 4, Dialer: d, MaxTimeout: time.Second, Seed: []int{open}, Probed: &probed})
	if len(got) != 1 || got[0] != open {
		t.Fatalf("open ports %v, want [%d]", got, open)
	}
	if probed.Load() != 2 {
		t.Fatalf("probed %d, want 2 (the seed is not probed twice)", probed.Load())
	}
}
