package portscan

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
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

func closedTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func TestTCPWrapper(t *testing.T) {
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
	closed := closedTCPPort(t)

	d := &netutil.Dialer{Limiter: netutil.NewLimiter(0), Timeout: time.Second}
	got := TCP(context.Background(), netip.MustParseAddr("127.0.0.1"), []int{closed, open}, 4, d)
	if len(got) != 1 || got[0] != open {
		t.Fatalf("TCP open ports %v, want [%d]", got, open)
	}
}

func TestTCPAdaptiveDedup(t *testing.T) {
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
	closed := closedTCPPort(t)

	var probed atomic.Int64
	d := &netutil.Dialer{Limiter: netutil.NewLimiter(0), Timeout: time.Second}
	got := TCPAdaptive(context.Background(), netip.MustParseAddr("127.0.0.1"),
		[]int{open, closed, open, closed, open},
		TCPOptions{Workers: 4, Dialer: d, MaxTimeout: time.Second, Probed: &probed})
	if len(got) != 1 || got[0] != open {
		t.Fatalf("open ports %v, want [%d] (deduplicated)", got, open)
	}
	if probed.Load() != 2 {
		t.Fatalf("probed %d, want 2 (duplicate ports must not be scanned twice)", probed.Load())
	}
}

func TestUDPAndExchange(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(append([]byte("pong:"), buf[:n]...), addr)
		}
	}()

	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()

	ip := netip.MustParseAddr("127.0.0.1")
	echoPort := pc.LocalAddr().(*net.UDPAddr).Port
	silentPort := silent.LocalAddr().(*net.UDPAddr).Port
	d := &netutil.Dialer{Limiter: netutil.NewLimiter(0), Timeout: time.Second}

	res := UDP(context.Background(), ip, []UDPProbe{
		{Port: silentPort, Name: "silent", Payload: func() []byte { return []byte("ping") }},
		{Port: echoPort, Name: "echo", Payload: func() []byte { return []byte("hello") }},
	}, 100*time.Millisecond, d)

	if len(res) != 1 {
		t.Fatalf("UDP results = %v, want 1 result", res)
	}
	if res[0].Port != echoPort || res[0].Name != "echo" || string(res[0].Response) != "pong:hello" {
		t.Fatalf("UDP result = %+v, want port=%d name=echo resp=pong:hello", res[0], echoPort)
	}

	// Already canceled context must return nil immediately.
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if got := Exchange(canceled, ip, echoPort, []byte("hello"), time.Second, d); got != nil {
		t.Fatalf("Exchange with canceled ctx = %q, want nil", got)
	}
}

func TestExchangeContextCancel(t *testing.T) {
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()

	ip := netip.MustParseAddr("127.0.0.1")
	port := silent.LocalAddr().(*net.UDPAddr).Port
	d := &netutil.Dialer{Limiter: netutil.NewLimiter(0), Timeout: time.Second}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	time.AfterFunc(30*time.Millisecond, cancel)

	start := time.Now()
	got := Exchange(ctx, ip, port, []byte("hello"), 5*time.Second, d)
	elapsed := time.Since(start)
	if got != nil {
		t.Fatalf("Exchange = %q, want nil on cancel", got)
	}
	if elapsed >= 150*time.Millisecond {
		t.Fatalf("Exchange took %s after ctx cancel, want <150ms", elapsed)
	}
}

func TestProbePortResourceExhausted(t *testing.T) {
	ip := netip.MustParseAddr("127.0.0.1")

	t.Run("retries once and succeeds without recording miss", func(t *testing.T) {
		est := &rttEstimator{min: MinTimeout, max: time.Second}
		var probed atomic.Int64
		attempts := 0
		dial := func(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) (net.Conn, time.Duration, error) {
			attempts++
			if attempts == 1 {
				return nil, time.Millisecond, syscall.EMFILE
			}
			c1, c2 := net.Pipe()
			c2.Close()
			return c1, 2 * time.Millisecond, nil
		}
		open := probePort(context.Background(), ip, 80, dial, est, &probed, 5*time.Millisecond)
		if !open {
			t.Fatal("expected port open after retry")
		}
		if attempts != 2 {
			t.Fatalf("attempts = %d, want 2", attempts)
		}
		if probed.Load() != 1 {
			t.Fatalf("probed = %d, want 1", probed.Load())
		}
		if est.misses != 0 {
			t.Fatalf("misses = %d, want 0", est.misses)
		}
		if est.samples != 1 {
			t.Fatalf("samples = %d, want 1", est.samples)
		}
	})

	t.Run("persisting exhaustion does not record miss", func(t *testing.T) {
		est := &rttEstimator{min: MinTimeout, max: time.Second}
		var probed atomic.Int64
		attempts := 0
		dial := func(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) (net.Conn, time.Duration, error) {
			attempts++
			return nil, time.Millisecond, syscall.EADDRNOTAVAIL
		}
		open := probePort(context.Background(), ip, 80, dial, est, &probed, 5*time.Millisecond)
		if open {
			t.Fatal("expected port closed when exhausted")
		}
		if attempts != 2 {
			t.Fatalf("attempts = %d, want 2", attempts)
		}
		if probed.Load() != 1 {
			t.Fatalf("probed = %d, want 1", probed.Load())
		}
		if est.misses != 0 {
			t.Fatalf("misses = %d, want 0", est.misses)
		}
	})

	t.Run("ctx cancel during backoff skips retry", func(t *testing.T) {
		est := &rttEstimator{min: MinTimeout, max: time.Second}
		var probed atomic.Int64
		attempts := 0
		ctx, cancel := context.WithCancel(context.Background())
		dial := func(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) (net.Conn, time.Duration, error) {
			attempts++
			cancel()
			return nil, time.Millisecond, syscall.ENFILE
		}
		open := probePort(ctx, ip, 80, dial, est, &probed, time.Second)
		if open {
			t.Fatal("expected false on canceled ctx")
		}
		if attempts != 1 {
			t.Fatalf("attempts = %d, want 1", attempts)
		}
		if probed.Load() != 1 {
			t.Fatalf("probed = %d, want 1", probed.Load())
		}
		if est.misses != 0 {
			t.Fatalf("misses = %d, want 0", est.misses)
		}
	})

	t.Run("regular timeout records miss without retry", func(t *testing.T) {
		est := &rttEstimator{min: MinTimeout, max: time.Second}
		var probed atomic.Int64
		attempts := 0
		dial := func(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) (net.Conn, time.Duration, error) {
			attempts++
			return nil, timeout, context.DeadlineExceeded
		}
		open := probePort(context.Background(), ip, 80, dial, est, &probed, 5*time.Millisecond)
		if open {
			t.Fatal("expected false on timeout")
		}
		if attempts != 1 {
			t.Fatalf("attempts = %d, want 1", attempts)
		}
		if probed.Load() != 1 {
			t.Fatalf("probed = %d, want 1", probed.Load())
		}
		if est.misses != 1 {
			t.Fatalf("misses = %d, want 1", est.misses)
		}
	})
}

func TestSeedRTTLowersLANTimeout(t *testing.T) {
	noSeed := newRTTEstimator(TCPOptions{})
	if got := noSeed.timeout(); got != 1500*time.Millisecond {
		t.Fatalf("without seed: timeout = %s, want 1500ms", got)
	}
	for i := 0; i < silentProbes; i++ {
		noSeed.miss()
	}
	if got := noSeed.timeout(); got != silentTimeout {
		t.Fatalf("unseeded silent host: timeout = %s, want %s", got, silentTimeout)
	}

	lan := newRTTEstimator(TCPOptions{SeedRTT: 2 * time.Millisecond})
	if got := lan.timeout(); got != MinTimeoutLAN {
		t.Fatalf("LAN seed (2ms): timeout = %s, want %s", got, MinTimeoutLAN)
	}

	wan := newRTTEstimator(TCPOptions{SeedRTT: 25 * time.Millisecond})
	if got := wan.timeout(); got != MinTimeout {
		t.Fatalf("WAN seed (25ms): timeout = %s, want %s", got, MinTimeout)
	}

	// Explicit MinTimeout must override the automatic LAN floor.
	explicit := newRTTEstimator(TCPOptions{
		SeedRTT:    2 * time.Millisecond,
		MinTimeout: 300 * time.Millisecond,
	})
	if got := explicit.timeout(); got != 300*time.Millisecond {
		t.Fatalf("explicit MinTimeout with LAN seed: timeout = %s, want 300ms", got)
	}
}

func TestTCPAdaptiveSeedRTTSilentFloor(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1")
	silentDial := func(ctx context.Context, _ netip.Addr, _ int, timeout time.Duration) (net.Conn, time.Duration, error) {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		case <-timer.C:
			return nil, timeout, context.DeadlineExceeded
		}
	}

	var gotLANTimeout time.Duration
	startLAN := time.Now()
	tcpAdaptive(context.Background(), ip, []int{80}, TCPOptions{
		Workers:    1,
		MaxTimeout: 500 * time.Millisecond,
		SeedRTT:    2 * time.Millisecond,
	}, func(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) (net.Conn, time.Duration, error) {
		gotLANTimeout = timeout
		return silentDial(ctx, ip, port, timeout)
	})
	elapsedLAN := time.Since(startLAN)

	var gotNoSeedTimeout time.Duration
	startNoSeed := time.Now()
	tcpAdaptive(context.Background(), ip, []int{80}, TCPOptions{
		Workers:    1,
		MaxTimeout: 500 * time.Millisecond,
	}, func(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) (net.Conn, time.Duration, error) {
		gotNoSeedTimeout = timeout
		return silentDial(ctx, ip, port, timeout)
	})
	elapsedNoSeed := time.Since(startNoSeed)

	if gotLANTimeout != MinTimeoutLAN {
		t.Fatalf("LAN seeded timeout = %s, want %s", gotLANTimeout, MinTimeoutLAN)
	}
	if gotNoSeedTimeout != 500*time.Millisecond {
		t.Fatalf("unseeded timeout = %s, want 500ms", gotNoSeedTimeout)
	}
	if elapsedLAN >= elapsedNoSeed/2 {
		t.Fatalf("LAN seeded silent probe took %s, expected much faster than unseeded %s", elapsedLAN, elapsedNoSeed)
	}

	// Also verify TCPAdaptive end-to-end with SeedRTT on loopback.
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
	d := &netutil.Dialer{Limiter: netutil.NewLimiter(0), Timeout: time.Second}
	got := TCPAdaptive(context.Background(), netip.MustParseAddr("127.0.0.1"), []int{open}, TCPOptions{
		Workers:    2,
		Dialer:     d,
		MaxTimeout: time.Second,
		SeedRTT:    2 * time.Millisecond,
	})
	if len(got) != 1 || got[0] != open {
		t.Fatalf("TCPAdaptive with SeedRTT = %v, want [%d]", got, open)
	}
}
