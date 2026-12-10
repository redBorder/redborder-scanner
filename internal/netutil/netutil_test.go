package netutil

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestLimiterUnlimited(t *testing.T) {
	ctx := context.Background()
	canceled, cancel := context.WithCancel(ctx)
	cancel()

	var nilLim *Limiter
	if err := nilLim.Wait(ctx); err != nil {
		t.Fatalf("nil limiter Wait(live): %v", err)
	}
	if !errors.Is(nilLim.Wait(canceled), context.Canceled) {
		t.Fatalf("nil limiter Wait(canceled) expected context.Canceled")
	}

	for _, rate := range []int{0, -1, -100} {
		l := NewLimiter(rate)
		for i := 0; i < 5; i++ {
			if err := l.Wait(ctx); err != nil {
				t.Fatalf("rate=%d Wait(live): %v", rate, err)
			}
		}
		if !errors.Is(l.Wait(canceled), context.Canceled) {
			t.Fatalf("rate=%d Wait(canceled) expected context.Canceled", rate)
		}
	}
}

func TestLimiterHugeRateNotUnlimited(t *testing.T) {
	l := NewLimiter(2_000_000_000)
	if l.interval <= 0 {
		t.Fatalf("expected positive interval for huge rate, got %v", l.interval)
	}
	if err := l.Wait(context.Background()); err != nil {
		t.Fatalf("Wait(live): %v", err)
	}
}

func TestLimiterRateSpacing(t *testing.T) {
	l := NewLimiter(50) // 20ms interval
	ctx := context.Background()
	start := time.Now()
	for i := 0; i < 4; i++ {
		if err := l.Wait(ctx); err != nil {
			t.Fatalf("Wait %d: %v", i, err)
		}
	}
	elapsed := time.Since(start)
	// 4 tokens = 3 intervals = 60ms (allow small timer jitter).
	if elapsed < 45*time.Millisecond {
		t.Fatalf("expected >= 45ms for 4 tokens at 50/s, got %v", elapsed)
	}
}

func TestLimiterCanceledCtxDoesNotBurnToken(t *testing.T) {
	l := NewLimiter(10) // 100ms interval
	ctx := context.Background()

	// Prime and let the bucket become idle.
	if err := l.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(115 * time.Millisecond)

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	for i := 0; i < 5; i++ {
		if err := l.Wait(canceled); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled Wait %d: got %v, want context.Canceled", i, err)
		}
	}

	// Next live call must not have been pushed out by the 5 canceled calls.
	start := time.Now()
	if err := l.Wait(ctx); err != nil {
		t.Fatalf("live Wait after canceled calls: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("canceled calls burned tokens: live Wait took %v", elapsed)
	}
}

func TestLimiterCancelWhileWaiting(t *testing.T) {
	l := NewLimiter(2) // 500ms interval
	if err := l.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := l.Wait(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("Wait did not return promptly on ctx cancel: %v", elapsed)
	}
}

func TestHostLimiterUnlimited(t *testing.T) {
	ctx := context.Background()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	ip := netip.MustParseAddr("10.0.0.1")

	var nilHL *HostLimiter
	if err := nilHL.Wait(ctx, ip); err != nil {
		t.Fatalf("nil HostLimiter Wait(live): %v", err)
	}
	if !errors.Is(nilHL.Wait(canceled, ip), context.Canceled) {
		t.Fatalf("nil HostLimiter Wait(canceled) expected context.Canceled")
	}

	var zeroHL HostLimiter
	if err := zeroHL.Wait(ctx, ip); err != nil {
		t.Fatalf("zero HostLimiter Wait(live): %v", err)
	}
	if !errors.Is(zeroHL.Wait(canceled, ip), context.Canceled) {
		t.Fatalf("zero HostLimiter Wait(canceled) expected context.Canceled")
	}

	for _, rate := range []int{0, -1, -100} {
		hl := NewHostLimiter(rate)
		for i := 0; i < 5; i++ {
			if err := hl.Wait(ctx, ip); err != nil {
				t.Fatalf("rate=%d Wait(live): %v", rate, err)
			}
		}
		if !errors.Is(hl.Wait(canceled, ip), context.Canceled) {
			t.Fatalf("rate=%d Wait(canceled) expected context.Canceled", rate)
		}
	}
}

func TestHostLimiterIndependentPerIP(t *testing.T) {
	hl := NewHostLimiter(20) // 50ms interval per host
	ctx := context.Background()
	ip1 := netip.MustParseAddr("10.0.0.1")
	ip2 := netip.MustParseAddr("10.0.0.2")
	ip1Mapped := netip.MustParseAddr("::ffff:10.0.0.1")

	// First call to ip1 consumes its immediate token.
	if err := hl.Wait(ctx, ip1); err != nil {
		t.Fatalf("ip1 first Wait: %v", err)
	}

	// Call to ip2 must NOT be blocked by ip1's rate limit.
	start := time.Now()
	if err := hl.Wait(ctx, ip2); err != nil {
		t.Fatalf("ip2 first Wait: %v", err)
	}
	if elapsed := time.Since(start); elapsed >= 25*time.Millisecond {
		t.Fatalf("ip2 Wait blocked by ip1: took %v", elapsed)
	}

	// Second call to ip1 must wait ~50ms.
	start = time.Now()
	if err := hl.Wait(ctx, ip1); err != nil {
		t.Fatalf("ip1 second Wait: %v", err)
	}
	if elapsed := time.Since(start); elapsed < 35*time.Millisecond {
		t.Fatalf("expected >= 35ms spacing for same IP, got %v", elapsed)
	}

	// IPv4-mapped IPv6 address must share the same limiter as IPv4 (via Unmap).
	start = time.Now()
	if err := hl.Wait(ctx, ip1Mapped); err != nil {
		t.Fatalf("ip1Mapped Wait: %v", err)
	}
	if elapsed := time.Since(start); elapsed < 35*time.Millisecond {
		t.Fatalf("expected >= 35ms spacing for mapped IPv4, got %v", elapsed)
	}

	// Context cancellation during wait returns promptly.
	cctx, cancel := context.WithTimeout(ctx, 15*time.Millisecond)
	defer cancel()
	if err := hl.Wait(cctx, ip1); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Wait with short deadline: got %v, want DeadlineExceeded", err)
	}

	// Concurrent Wait calls across distinct and shared IPs must be race-free.
	hlConc := NewHostLimiter(1000)
	var wg sync.WaitGroup
	ips := []netip.Addr{
		netip.MustParseAddr("10.0.1.1"),
		netip.MustParseAddr("10.0.1.2"),
		netip.MustParseAddr("::ffff:10.0.1.1"),
		netip.MustParseAddr("2001:db8::1"),
	}
	errs := make(chan error, len(ips)*4)
	for _, addr := range ips {
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func(target netip.Addr) {
				defer wg.Done()
				if err := hlConc.Wait(ctx, target); err != nil {
					errs <- err
				}
			}(addr)
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent HostLimiter.Wait failed: %v", err)
	}
}

func TestDialerHostLimiterDoesNotPolluteRTT(t *testing.T) {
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
			_ = c.Close()
		}
	}()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	tcpAP := netip.MustParseAddrPort(ln.Addr().String())
	udpAP := netip.MustParseAddrPort(pc.LocalAddr().String())
	d := &Dialer{
		HostLimiter: NewHostLimiter(20), // 50ms per-host interval
		Timeout:     time.Second,
	}

	// Prime the per-host limiter for 127.0.0.1.
	c, err := d.Dial(context.Background(), tcpAP.Addr(), int(tcpAP.Port()))
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	_ = c.Close()

	// DialTimed must wait ~50ms in HostLimiter, but RTT must exclude that wait.
	wallStart := time.Now()
	c2, rtt, err := d.DialTimed(context.Background(), tcpAP.Addr(), int(tcpAP.Port()), time.Second)
	wall := time.Since(wallStart)
	if err != nil {
		t.Fatalf("DialTimed: %v", err)
	}
	_ = c2.Close()

	if wall < 35*time.Millisecond {
		t.Fatalf("expected HostLimiter wait in wall time, got %v", wall)
	}
	if rtt >= 30*time.Millisecond {
		t.Fatalf("DialTimed RTT included HostLimiter wait: rtt=%v wall=%v", rtt, wall)
	}

	// DialUDP to the same IP must also honor HostLimiter.
	udpStart := time.Now()
	uc, err := d.DialUDP(context.Background(), udpAP.Addr(), int(udpAP.Port()))
	udpWall := time.Since(udpStart)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	_ = uc.Close()
	if udpWall < 35*time.Millisecond {
		t.Fatalf("expected HostLimiter wait in DialUDP wall time, got %v", udpWall)
	}
}

func TestDialerDialAndDialTimed(t *testing.T) {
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
			_ = c.Close()
		}
	}()

	ap := netip.MustParseAddrPort(ln.Addr().String())
	d := &Dialer{Limiter: NewLimiter(20), Timeout: time.Second} // 50ms interval

	c, err := d.Dial(context.Background(), ap.Addr(), int(ap.Port()))
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	_ = c.Close()

	// Next call must wait ~50ms in the limiter; RTT must exclude that wait.
	wallStart := time.Now()
	c2, rtt, err := d.DialTimed(context.Background(), ap.Addr(), int(ap.Port()), time.Second)
	wall := time.Since(wallStart)
	if err != nil {
		t.Fatalf("DialTimed: %v", err)
	}
	_ = c2.Close()

	if wall < 35*time.Millisecond {
		t.Fatalf("expected limiter wait in wall time, got %v", wall)
	}
	if rtt >= 30*time.Millisecond {
		t.Fatalf("DialTimed RTT included limiter wait: rtt=%v wall=%v", rtt, wall)
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.Dial(canceled, ap.Addr(), int(ap.Port())); !errors.Is(err, context.Canceled) {
		t.Fatalf("Dial(canceled): got %v, want context.Canceled", err)
	}
	if _, _, err := d.DialTimed(canceled, ap.Addr(), int(ap.Port()), time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("DialTimed(canceled): got %v, want context.Canceled", err)
	}
}

func TestDialerDialUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	ap := netip.MustParseAddrPort(pc.LocalAddr().String())
	d := &Dialer{Timeout: time.Second}

	c, err := d.DialUDP(context.Background(), ap.Addr(), int(ap.Port()))
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	_ = c.Close()

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.DialUDP(canceled, ap.Addr(), int(ap.Port())); !errors.Is(err, context.Canceled) {
		t.Fatalf("DialUDP(canceled): got %v, want context.Canceled", err)
	}
}

func TestDialerMaxOpenSemaphore(t *testing.T) {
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
			_ = c.Close()
		}
	}()
	ap := netip.MustParseAddrPort(ln.Addr().String())

	// Default MaxOpen (<= 0) computes budget clamped to [64, 4096].
	def := &Dialer{Timeout: time.Second}
	if cap(def.semaphore()) < 64 || cap(def.semaphore()) > 4096 {
		t.Fatalf("default semaphore cap %d outside [64, 4096]", cap(def.semaphore()))
	}

	// MaxOpen=1: occupying the only slot blocks Dial/DialTimed/DialUDP and honors ctx.Done().
	d := &Dialer{Timeout: time.Second, MaxOpen: 1}
	sem := d.semaphore()
	if cap(sem) != 1 {
		t.Fatalf("expected cap 1, got %d", cap(sem))
	}
	sem <- struct{}{} // occupy slot

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if _, err := d.Dial(ctx, ap.Addr(), int(ap.Port())); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Dial while semaphore full: got %v, want DeadlineExceeded", err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel2()
	if _, err := d.DialUDP(ctx2, ap.Addr(), int(ap.Port())); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("DialUDP while semaphore full: got %v, want DeadlineExceeded", err)
	}

	// Release slot after 45ms and verify DialTimed RTT excludes semaphore wait.
	go func() {
		time.Sleep(45 * time.Millisecond)
		<-sem
	}()
	wallStart := time.Now()
	c, rtt, err := d.DialTimed(context.Background(), ap.Addr(), int(ap.Port()), time.Second)
	wall := time.Since(wallStart)
	if err != nil {
		t.Fatalf("DialTimed after semaphore release: %v", err)
	}
	_ = c.Close()
	if wall < 35*time.Millisecond {
		t.Fatalf("expected semaphore wait in wall time, got %v", wall)
	}
	if rtt >= 30*time.Millisecond {
		t.Fatalf("DialTimed RTT included semaphore wait: rtt=%v wall=%v", rtt, wall)
	}

	// Concurrent dials under MaxOpen=2 must complete cleanly and release all slots.
	d2 := &Dialer{Timeout: time.Second, MaxOpen: 2}
	var wg sync.WaitGroup
	errs := make(chan error, 12)
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := d2.Dial(context.Background(), ap.Addr(), int(ap.Port()))
			if err != nil {
				errs <- err
				return
			}
			_ = conn.Close()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent dial failed: %v", err)
	}
	if len(d2.semaphore()) != 0 {
		t.Fatalf("semaphore leaked %d slots", len(d2.semaphore()))
	}
}

func TestAddr(t *testing.T) {
	if got := Addr(netip.MustParseAddr("10.0.0.1"), 80); got != "10.0.0.1:80" {
		t.Fatalf("IPv4 Addr = %q", got)
	}
	if got := Addr(netip.MustParseAddr("2001:db8::1"), 443); got != "[2001:db8::1]:443" {
		t.Fatalf("IPv6 Addr = %q", got)
	}
}

func TestErrorClassifiers(t *testing.T) {
	wrap := func(e error) error { return fmt.Errorf("dial: %w", e) }

	for _, e := range []error{syscall.ECONNREFUSED, syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.EACCES} {
		if !Answered(wrap(e)) {
			t.Errorf("Answered(%v) = false, want true", e)
		}
	}
	for _, e := range []error{nil, syscall.ETIMEDOUT, syscall.EMFILE} {
		if Answered(e) {
			t.Errorf("Answered(%v) = true, want false", e)
		}
	}

	if !IsRefused(wrap(syscall.ECONNREFUSED)) {
		t.Errorf("IsRefused(ECONNREFUSED) = false")
	}
	if IsRefused(wrap(syscall.EHOSTUNREACH)) || IsRefused(nil) {
		t.Errorf("IsRefused unexpected true")
	}

	for _, e := range []error{syscall.EMFILE, syscall.ENFILE, syscall.EADDRNOTAVAIL} {
		if !IsResourceExhausted(wrap(e)) {
			t.Errorf("IsResourceExhausted(%v) = false, want true", e)
		}
	}
	for _, e := range []error{nil, syscall.ECONNREFUSED, syscall.ETIMEDOUT} {
		if IsResourceExhausted(e) {
			t.Errorf("IsResourceExhausted(%v) = true, want false", e)
		}
	}
}

func TestLocalAddrs(t *testing.T) {
	addrs := LocalAddrs()
	for a := range addrs {
		if a.IsLoopback() {
			t.Errorf("LocalAddrs returned loopback %v", a)
		}
		if a.Is4In6() {
			t.Errorf("LocalAddrs returned un-unmapped 4-in-6 %v", a)
		}
	}
}
