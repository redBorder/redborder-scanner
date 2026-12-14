// Package netutil holds the pieces shared by every network stage: the global
// connection rate limiter and a dialer that honours it.
package netutil

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// Limiter is a token bucket shared by the whole scan: it caps the number of
// new connections / probes per second so the scan never floods a network.
type Limiter struct {
	mu       sync.Mutex
	interval time.Duration
	next     time.Time
}

// NewLimiter allows rate operations per second (rate <= 0: unlimited).
func NewLimiter(rate int) *Limiter {
	if rate <= 0 {
		return &Limiter{}
	}
	interval := time.Second / time.Duration(rate)
	if interval <= 0 {
		interval = time.Nanosecond
	}
	return &Limiter{interval: interval}
}

// Wait blocks until the next operation is allowed or ctx ends.
func (l *Limiter) Wait(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if l == nil || l.interval == 0 {
		return nil
	}
	l.mu.Lock()
	if err := ctx.Err(); err != nil {
		l.mu.Unlock()
		return err
	}
	now := time.Now()
	if l.next.Before(now) {
		l.next = now
	}
	wait := l.next.Sub(now)
	l.next = l.next.Add(l.interval)
	l.mu.Unlock()
	if wait <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// HostLimiter enforces an independent per-IP rate limit so no single target is
// flooded even when global scan concurrency is high.
type HostLimiter struct {
	rate     int
	mu       sync.Mutex
	limiters map[netip.Addr]*Limiter
}

// NewHostLimiter allows ratePerHost operations per second to each distinct IP
// (ratePerHost <= 0: unlimited).
func NewHostLimiter(ratePerHost int) *HostLimiter {
	if ratePerHost <= 0 {
		return &HostLimiter{}
	}
	return &HostLimiter{
		rate:     ratePerHost,
		limiters: map[netip.Addr]*Limiter{},
	}
}

// Wait blocks until the next operation to ip is allowed or ctx ends.
func (h *HostLimiter) Wait(ctx context.Context, ip netip.Addr) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if h == nil || h.rate <= 0 {
		return nil
	}
	key := ip.Unmap()
	h.mu.Lock()
	if h.limiters == nil {
		h.limiters = map[netip.Addr]*Limiter{}
	}
	lim := h.limiters[key]
	if lim == nil {
		lim = NewLimiter(h.rate)
		h.limiters[key] = lim
	}
	h.mu.Unlock()
	return lim.Wait(ctx)
}

const (
	minOpenFDs     = 64
	maxOpenFDs     = 4096
	reservedFDs    = 128
	fallbackMaxFDs = 512
)

func defaultMaxOpen() int {
	var rlim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rlim); err != nil {
		return fallbackMaxFDs
	}
	if rlim.Cur <= reservedFDs+minOpenFDs {
		return minOpenFDs
	}
	avail := rlim.Cur - reservedFDs
	if avail > maxOpenFDs {
		return maxOpenFDs
	}
	return int(avail)
}

// Dialer opens rate-limited TCP and UDP connections bounded by an FD semaphore.
type Dialer struct {
	Limiter     *Limiter
	HostLimiter *HostLimiter
	Timeout     time.Duration
	MaxOpen     int

	semOnce sync.Once
	sem     chan struct{}
}

func (d *Dialer) semaphore() chan struct{} {
	d.semOnce.Do(func() {
		n := d.MaxOpen
		if n <= 0 {
			n = defaultMaxOpen()
		}
		d.sem = make(chan struct{}, n)
	})
	return d.sem
}

func (d *Dialer) acquire(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sem := d.semaphore()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case sem <- struct{}{}:
		return func() { <-sem }, nil
	}
}

// Addr formats host:port for IPv4 and IPv6.
func Addr(ip netip.Addr, port int) string {
	return net.JoinHostPort(ip.String(), strconv.Itoa(port))
}

// Dial connects to ip:port over TCP.
func (d *Dialer) Dial(ctx context.Context, ip netip.Addr, port int) (net.Conn, error) {
	if err := d.HostLimiter.Wait(ctx, ip); err != nil {
		return nil, err
	}
	if err := d.Limiter.Wait(ctx); err != nil {
		return nil, err
	}
	release, err := d.acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	nd := net.Dialer{Timeout: d.Timeout}
	return nd.DialContext(ctx, "tcp", Addr(ip, port))
}

// DialTimed connects to ip:port over TCP with its own timeout and returns
// how long the connection attempt took on the wire (without the wait for
// the limiter or semaphore): a round trip when the port answered (open or RST).
func (d *Dialer) DialTimed(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) (net.Conn, time.Duration, error) {
	if err := d.HostLimiter.Wait(ctx, ip); err != nil {
		return nil, 0, err
	}
	if err := d.Limiter.Wait(ctx); err != nil {
		return nil, 0, err
	}
	release, err := d.acquire(ctx)
	if err != nil {
		return nil, 0, err
	}
	defer release()
	nd := net.Dialer{Timeout: timeout}
	start := time.Now()
	c, err := nd.DialContext(ctx, "tcp", Addr(ip, port))
	return c, time.Since(start), err
}

// Answered tells whether a failed dial got an answer from the network (a
// RST, or an ICMP unreachable/prohibited of a firewall that rejects): it
// measured a round trip, unlike a timeout.
func Answered(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EACCES)
}

// DialUDP opens a connected UDP socket to ip:port.
func (d *Dialer) DialUDP(ctx context.Context, ip netip.Addr, port int) (net.Conn, error) {
	if err := d.HostLimiter.Wait(ctx, ip); err != nil {
		return nil, err
	}
	if err := d.Limiter.Wait(ctx); err != nil {
		return nil, err
	}
	release, err := d.acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	nd := net.Dialer{Timeout: d.Timeout}
	return nd.DialContext(ctx, "udp", Addr(ip, port))
}

// IsRefused tells whether a dial error is a TCP RST: the port is closed but
// the host is alive.
func IsRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}

// IsResourceExhausted tells whether a dial error indicates local FD or
// ephemeral port exhaustion rather than a target or network failure.
func IsResourceExhausted(err error) bool {
	return errors.Is(err, syscall.EMFILE) ||
		errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.EADDRNOTAVAIL)
}

// LocalAddrs returns the (non loopback) addresses of the interfaces of this
// machine. Loopback targets are refused by the webui already.
func LocalAddrs() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && !p.Addr().IsLoopback() {
			out[p.Addr().Unmap()] = true
		}
	}
	return out
}
