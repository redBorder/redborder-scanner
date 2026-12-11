// Package portscan finds open TCP ports (full connect scan, no raw sockets
// needed) and answering UDP services (protocol-specific probes, since an
// empty UDP datagram rarely gets an answer).
package portscan

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"redborder-scanner/internal/netutil"
)

// TCPOptions tune a TCP scan of one host.
type TCPOptions struct {
	Workers int // concurrent connections for this host
	Dialer  *netutil.Dialer
	// Timeout of the first attempts, and the longest one: the policy
	// connect timeout. Once the host answers, the timeout follows its
	// round trip time (as nmap does), never under MinTimeout.
	MaxTimeout time.Duration
	MinTimeout time.Duration
	// Ports known to answer (discovery): probed first to measure the RTT.
	Seed []int
	// SeedRTT is an optional RTT measured during discovery (e.g. ICMP) to seed the estimator.
	SeedRTT time.Duration
	// Counts the ports probed (progress of the host), may be nil.
	Probed *atomic.Int64
}

// MinTimeout is the shortest connect timeout: far above the RTT of a LAN or
// of most WANs, and still short enough for hosts behind a firewall that
// drops (or rate limits its rejects) not to take tens of minutes.
const MinTimeout = 250 * time.Millisecond

// MinTimeoutLAN is the lower connect timeout floor used when discovery
// measured a LAN-grade RTT (< lanRTTThreshold).
const MinTimeoutLAN = 100 * time.Millisecond

// silentProbes: after this many attempts without a single answer the host
// filters everything silently; the timeout is lowered to silentTimeout.
const (
	silentProbes    = 512
	silentTimeout   = 500 * time.Millisecond
	lanRTTThreshold = 10 * time.Millisecond
)

// TCP returns the open ports of ip among ports, using up to workers
// concurrent connections for this host and a fixed timeout (the dialer's).
func TCP(ctx context.Context, ip netip.Addr, ports []int, workers int, d *netutil.Dialer) []int {
	return TCPAdaptive(ctx, ip, ports, TCPOptions{Workers: workers, Dialer: d, MaxTimeout: d.Timeout, MinTimeout: d.Timeout})
}

func newRTTEstimator(o TCPOptions) *rttEstimator {
	maxT := o.MaxTimeout
	if maxT <= 0 {
		maxT = 1500 * time.Millisecond
	}
	minT := o.MinTimeout
	if minT <= 0 {
		if o.SeedRTT > 0 && o.SeedRTT < lanRTTThreshold {
			minT = min(MinTimeoutLAN, maxT)
		} else {
			minT = min(MinTimeout, maxT)
		}
	} else if minT > maxT {
		minT = min(MinTimeout, maxT)
	}
	est := &rttEstimator{min: minT, max: maxT}
	if o.SeedRTT > 0 {
		est.sample(o.SeedRTT)
	}
	return est
}

// TCPAdaptive returns the open ports of ip among ports. Connect scan: an
// answer (SYN-ACK, RST, ICMP reject) is a round trip sample; a port that
// does not answer within the current timeout is filtered.
func TCPAdaptive(ctx context.Context, ip netip.Addr, ports []int, o TCPOptions) []int {
	return tcpAdaptive(ctx, ip, ports, o, o.Dialer.DialTimed)
}

func tcpAdaptive(ctx context.Context, ip netip.Addr, ports []int, o TCPOptions, dial dialTimedFunc) []int {
	if o.Workers <= 0 {
		o.Workers = 64
	}
	est := newRTTEstimator(o)
	var (
		mu   sync.Mutex
		open []int
		seen = map[int]bool{}
		wg   sync.WaitGroup
	)
	probe := func(p int) {
		if probePort(ctx, ip, p, dial, est, o.Probed, resourceRetryDelay) {
			mu.Lock()
			open = append(open, p)
			mu.Unlock()
		}
	}

	// the ports that answered during discovery first: they give the RTT
	// before the bulk of the scan starts
	inList := map[int]bool{}
	for _, p := range ports {
		inList[p] = true
	}
	for _, p := range o.Seed {
		if inList[p] && !seen[p] && ctx.Err() == nil {
			seen[p] = true
			probe(p)
		}
	}

	work := make(chan int)
	for i := 0; i < o.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range work {
				probe(p)
			}
		}()
	}
feed:
	for _, p := range ports {
		if seen[p] {
			continue
		}
		seen[p] = true
		select {
		case <-ctx.Done():
			break feed
		case work <- p:
		}
	}
	close(work)
	wg.Wait()
	sort.Ints(open)
	return open
}

type dialTimedFunc func(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) (net.Conn, time.Duration, error)

const resourceRetryDelay = 20 * time.Millisecond

func probePort(ctx context.Context, ip netip.Addr, p int, dial dialTimedFunc, est *rttEstimator, probed *atomic.Int64, retryDelay time.Duration) bool {
	if probed != nil {
		defer probed.Add(1)
	}
	c, took, err := dial(ctx, ip, p, est.timeout())
	if err != nil && netutil.IsResourceExhausted(err) {
		t := time.NewTimer(retryDelay)
		select {
		case <-ctx.Done():
			t.Stop()
			return false
		case <-t.C:
		}
		c, took, err = dial(ctx, ip, p, est.timeout())
	}
	switch {
	case err == nil:
		c.Close()
		est.sample(took)
		return true
	case netutil.Answered(err):
		est.sample(took)
	case netutil.IsResourceExhausted(err):
		// Local FD / ephemeral port exhaustion: do not count as a filtered miss.
	case ctx.Err() == nil:
		est.miss()
	}
	return false
}

// rttEstimator keeps the smoothed round trip time of a host (RFC 6298) and
// derives the connect timeout from it.
type rttEstimator struct {
	mu           sync.Mutex
	srtt, rttvar time.Duration
	samples      int
	misses       int
	min, max     time.Duration
}

func (e *rttEstimator) sample(d time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.samples == 0 {
		e.srtt, e.rttvar = d, d/2
	} else {
		delta := e.srtt - d
		if delta < 0 {
			delta = -delta
		}
		e.rttvar = (3*e.rttvar + delta) / 4
		e.srtt = (7*e.srtt + d) / 8
	}
	e.samples++
}

func (e *rttEstimator) miss() {
	e.mu.Lock()
	e.misses++
	e.mu.Unlock()
}

func (e *rttEstimator) timeout() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	t := e.max
	switch {
	case e.samples > 0:
		// twice the classic srtt + 4*rttvar: a connect also waits for the
		// SYN backlog of busy hosts
		t = 2 * (e.srtt + 4*e.rttvar)
	case e.misses >= silentProbes:
		t = silentTimeout
	}
	return max(e.min, min(t, e.max))
}

// UDPProbe is a request that makes a UDP service answer.
type UDPProbe struct {
	Port    int
	Name    string
	Payload func() []byte
}

// UDPResult is a UDP port that answered.
type UDPResult struct {
	Port     int
	Name     string
	Response []byte
}

// UDP sends each probe once and waits up to timeout for an answer.
func UDP(ctx context.Context, ip netip.Addr, probes []UDPProbe, timeout time.Duration, d *netutil.Dialer) []UDPResult {
	var (
		mu  sync.Mutex
		out []UDPResult
		wg  sync.WaitGroup
	)
	for _, pr := range probes {
		wg.Add(1)
		go func(pr UDPProbe) {
			defer wg.Done()
			resp := Exchange(ctx, ip, pr.Port, pr.Payload(), timeout, d)
			if len(resp) == 0 {
				return
			}
			mu.Lock()
			out = append(out, UDPResult{Port: pr.Port, Name: pr.Name, Response: resp})
			mu.Unlock()
		}(pr)
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

// Exchange sends one datagram and returns the first answer (nil on timeout).
func Exchange(ctx context.Context, ip netip.Addr, port int, payload []byte, timeout time.Duration, d *netutil.Dialer) []byte {
	if ctx.Err() != nil {
		return nil
	}
	c, err := d.DialUDP(ctx, ip, port)
	if err != nil {
		return nil
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	stop := context.AfterFunc(ctx, func() {
		_ = c.SetDeadline(time.Now())
	})
	defer stop()
	if _, err := c.Write(payload); err != nil {
		return nil
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil || n == 0 {
		return nil
	}
	return buf[:n]
}
