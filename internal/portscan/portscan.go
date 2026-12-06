// Package portscan finds open TCP ports (full connect scan, no raw sockets
// needed) and answering UDP services (protocol-specific probes, since an
// empty UDP datagram rarely gets an answer).
package portscan

import (
	"context"
	"net/netip"
	"sort"
	"sync"
	"time"

	"redborder-scanner/internal/netutil"
)

// TCP returns the open ports of ip among ports, using up to workers
// concurrent connections for this host.
func TCP(ctx context.Context, ip netip.Addr, ports []int, workers int, d *netutil.Dialer) []int {
	if workers <= 0 {
		workers = 64
	}
	var (
		mu   sync.Mutex
		open []int
		wg   sync.WaitGroup
	)
	work := make(chan int)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range work {
				c, err := d.Dial(ctx, ip, p)
				if err != nil {
					continue
				}
				c.Close()
				mu.Lock()
				open = append(open, p)
				mu.Unlock()
			}
		}()
	}
feed:
	for _, p := range ports {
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
	c, err := d.DialUDP(ctx, ip, port)
	if err != nil {
		return nil
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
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
