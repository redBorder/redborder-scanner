// Package discovery finds which targets are alive: ICMP echo, TCP "ping"
// (a SYN-ACK or a RST proves the host exists), the kernel neighbour table
// for MAC addresses and reverse DNS for names.
package discovery

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"redborder-scanner/internal/netutil"
	"redborder-scanner/internal/portscan"
)

// Alive describes why a host is considered up.
type Alive struct {
	Reason    string        // icmp | tcp/<port> | assumed
	TTL       int           // from the ICMP echo reply, 0 if unknown
	RTT       time.Duration // measured round trip time from ICMP or TCP ping, 0 if unknown
	OpenPorts []int         // ports that answered SYN-ACK during the TCP ping
}

// Options for a sweep.
type Options struct {
	ICMP                bool
	TCP                 bool
	RawSYN              bool // prefer stateless raw TCP SYN ping when CAP_NET_RAW is available
	OnRawSYNUnavailable func()
	Ports               []int
	Timeout             time.Duration
	Workers             int
	Dialer              *netutil.Dialer
}

var (
	pingSweep4Fn = pingSweep
	pingSweep6Fn = pingSweep6
	synPingFn    = portscan.SYNPing
	tcpPingFn    = tcpPing
)

// Sweep returns the live hosts among addrs.
func Sweep(ctx context.Context, addrs []netip.Addr, o Options) map[netip.Addr]*Alive {
	alive := map[netip.Addr]*Alive{}
	unreachable := map[netip.Addr]bool{}
	var mu sync.Mutex

	if o.ICMP {
		var lim *netutil.Limiter
		if o.Dialer != nil {
			lim = o.Dialer.Limiter
		}
		found4, unreach4 := pingSweep4Fn(ctx, addrs, lim, o.Timeout)
		for a, r := range found4 {
			alive[a] = &Alive{Reason: "icmp", TTL: r.ttl, RTT: r.rtt}
		}
		for a := range unreach4 {
			unreachable[a] = true
		}
		hasV6 := false
		for _, a := range addrs {
			if a.Is6() {
				hasV6 = true
				break
			}
		}
		if hasV6 && ctx.Err() == nil {
			found6, unreach6 := pingSweep6Fn(ctx, addrs, lim, o.Timeout)
			for a, r := range found6 {
				alive[a] = &Alive{Reason: "icmp", TTL: r.ttl, RTT: r.rtt}
			}
			for a := range unreach6 {
				unreachable[a] = true
			}
		}
	}
	if !o.TCP || ctx.Err() != nil {
		return alive
	}

	var (
		synV4, synV6   []netip.Addr
		connectTargets []netip.Addr
		origByUnmapped = make(map[netip.Addr]netip.Addr)
	)
	for _, a := range addrs {
		if _, known := alive[a]; known {
			continue
		}
		if unreachable[a] {
			continue
		}
		if o.RawSYN && !a.Unmap().IsLoopback() && a.Zone() == "" {
			u := a.Unmap()
			origByUnmapped[u] = a
			if u.Is4() {
				synV4 = append(synV4, a)
			} else {
				synV6 = append(synV6, a)
			}
		} else {
			connectTargets = append(connectTargets, a)
		}
	}

	if o.RawSYN && (len(synV4) > 0 || len(synV6) > 0) && ctx.Err() == nil {
		var lim *netutil.Limiter
		var hostLim *netutil.HostLimiter
		if o.Dialer != nil {
			lim = o.Dialer.Limiter
			hostLim = o.Dialer.HostLimiter
		}
		waitAfter := 600 * time.Millisecond
		if o.Timeout > 0 && o.Timeout < waitAfter {
			waitAfter = o.Timeout
		}
		synOpts := portscan.SYNOptions{
			Limiter:     lim,
			HostLimiter: hostLim,
			WaitAfter:   waitAfter,
		}
		var anySucceeded, anyUnavail bool
		for _, famTargets := range [][]netip.Addr{synV4, synV6} {
			if len(famTargets) == 0 || ctx.Err() != nil {
				continue
			}
			synRes, err := synPingFn(ctx, famTargets, o.Ports, synOpts)
			if err == nil {
				anySucceeded = true
				for a, r := range synRes {
					key := a
					if orig, ok := origByUnmapped[a]; ok {
						key = orig
					}
					switch {
					case r.OpenPort > 0:
						alive[key] = &Alive{Reason: "tcp/" + itoa(r.OpenPort), OpenPorts: []int{r.OpenPort}, RTT: r.RTT}
					case r.RSTPort > 0:
						alive[key] = &Alive{Reason: "tcp-rst/" + itoa(r.RSTPort), RTT: r.RTT}
					}
				}
			} else {
				if errors.Is(err, portscan.ErrSYNUnavailable) {
					anyUnavail = true
				}
				if ctx.Err() == nil {
					connectTargets = append(connectTargets, famTargets...)
				}
			}
		}
		if !anySucceeded && anyUnavail && o.OnRawSYNUnavailable != nil {
			o.OnRawSYNUnavailable()
		}
	}

	if len(connectTargets) == 0 || ctx.Err() != nil {
		return alive
	}

	work := make(chan netip.Addr)
	var wg sync.WaitGroup
	workers := o.Workers
	if workers <= 0 {
		workers = 32
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for a := range work {
				reason, open, rtt := tcpPingFn(ctx, a, o.Ports, o.Dialer)
				if reason == "" {
					continue
				}
				mu.Lock()
				if cur, ok := alive[a]; ok {
					cur.OpenPorts = open
					if cur.RTT == 0 && rtt > 0 {
						cur.RTT = rtt
					}
				} else {
					alive[a] = &Alive{Reason: reason, OpenPorts: open, RTT: rtt}
				}
				mu.Unlock()
			}
		}()
	}
feed:
	for _, a := range connectTargets {
		mu.Lock()
		_, known := alive[a]
		mu.Unlock()
		if known {
			continue
		}
		select {
		case <-ctx.Done():
			break feed
		case work <- a:
		}
	}
	close(work)
	wg.Wait()
	return alive
}

const (
	tcpPingConcurrency = 5
	tcpPingMaxTimeout  = 500 * time.Millisecond
)

func tcpPingProbeTimeout(d *netutil.Dialer) time.Duration {
	if d != nil && d.Timeout > 0 && d.Timeout < tcpPingMaxTimeout {
		return d.Timeout
	}
	return tcpPingMaxTimeout
}

// tcpPing probes up to tcpPingConcurrency ports in parallel and stops at the
// first port that answers (open or RST) or on host/network unreachable.
func tcpPing(ctx context.Context, a netip.Addr, ports []int, d *netutil.Dialer) (string, []int, time.Duration) {
	probeTimeout := tcpPingProbeTimeout(d)
	return tcpPingWithDial(ctx, a, ports, func(pctx context.Context, ip netip.Addr, port int) (net.Conn, time.Duration, error) {
		return d.DialTimed(pctx, ip, port, probeTimeout)
	})
}

func tcpPingWithDial(
	ctx context.Context,
	a netip.Addr,
	ports []int,
	dial func(context.Context, netip.Addr, int) (net.Conn, time.Duration, error),
) (string, []int, time.Duration) {
	if len(ports) == 0 || ctx.Err() != nil {
		return "", nil, 0
	}
	pctx, pcancel := context.WithCancel(ctx)
	defer pcancel()

	portCh := make(chan int, len(ports))
	for _, p := range ports {
		portCh <- p
	}
	close(portCh)

	workers := min(tcpPingConcurrency, len(ports))
	var (
		mu     sync.Mutex
		found  bool
		reason string
		open   []int
		rtt    time.Duration
		wg     sync.WaitGroup
	)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range portCh {
				if pctx.Err() != nil {
					return
				}
				c, took, err := dial(pctx, a, p)
				if err == nil {
					_ = c.Close()
					mu.Lock()
					if !found {
						found = true
						reason = "tcp/" + itoa(p)
						open = []int{p}
						rtt = took
					}
					mu.Unlock()
					pcancel()
					return
				}
				if netutil.IsRefused(err) {
					mu.Lock()
					if !found {
						found = true
						reason = "tcp-rst/" + itoa(p)
						rtt = took
					}
					mu.Unlock()
					pcancel()
					return
				}
				// host unreachable / no route: give up on this host early
				if errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) {
					pcancel()
					return
				}
			}
		}()
	}
	wg.Wait()
	return reason, open, rtt
}

func itoa(i int) string { return strconv.Itoa(i) }

// ---------------------------------------------------------------------
// ICMP
// ---------------------------------------------------------------------

const icmpPayload = "rbscan01"

type pingResult struct {
	ttl int
	rtt time.Duration
}

type icmpKey4 struct {
	addr [4]byte
	seq  uint16
}

type icmpKey6 struct {
	addr [16]byte
	seq  uint16
}

func recordICMP4Reply(res map[netip.Addr]pingResult, unreach map[netip.Addr]bool, wanted map[[4]byte]netip.Addr, sentAt map[icmpKey4]time.Time, addr [4]byte, ttl int, seq uint16) bool {
	a, ok := wanted[addr]
	if !ok {
		return false
	}
	delete(unreach, a)
	if _, seen := res[a]; !seen {
		var rtt time.Duration
		if sent, ok := sentAt[icmpKey4{addr: addr, seq: seq}]; ok {
			rtt = measuredRTT(sent)
		}
		res[a] = pingResult{ttl: ttl, rtt: rtt}
	}
	return len(res)+len(unreach) == len(wanted)
}

func recordICMP4Unreachable(res map[netip.Addr]pingResult, unreach map[netip.Addr]bool, wanted map[[4]byte]netip.Addr, addr [4]byte) bool {
	a, ok := wanted[addr]
	if !ok {
		return false
	}
	if _, alive := res[a]; alive {
		return false
	}
	unreach[a] = true
	return len(res)+len(unreach) == len(wanted)
}

func recordICMP6Reply(res map[netip.Addr]pingResult, unreach map[netip.Addr]bool, wanted map[[16]byte]netip.Addr, sentAt map[icmpKey6]time.Time, addr [16]byte, ttl int, seq uint16) bool {
	a, ok := wanted[addr]
	if !ok {
		return false
	}
	delete(unreach, a)
	if _, seen := res[a]; !seen {
		var rtt time.Duration
		if sent, ok := sentAt[icmpKey6{addr: addr, seq: seq}]; ok {
			rtt = measuredRTT(sent)
		}
		res[a] = pingResult{ttl: ttl, rtt: rtt}
	}
	return len(res)+len(unreach) == len(wanted)
}

func recordICMP6Unreachable(res map[netip.Addr]pingResult, unreach map[netip.Addr]bool, wanted map[[16]byte]netip.Addr, addr [16]byte) bool {
	a, ok := wanted[addr]
	if !ok {
		return false
	}
	if _, alive := res[a]; alive {
		return false
	}
	unreach[a] = true
	return len(res)+len(unreach) == len(wanted)
}

func measuredRTT(sent time.Time) time.Duration {
	if sent.IsZero() {
		return 0
	}
	if d := time.Since(sent); d > 0 {
		return d
	}
	return 0
}

func isTempRecvErr(err error) bool {
	return errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR)
}

func waitRetryDelay(ctx context.Context, done <-chan struct{}, d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	start := time.Now()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-done:
	case <-ctx.Done():
	case <-t.C:
	}
	return time.Since(start)
}

// pingSweep sends ICMP echo requests per IPv4 address (with one retry pass
// for hosts that did not answer quickly) and collects replies until timeout
// or until every target has answered. It needs a raw socket (root) to read the
// reply TTL; without privileges it falls back to an unprivileged ping socket
// (net.ipv4.ping_group_range) and reports TTL 0.
func pingSweep(ctx context.Context, addrs []netip.Addr, lim *netutil.Limiter, timeout time.Duration) (map[netip.Addr]pingResult, map[netip.Addr]bool) {
	res := map[netip.Addr]pingResult{}
	unreach := map[netip.Addr]bool{}
	wanted := make(map[[4]byte]netip.Addr, len(addrs))
	var v4 []netip.Addr
	for _, a := range addrs {
		if !a.Is4() {
			continue
		}
		k := a.As4()
		if _, dup := wanted[k]; dup {
			continue
		}
		wanted[k] = a
		v4 = append(v4, a)
	}
	if len(v4) == 0 {
		return res, unreach
	}
	raw := true
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_ICMP)
	if err != nil {
		raw = false
		fd, err = syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_ICMP)
		if err != nil {
			return res, unreach
		}
	}
	defer syscall.Close(fd)
	rcvTimeout := 200 * time.Millisecond
	if timeout > 0 && timeout < rcvTimeout {
		rcvTimeout = max(timeout, 10*time.Millisecond)
	}
	tv := syscall.NsecToTimeval(rcvTimeout.Nanoseconds())
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	id := uint16(os.Getpid() & 0xffff)
	var mu sync.Mutex
	sentAt := make(map[icmpKey4]time.Time, len(v4))
	done := make(chan struct{})
	deadline := time.Now().Add(24 * time.Hour) // moved to now+remaining once requests are sent
	var deadlineMu sync.Mutex

	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for {
			deadlineMu.Lock()
			dl := deadline
			deadlineMu.Unlock()
			if time.Now().After(dl) || ctx.Err() != nil {
				return
			}
			mu.Lock()
			allDone := len(res)+len(unreach) == len(v4)
			mu.Unlock()
			if allDone {
				return
			}
			n, from, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil {
				if isTempRecvErr(err) {
					continue
				}
				return
			}
			if n <= 0 {
				continue
			}
			sa, ok := from.(*syscall.SockaddrInet4)
			if !ok {
				continue
			}
			if ttl, seq, ok := parseICMPv4Reply(buf[:n], raw, id); ok {
				if _, ok := wanted[sa.Addr]; ok {
					mu.Lock()
					doneAll := recordICMP4Reply(res, unreach, wanted, sentAt, sa.Addr, ttl, seq)
					mu.Unlock()
					if doneAll {
						return
					}
				}
				continue
			}
			if dst, ok := parseICMPv4Unreachable(buf[:n], raw, id); ok {
				if _, ok := wanted[dst]; ok {
					mu.Lock()
					doneAll := recordICMP4Unreachable(res, unreach, wanted, dst)
					mu.Unlock()
					if doneAll {
						return
					}
				}
			}
		}
	}()

	for i, a := range v4 {
		if lim.Wait(ctx) != nil {
			break
		}
		k := a.As4()
		seq := uint16(i)
		msg := echoRequest(id, seq)
		sa := &syscall.SockaddrInet4{Addr: k}
		mu.Lock()
		sentAt[icmpKey4{addr: k, seq: seq}] = time.Now()
		mu.Unlock()
		_ = syscall.Sendto(fd, msg, 0, sa)
	}

	var waited time.Duration
	if ctx.Err() == nil {
		mu.Lock()
		pending := len(res)+len(unreach) < len(v4)
		mu.Unlock()
		if pending {
			retryWait := min(timeout/3, 300*time.Millisecond)
			waited = waitRetryDelay(ctx, done, retryWait)
		}
		if ctx.Err() == nil {
			var missing []netip.Addr
			mu.Lock()
			for _, a := range v4 {
				if _, seen := res[a]; !seen && !unreach[a] {
					missing = append(missing, a)
				}
			}
			mu.Unlock()
			for i, a := range missing {
				if lim.Wait(ctx) != nil {
					break
				}
				k := a.As4()
				seq := uint16(len(v4) + i)
				msg := echoRequest(id, seq)
				sa := &syscall.SockaddrInet4{Addr: k}
				mu.Lock()
				sentAt[icmpKey4{addr: k, seq: seq}] = time.Now()
				mu.Unlock()
				_ = syscall.Sendto(fd, msg, 0, sa)
			}
		}
	}

	rem := timeout - waited
	if rem < 0 {
		rem = 0
	}
	deadlineMu.Lock()
	deadline = time.Now().Add(rem)
	deadlineMu.Unlock()
	<-done
	return res, unreach
}

// pingSweep6 sends ICMPv6 echo requests per IPv6 address (with one retry pass
// for hosts that did not answer quickly) and collects replies until timeout
// or until every target has answered. On a raw socket it enables
// IPV6_RECVHOPLIMIT to extract the Hop Limit (TTL) from ancillary data.
func pingSweep6(ctx context.Context, addrs []netip.Addr, lim *netutil.Limiter, timeout time.Duration) (map[netip.Addr]pingResult, map[netip.Addr]bool) {
	res := map[netip.Addr]pingResult{}
	unreach := map[netip.Addr]bool{}
	wanted := make(map[[16]byte]netip.Addr, len(addrs))
	var v6 []netip.Addr
	for _, a := range addrs {
		if !a.Is6() {
			continue
		}
		k := a.As16()
		if _, dup := wanted[k]; dup {
			continue
		}
		wanted[k] = a
		v6 = append(v6, a)
	}
	if len(v6) == 0 {
		return res, unreach
	}
	raw := true
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW, syscall.IPPROTO_ICMPV6)
	if err != nil {
		raw = false
		fd, err = syscall.Socket(syscall.AF_INET6, syscall.SOCK_DGRAM, syscall.IPPROTO_ICMPV6)
		if err != nil {
			return res, unreach
		}
	}
	defer syscall.Close(fd)
	rcvTimeout := 200 * time.Millisecond
	if timeout > 0 && timeout < rcvTimeout {
		rcvTimeout = max(timeout, 10*time.Millisecond)
	}
	tv := syscall.NsecToTimeval(rcvTimeout.Nanoseconds())
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	if raw {
		_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_RECVHOPLIMIT, 1)
	}

	id := uint16(os.Getpid() & 0xffff)
	var mu sync.Mutex
	sentAt := make(map[icmpKey6]time.Time, len(v6))
	done := make(chan struct{})
	deadline := time.Now().Add(24 * time.Hour)
	var deadlineMu sync.Mutex

	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		oob := make([]byte, 128)
		for {
			deadlineMu.Lock()
			dl := deadline
			deadlineMu.Unlock()
			if time.Now().After(dl) || ctx.Err() != nil {
				return
			}
			mu.Lock()
			allDone := len(res)+len(unreach) == len(v6)
			mu.Unlock()
			if allDone {
				return
			}
			n, oobn, _, from, err := syscall.Recvmsg(fd, buf, oob, 0)
			if err != nil {
				if isTempRecvErr(err) {
					continue
				}
				return
			}
			if n <= 0 {
				continue
			}
			sa, ok := from.(*syscall.SockaddrInet6)
			if !ok {
				continue
			}
			if seq, ok := parseICMPv6Reply(buf[:n], raw, id); ok {
				ttl := 0
				if raw && oobn > 0 {
					ttl = parseHopLimit(oob[:oobn])
				}
				if _, ok := wanted[sa.Addr]; ok {
					mu.Lock()
					doneAll := recordICMP6Reply(res, unreach, wanted, sentAt, sa.Addr, ttl, seq)
					mu.Unlock()
					if doneAll {
						return
					}
				}
				continue
			}
			if dst, ok := parseICMPv6Unreachable(buf[:n], raw, id); ok {
				if _, ok := wanted[dst]; ok {
					mu.Lock()
					doneAll := recordICMP6Unreachable(res, unreach, wanted, dst)
					mu.Unlock()
					if doneAll {
						return
					}
				}
			}
		}
	}()

	send6 := func(a netip.Addr, seq uint16) {
		msg := echoRequest6(id, seq)
		k := a.As16()
		sa := &syscall.SockaddrInet6{Addr: k}
		if z := a.Zone(); z != "" {
			if iface, err := net.InterfaceByName(z); err == nil {
				sa.ZoneId = uint32(iface.Index)
			}
		}
		mu.Lock()
		sentAt[icmpKey6{addr: k, seq: seq}] = time.Now()
		mu.Unlock()
		_ = syscall.Sendto(fd, msg, 0, sa)
	}

	for i, a := range v6 {
		if lim.Wait(ctx) != nil {
			break
		}
		send6(a, uint16(i))
	}

	var waited time.Duration
	if ctx.Err() == nil {
		mu.Lock()
		pending := len(res)+len(unreach) < len(v6)
		mu.Unlock()
		if pending {
			retryWait := min(timeout/3, 300*time.Millisecond)
			waited = waitRetryDelay(ctx, done, retryWait)
		}
		if ctx.Err() == nil {
			var missing []netip.Addr
			mu.Lock()
			for _, a := range v6 {
				if _, seen := res[a]; !seen && !unreach[a] {
					missing = append(missing, a)
				}
			}
			mu.Unlock()
			for i, a := range missing {
				if lim.Wait(ctx) != nil {
					break
				}
				send6(a, uint16(len(v6)+i))
			}
		}
	}

	rem := timeout - waited
	if rem < 0 {
		rem = 0
	}
	deadlineMu.Lock()
	deadline = time.Now().Add(rem)
	deadlineMu.Unlock()
	<-done
	return res, unreach
}

func parseICMPv4Reply(pkt []byte, raw bool, wantID uint16) (ttl int, seq uint16, ok bool) {
	if raw {
		if len(pkt) < 20 {
			return 0, 0, false
		}
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl+8 {
			return 0, 0, false
		}
		ttl = int(pkt[8])
		pkt = pkt[ihl:]
	}
	if len(pkt) < 16 || pkt[0] != 0 || pkt[1] != 0 {
		return 0, 0, false
	}
	if string(pkt[8:16]) != icmpPayload {
		return 0, 0, false
	}
	if raw && binary.BigEndian.Uint16(pkt[4:6]) != wantID {
		return 0, 0, false
	}
	return ttl, binary.BigEndian.Uint16(pkt[6:8]), true
}

func echoRequest(id, seq uint16) []byte {
	b := make([]byte, 16)
	b[0] = 8 // echo request
	binary.BigEndian.PutUint16(b[4:], id)
	binary.BigEndian.PutUint16(b[6:], seq)
	copy(b[8:], icmpPayload)
	binary.BigEndian.PutUint16(b[2:], checksum(b))
	return b
}

func echoRequest6(id, seq uint16) []byte {
	b := make([]byte, 16)
	b[0] = 128 // ICMPv6 echo request (kernel computes checksum)
	binary.BigEndian.PutUint16(b[4:], id)
	binary.BigEndian.PutUint16(b[6:], seq)
	copy(b[8:], icmpPayload)
	return b
}

// parseICMPv4Unreachable parses a raw ICMPv4 Destination Unreachable message
// with code 0 (Net Unreachable) or code 1 (Host Unreachable) whose quoted inner
// packet is an ICMPv4 Echo Request carrying wantID, returning the original
// target IPv4 address. Other codes (e.g. Administratively Prohibited or Port
// Unreachable) are ignored because the target may still answer TCP probes.
func parseICMPv4Unreachable(pkt []byte, raw bool, wantID uint16) ([4]byte, bool) {
	var zero [4]byte
	if !raw || len(pkt) < 20 {
		return zero, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+8+20+8 {
		return zero, false
	}
	icmp := pkt[ihl:]
	if icmp[0] != 3 || (icmp[1] != 0 && icmp[1] != 1) {
		return zero, false
	}
	inner := icmp[8:]
	if (inner[0] >> 4) != 4 {
		return zero, false
	}
	innerIHL := int(inner[0]&0x0f) * 4
	if innerIHL < 20 || len(inner) < innerIHL+8 {
		return zero, false
	}
	if inner[9] != syscall.IPPROTO_ICMP {
		return zero, false
	}
	innerICMP := inner[innerIHL:]
	if innerICMP[0] != 8 || binary.BigEndian.Uint16(innerICMP[4:6]) != wantID {
		return zero, false
	}
	var dst [4]byte
	copy(dst[:], inner[16:20])
	return dst, true
}

// parseICMPv6Unreachable parses a raw ICMPv6 Destination Unreachable message
// with code 0 (No Route) or code 3 (Address Unreachable) whose quoted inner
// packet is an ICMPv6 Echo Request carrying wantID, returning the original
// target IPv6 address.
func parseICMPv6Unreachable(pkt []byte, raw bool, wantID uint16) ([16]byte, bool) {
	var zero [16]byte
	if !raw || len(pkt) < 8+40+8 {
		return zero, false
	}
	if pkt[0] != 1 || (pkt[1] != 0 && pkt[1] != 3) {
		return zero, false
	}
	inner := pkt[8:48]
	if (inner[0]>>4) != 6 || inner[6] != syscall.IPPROTO_ICMPV6 {
		return zero, false
	}
	innerICMP := pkt[48:56]
	if innerICMP[0] != 128 || binary.BigEndian.Uint16(innerICMP[4:6]) != wantID {
		return zero, false
	}
	var dst [16]byte
	copy(dst[:], inner[24:40])
	return dst, true
}

func parseICMPv6Reply(pkt []byte, raw bool, wantID uint16) (seq uint16, ok bool) {
	if len(pkt) < 16 || pkt[0] != 129 || pkt[1] != 0 {
		return 0, false
	}
	if string(pkt[8:16]) != icmpPayload {
		return 0, false
	}
	if raw && binary.BigEndian.Uint16(pkt[4:6]) != wantID {
		return 0, false
	}
	return binary.BigEndian.Uint16(pkt[6:8]), true
}

func parseHopLimit(oob []byte) int {
	cmsgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return 0
	}
	for _, cm := range cmsgs {
		if cm.Header.Level == syscall.IPPROTO_IPV6 && cm.Header.Type == syscall.IPV6_HOPLIMIT && len(cm.Data) >= 4 {
			hl := int(binary.NativeEndian.Uint32(cm.Data[:4]))
			if hl > 0 && hl <= 255 {
				return hl
			}
		}
	}
	return 0
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// ---------------------------------------------------------------------
// Neighbour table and names
// ---------------------------------------------------------------------

const (
	sizeofNdMsg = 12

	ndaDst    = 1
	ndaLLAddr = 2

	nudReachable = 0x02
	nudStale     = 0x04
	nudDelay     = 0x08
	nudProbe     = 0x10
	nudPermanent = 0x80
	nudValidMask = nudReachable | nudStale | nudDelay | nudProbe | nudPermanent
)

// NeighbourMACs reads the kernel IPv4 and IPv6 neighbour table via netlink
// (falling back to /proc/net/arp if netlink is unavailable): hosts on the same
// L2 segment as the scanner that answered get their MAC address.
func NeighbourMACs() map[netip.Addr]string {
	if nl, err := queryNetlinkNeigh(); err == nil {
		return nl
	}
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return map[netip.Addr]string{}
	}
	defer f.Close()
	return parseProcARP(f)
}

func parseProcARP(r io.Reader) map[netip.Addr]string {
	out := map[netip.Addr]string{}
	sc := bufio.NewScanner(r)
	sc.Scan() // header
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 || fields[2] == "0x0" || fields[3] == "00:00:00:00:00:00" {
			continue
		}
		if a, err := netip.ParseAddr(fields[0]); err == nil {
			out[a] = strings.ToLower(fields[3])
		}
	}
	return out
}

func queryNetlinkNeigh() (map[netip.Addr]string, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	tv := syscall.NsecToTimeval((2 * time.Second).Nanoseconds())
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, err
	}

	const reqLen = syscall.NLMSG_HDRLEN + sizeofNdMsg
	var req [reqLen]byte
	binary.NativeEndian.PutUint32(req[0:4], reqLen)
	binary.NativeEndian.PutUint16(req[4:6], syscall.RTM_GETNEIGH)
	binary.NativeEndian.PutUint16(req[6:8], syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(req[8:12], 1)

	if err := syscall.Sendto(fd, req[:], 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, err
	}

	out := map[netip.Addr]string{}
	buf := make([]byte, 65536)
	for {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return nil, err
		}
		if n <= 0 {
			return nil, io.EOF
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return nil, err
		}
		done := false
		for _, m := range msgs {
			switch m.Header.Type {
			case syscall.NLMSG_DONE:
				done = true
			case syscall.NLMSG_ERROR:
				return nil, syscall.EINVAL
			}
		}
		for a, mac := range parseNetlinkNeigh(msgs) {
			out[a] = mac
		}
		if done {
			return out, nil
		}
	}
}

func parseNetlinkNeigh(msgs []syscall.NetlinkMessage) map[netip.Addr]string {
	out := map[netip.Addr]string{}
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWNEIGH || len(m.Data) < sizeofNdMsg {
			continue
		}
		family := m.Data[0]
		if family != syscall.AF_INET && family != syscall.AF_INET6 {
			continue
		}
		state := binary.NativeEndian.Uint16(m.Data[8:10])
		if state&nudValidMask == 0 {
			continue
		}
		var (
			addr   netip.Addr
			hasIP  bool
			lladdr []byte
		)
		b := m.Data[sizeofNdMsg:]
		for len(b) >= syscall.SizeofRtAttr {
			rtaLen := int(binary.NativeEndian.Uint16(b[0:2]))
			rtaType := binary.NativeEndian.Uint16(b[2:4])
			if rtaLen < syscall.SizeofRtAttr || rtaLen > len(b) {
				break
			}
			val := b[syscall.SizeofRtAttr:rtaLen]
			switch rtaType {
			case ndaDst:
				if family == syscall.AF_INET && len(val) == 4 {
					addr = netip.AddrFrom4([4]byte(val))
					hasIP = true
				} else if family == syscall.AF_INET6 && len(val) == 16 {
					addr = netip.AddrFrom16([16]byte(val))
					hasIP = true
				}
			case ndaLLAddr:
				if len(val) == 6 {
					lladdr = val
				}
			}
			step := (rtaLen + 3) &^ 3
			if step <= 0 || step > len(b) {
				break
			}
			b = b[step:]
		}
		if hasIP && len(lladdr) == 6 && !isZeroMAC(lladdr) {
			out[addr] = net.HardwareAddr(lladdr).String()
		}
	}
	return out
}

func isZeroMAC(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

const (
	reverseDNSMaxConcurrent = 4
	reverseDNSRateQPS       = 20
)

var (
	reverseDNSSem     = make(chan struct{}, reverseDNSMaxConcurrent)
	reverseDNSLimiter = netutil.NewLimiter(reverseDNSRateQPS)
	lookupAddrFn      = net.DefaultResolver.LookupAddr
)

// ReverseName resolves the PTR record of a, bounded by concurrency and rate
// limits so large scans cannot flood the local DNS resolver.
func ReverseName(ctx context.Context, a netip.Addr) string {
	if ctx.Err() != nil {
		return ""
	}
	if sem := reverseDNSSem; sem != nil {
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		case <-ctx.Done():
			return ""
		}
	}
	if err := reverseDNSLimiter.Wait(ctx); err != nil {
		return ""
	}
	lctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	names, err := lookupAddrFn(lctx, a.String())
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimSuffix(names[0], ".")
}
