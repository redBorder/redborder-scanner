// Package discovery finds which targets are alive: ICMP echo, TCP "ping"
// (a SYN-ACK or a RST proves the host exists), the kernel neighbour table
// for MAC addresses and reverse DNS for names.
package discovery

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"redborder-scanner/internal/netutil"
)

// Alive describes why a host is considered up.
type Alive struct {
	Reason    string // icmp | tcp/<port> | assumed
	TTL       int    // from the ICMP echo reply, 0 if unknown
	OpenPorts []int  // ports that answered SYN-ACK during the TCP ping
}

// Options for a sweep.
type Options struct {
	ICMP    bool
	TCP     bool
	Ports   []int
	Timeout time.Duration
	Workers int
	Dialer  *netutil.Dialer
}

// Sweep returns the live hosts among addrs.
func Sweep(ctx context.Context, addrs []netip.Addr, o Options) map[netip.Addr]*Alive {
	alive := map[netip.Addr]*Alive{}
	var mu sync.Mutex

	if o.ICMP {
		for a, ttl := range pingSweep(ctx, addrs, o.Dialer.Limiter, o.Timeout) {
			alive[a] = &Alive{Reason: "icmp", TTL: ttl}
		}
	}
	if !o.TCP || ctx.Err() != nil {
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
				reason, open := tcpPing(ctx, a, o.Ports, o.Dialer)
				if reason == "" {
					continue
				}
				mu.Lock()
				if cur, ok := alive[a]; ok {
					cur.OpenPorts = open
				} else {
					alive[a] = &Alive{Reason: reason, OpenPorts: open}
				}
				mu.Unlock()
			}
		}()
	}
feed:
	for _, a := range addrs {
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

// tcpPing stops at the first port that answers (open or RST).
func tcpPing(ctx context.Context, a netip.Addr, ports []int, d *netutil.Dialer) (string, []int) {
	for _, p := range ports {
		if ctx.Err() != nil {
			return "", nil
		}
		c, err := d.Dial(ctx, a, p)
		if err == nil {
			c.Close()
			return "tcp/" + itoa(p), []int{p}
		}
		if netutil.IsRefused(err) {
			return "tcp-rst/" + itoa(p), nil
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			continue
		}
		// host unreachable / no route: give up on this host early
		if errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) {
			return "", nil
		}
	}
	return "", nil
}

func itoa(i int) string { return strconv.Itoa(i) }

// ---------------------------------------------------------------------
// ICMP
// ---------------------------------------------------------------------

// pingSweep sends one ICMP echo per IPv4 address and collects replies until
// timeout after the last request. It needs a raw socket (root) to read the
// reply TTL; without privileges it falls back to an unprivileged ping socket
// (net.ipv4.ping_group_range) and reports TTL 0.
func pingSweep(ctx context.Context, addrs []netip.Addr, lim *netutil.Limiter, timeout time.Duration) map[netip.Addr]int {
	res := map[netip.Addr]int{}
	var v4 []netip.Addr
	for _, a := range addrs {
		if a.Is4() {
			v4 = append(v4, a)
		}
	}
	if len(v4) == 0 {
		return res
	}
	raw := true
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_ICMP)
	if err != nil {
		raw = false
		fd, err = syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_ICMP)
		if err != nil {
			return res
		}
	}
	defer syscall.Close(fd)
	tv := syscall.NsecToTimeval((200 * time.Millisecond).Nanoseconds())
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	wanted := make(map[[4]byte]netip.Addr, len(v4))
	for _, a := range v4 {
		wanted[a.As4()] = a
	}
	var mu sync.Mutex
	done := make(chan struct{})
	deadline := time.Now().Add(24 * time.Hour) // moved to now+timeout once every request is sent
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
			n, from, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil || n <= 0 {
				continue
			}
			sa, ok := from.(*syscall.SockaddrInet4)
			if !ok {
				continue
			}
			pkt := buf[:n]
			ttl := 0
			if raw {
				if len(pkt) < 20 {
					continue
				}
				ihl := int(pkt[0]&0x0f) * 4
				ttl = int(pkt[8])
				if len(pkt) < ihl+8 {
					continue
				}
				pkt = pkt[ihl:]
			}
			if len(pkt) < 8 || pkt[0] != 0 { // echo reply
				continue
			}
			if a, ok := wanted[sa.Addr]; ok {
				mu.Lock()
				if _, seen := res[a]; !seen {
					res[a] = ttl
				}
				mu.Unlock()
			}
		}
	}()

	id := uint16(os.Getpid() & 0xffff)
	for i, a := range v4 {
		if lim.Wait(ctx) != nil {
			break
		}
		msg := echoRequest(id, uint16(i))
		sa := &syscall.SockaddrInet4{Addr: a.As4()}
		_ = syscall.Sendto(fd, msg, 0, sa)
	}
	// wait for late replies
	deadlineMu.Lock()
	deadline = time.Now().Add(timeout)
	deadlineMu.Unlock()
	<-done
	return res
}

func echoRequest(id, seq uint16) []byte {
	b := make([]byte, 16)
	b[0] = 8 // echo request
	binary.BigEndian.PutUint16(b[4:], id)
	binary.BigEndian.PutUint16(b[6:], seq)
	copy(b[8:], "rbscan01")
	binary.BigEndian.PutUint16(b[2:], checksum(b))
	return b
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

// NeighbourMACs reads the kernel ARP table (/proc/net/arp): hosts on the same
// L2 segment as the scanner that answered get their MAC address.
func NeighbourMACs() map[netip.Addr]string {
	out := map[netip.Addr]string{}
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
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

// ReverseName resolves the PTR record of a.
func ReverseName(ctx context.Context, a netip.Addr) string {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, a.String())
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimSuffix(names[0], ".")
}
