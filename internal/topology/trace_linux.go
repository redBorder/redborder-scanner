//go:build linux

package topology

import (
	"context"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"

	"redborder-scanner/internal/report"
)

// Trace runs an ICMP echo traceroute to every target (see traceRounds) on
// raw ICMP sockets. It returns ErrUnavailable when no raw socket can be
// opened; the targets of a family whose socket cannot be opened (IPv6
// disabled) are left out.
func Trace(ctx context.Context, targets []netip.Addr, firstHop map[netip.Addr]netip.Addr, o TraceOptions) (map[netip.Addr]*report.Trace, error) {
	o = o.withDefaults()
	var need4, need6 bool
	for _, t := range targets {
		if t.Is4() {
			need4 = true
		} else {
			need6 = true
		}
	}
	fd4, fd6 := -1, -1
	if need4 {
		fd4 = openRawICMP(syscall.AF_INET, syscall.IPPROTO_ICMP)
	}
	if need6 {
		fd6 = openRawICMP(syscall.AF_INET6, syscall.IPPROTO_ICMPV6)
	}
	if fd4 < 0 && fd6 < 0 {
		return nil, ErrUnavailable
	}
	var usable []netip.Addr
	for _, t := range targets {
		if (t.Is4() && fd4 >= 0) || (t.Is6() && fd6 >= 0) {
			usable = append(usable, t)
		}
	}

	id := uint16(os.Getpid()&0xffff) ^ 0x7254
	replies := make(chan probeReply, 1024)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for _, fd := range []int{fd4, fd6} {
		if fd < 0 {
			continue
		}
		wg.Add(1)
		go func(fd int, v6 bool) {
			defer wg.Done()
			readReplies(fd, v6, id, replies, stop)
		}(fd, fd == fd6)
	}
	defer func() {
		close(stop)
		wg.Wait() // the readers wake up every receive timeout
		for _, fd := range []int{fd4, fd6} {
			if fd >= 0 {
				syscall.Close(fd)
			}
		}
	}()

	send := func(dst netip.Addr, ttl int, seq uint16) error {
		if dst.Is4() {
			if err := syscall.SetsockoptInt(fd4, syscall.IPPROTO_IP, syscall.IP_TTL, ttl); err != nil {
				return err
			}
			return syscall.Sendto(fd4, echoPacket4(id, seq), 0, &syscall.SockaddrInet4{Addr: dst.As4()})
		}
		if err := syscall.SetsockoptInt(fd6, syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, ttl); err != nil {
			return err
		}
		return syscall.Sendto(fd6, echoPacket6(id, seq), 0, &syscall.SockaddrInet6{Addr: dst.As16()})
	}
	return traceRounds(ctx, usable, firstHop, o, send, replies), nil
}

func openRawICMP(family, proto int) int {
	fd, err := syscall.Socket(family, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, proto)
	if err != nil {
		return -1
	}
	tv := syscall.NsecToTimeval((100 * time.Millisecond).Nanoseconds())
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1<<20)
	return fd
}

func readReplies(fd int, v6 bool, id uint16, replies chan<- probeReply, stop <-chan struct{}) {
	buf := make([]byte, 1500)
	for {
		select {
		case <-stop:
			return
		default:
		}
		n, sa, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK || err == syscall.EINTR {
				continue
			}
			return
		}
		var from netip.Addr
		switch a := sa.(type) {
		case *syscall.SockaddrInet4:
			from = netip.AddrFrom4(a.Addr)
		case *syscall.SockaddrInet6:
			from = netip.AddrFrom16(a.Addr).Unmap()
		default:
			continue
		}
		var r probeReply
		var ok bool
		if v6 {
			r, ok = parseReply6(buf[:n], from, id)
		} else {
			r, ok = parseReply4(buf[:n], from, id)
		}
		if !ok {
			continue
		}
		r.at = time.Now()
		select {
		case replies <- r:
		case <-stop:
			return
		}
	}
}
