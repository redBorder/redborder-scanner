//go:build linux

package portscan

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	defaultSYNWaitAfter = 600 * time.Millisecond
	synRecvTimeout      = 100 * time.Millisecond
	synRecvBufSize      = 1 << 20
)

// SYNSweep performs a stateless raw TCP SYN batch scan across hosts and ports
// using host-interleaved probe ordering and cryptographic SYN cookies.
// It returns ErrSYNUnavailable if raw sockets cannot be opened or if any target
// is a loopback or zoned address, allowing callers to fall back to TCPAdaptive.
func SYNSweep(ctx context.Context, hosts []netip.Addr, ports []int, o SYNOptions) (map[netip.Addr][]int, error) {
	if len(hosts) == 0 || len(ports) == 0 {
		return map[netip.Addr][]int{}, nil
	}

	v4, v6, err := classifySYNHosts(hosts)
	if err != nil {
		return nil, err
	}

	uniquePorts := dedupSYNPorts(ports)
	if (len(v4) == 0 && len(v6) == 0) || len(uniquePorts) == 0 {
		return map[netip.Addr][]int{}, nil
	}

	var (
		rawFD4, resFD4 int
		srcPort4       uint16
		rawFD6, resFD6 int
		srcPort6       uint16
	)
	if len(v4) > 0 {
		rawFD4, resFD4, srcPort4, err = openSYNSocket(syscall.AF_INET)
		if err != nil {
			return nil, ErrSYNUnavailable
		}
		defer syscall.Close(rawFD4)
		defer syscall.Close(resFD4)
	}
	if len(v6) > 0 {
		rawFD6, resFD6, srcPort6, err = openSYNSocket(syscall.AF_INET6)
		if err != nil {
			return nil, ErrSYNUnavailable
		}
		defer syscall.Close(rawFD6)
		defer syscall.Close(resFD6)
	}

	var secret [16]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return nil, err
	}

	waitAfter := o.WaitAfter
	if waitAfter <= 0 {
		waitAfter = defaultSYNWaitAfter
	}

	res := make(map[netip.Addr][]int)
	if len(v4) > 0 {
		sweepSYNFamily(ctx, rawFD4, srcPort4, false, secret, v4, uniquePorts, o, waitAfter, res)
	}
	if len(v6) > 0 {
		sweepSYNFamily(ctx, rawFD6, srcPort6, true, secret, v6, uniquePorts, o, waitAfter, res)
	}
	for ip := range res {
		sort.Ints(res[ip])
	}
	return res, nil
}

// SYNPing performs a stateless raw TCP SYN host-discovery sweep across hosts
// and ports. Any host answering SYN-ACK (open) or cookie-verified RST+ACK
// (closed) is reported as alive and skipped on subsequent discovery ports.
// It returns ErrSYNUnavailable if raw sockets cannot be opened or if any target
// is a loopback or zoned address, allowing callers to fall back to tcpPing.
func SYNPing(ctx context.Context, hosts []netip.Addr, ports []int, o SYNOptions) (map[netip.Addr]SYNPingResult, error) {
	if len(hosts) == 0 || len(ports) == 0 {
		return map[netip.Addr]SYNPingResult{}, nil
	}

	v4, v6, err := classifySYNHosts(hosts)
	if err != nil {
		return nil, err
	}

	uniquePorts := dedupSYNPorts(ports)
	if (len(v4) == 0 && len(v6) == 0) || len(uniquePorts) == 0 {
		return map[netip.Addr]SYNPingResult{}, nil
	}

	var (
		rawFD4, resFD4 int
		srcPort4       uint16
		rawFD6, resFD6 int
		srcPort6       uint16
	)
	if len(v4) > 0 {
		rawFD4, resFD4, srcPort4, err = openSYNSocket(syscall.AF_INET)
		if err != nil {
			return nil, ErrSYNUnavailable
		}
		defer syscall.Close(rawFD4)
		defer syscall.Close(resFD4)
	}
	if len(v6) > 0 {
		rawFD6, resFD6, srcPort6, err = openSYNSocket(syscall.AF_INET6)
		if err != nil {
			return nil, ErrSYNUnavailable
		}
		defer syscall.Close(rawFD6)
		defer syscall.Close(resFD6)
	}

	var secret [16]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return nil, err
	}

	waitAfter := o.WaitAfter
	if waitAfter <= 0 {
		waitAfter = defaultSYNWaitAfter
	}

	res := make(map[netip.Addr]SYNPingResult)
	if len(v4) > 0 {
		pingSYNFamily(ctx, rawFD4, srcPort4, false, secret, v4, uniquePorts, o, waitAfter, res)
	}
	if len(v6) > 0 {
		pingSYNFamily(ctx, rawFD6, srcPort6, true, secret, v6, uniquePorts, o, waitAfter, res)
	}
	return res, nil
}

func dedupSYNPorts(ports []int) []int {
	uniquePorts := make([]int, 0, len(ports))
	seenPort := make(map[int]struct{}, len(ports))
	for _, p := range ports {
		if p <= 0 || p > 65535 {
			continue
		}
		if _, dup := seenPort[p]; dup {
			continue
		}
		seenPort[p] = struct{}{}
		uniquePorts = append(uniquePorts, p)
	}
	return uniquePorts
}

type synPingKey struct {
	ip   netip.Addr
	port uint16
}

type synPingState struct {
	mu          sync.Mutex
	secret      [16]byte
	wanted      map[netip.Addr]bool
	wantedPorts map[int]bool
	sentAt      map[synPingKey]time.Time
	found       map[netip.Addr]SYNPingResult
}

func newSYNPingState(secret [16]byte, hosts []netip.Addr, ports []int) *synPingState {
	wanted := make(map[netip.Addr]bool, len(hosts))
	for _, h := range hosts {
		wanted[h] = true
	}
	wantedPorts := make(map[int]bool, len(ports))
	for _, p := range ports {
		wantedPorts[p] = true
	}
	return &synPingState{
		secret:      secret,
		wanted:      wanted,
		wantedPorts: wantedPorts,
		sentAt:      make(map[synPingKey]time.Time),
		found:       make(map[netip.Addr]SYNPingResult),
	}
}

func (s *synPingState) markSent(ip netip.Addr, port uint16, at time.Time) {
	s.mu.Lock()
	s.sentAt[synPingKey{ip: ip, port: port}] = at
	s.mu.Unlock()
}

func (s *synPingState) isFound(ip netip.Addr) bool {
	s.mu.Lock()
	_, ok := s.found[ip]
	s.mu.Unlock()
	return ok
}

func (s *synPingState) allFound() bool {
	s.mu.Lock()
	all := len(s.found) >= len(s.wanted)
	s.mu.Unlock()
	return all
}

func (s *synPingState) handleReply(ip netip.Addr, remotePort uint16, ack uint32, flags byte) bool {
	if !s.wanted[ip] || !s.wantedPorts[int(remotePort)] {
		return false
	}
	expected := synCookie(s.secret, ip, remotePort)
	open, rst := classifySYNPingReply(flags, ack, expected)
	if !open && !rst {
		return false
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, already := s.found[ip]; already {
		return false
	}
	var rtt time.Duration
	if sent, ok := s.sentAt[synPingKey{ip: ip, port: remotePort}]; ok {
		if d := now.Sub(sent); d > 0 {
			rtt = d
		}
	}
	r := SYNPingResult{RTT: rtt}
	if open {
		r.OpenPort = int(remotePort)
	} else {
		r.RSTPort = int(remotePort)
	}
	s.found[ip] = r
	return true
}

func (s *synPingState) snapshot() map[netip.Addr]SYNPingResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[netip.Addr]SYNPingResult, len(s.found))
	for ip, r := range s.found {
		out[ip] = r
	}
	return out
}

func classifySYNPingReply(flags byte, ack uint32, expectedSeq uint32) (open, rst bool) {
	if isValidSYNACK(flags, ack, expectedSeq) {
		return true, false
	}
	if (flags&0x14) == 0x14 && ack == expectedSeq+1 {
		return false, true
	}
	return false, false
}

func pingSYNFamily(
	ctx context.Context,
	rawFD int,
	srcPort uint16,
	ipv6 bool,
	secret [16]byte,
	hosts []netip.Addr,
	ports []int,
	o SYNOptions,
	waitAfter time.Duration,
	out map[netip.Addr]SYNPingResult,
) {
	targets := make([]synTarget, 0, len(hosts))
	routed := make([]netip.Addr, 0, len(hosts))
	for _, ip := range hosts {
		src, err := routeSourceIP(ip)
		if err != nil {
			continue
		}
		targets = append(targets, synTarget{ip: ip, src: src})
		routed = append(routed, ip)
	}
	if len(targets) == 0 {
		return
	}

	st := newSYNPingState(secret, routed, ports)
	var (
		deadlineNano atomic.Int64
		done         = make(chan struct{})
	)

	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for {
			if ctx.Err() != nil || st.allFound() {
				return
			}
			if dl := deadlineNano.Load(); dl > 0 && time.Now().UnixNano() >= dl {
				return
			}
			n, from, err := syscall.Recvfrom(rawFD, buf, 0)
			if err != nil {
				if isTempRecvErr(err) {
					continue
				}
				return
			}
			ip, ok := sockaddrToAddr(from)
			if !ok {
				continue
			}
			var (
				remotePort uint16
				ack        uint32
				flags      byte
			)
			if ipv6 {
				remotePort, ack, flags, ok = parseTCPReply6(buf[:n], srcPort)
			} else {
				remotePort, ack, flags, ok = parseTCPReply4(buf[:n], srcPort)
			}
			if !ok {
				continue
			}
			st.handleReply(ip, remotePort, ack, flags)
		}
	}()

	synInterleave(targets, ports, func(t synTarget, p int) bool {
		if ctx.Err() != nil || st.allFound() {
			return false
		}
		if st.isFound(t.ip) {
			return true
		}
		if err := o.HostLimiter.Wait(ctx, t.ip); err != nil {
			return false
		}
		if err := o.Limiter.Wait(ctx); err != nil {
			return false
		}
		if st.isFound(t.ip) {
			return true
		}
		dstPort := uint16(p)
		seq := synCookie(secret, t.ip, dstPort)
		var (
			pkt []byte
			sa  syscall.Sockaddr
		)
		if ipv6 {
			pkt = buildTCPSYN6(t.src.As16(), t.ip.As16(), srcPort, dstPort, seq)
			sa = &syscall.SockaddrInet6{Addr: t.ip.As16()}
		} else {
			pkt = buildTCPSYN4(t.src.As4(), t.ip.As4(), srcPort, dstPort, seq)
			sa = &syscall.SockaddrInet4{Addr: t.ip.As4()}
		}
		st.markSent(t.ip, dstPort, time.Now())
		for {
			err := syscall.Sendto(rawFD, pkt, 0, sa)
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			break
		}
		if o.Probed != nil {
			o.Probed.Add(1)
		}
		return true
	})

	if ctx.Err() == nil && !st.allFound() {
		deadlineNano.Store(time.Now().Add(waitAfter).UnixNano())
	} else {
		deadlineNano.Store(1)
	}
	<-done

	for ip, r := range st.snapshot() {
		out[ip] = r
	}
}

type synTarget struct {
	ip  netip.Addr
	src netip.Addr
}

func classifySYNHosts(hosts []netip.Addr) (v4, v6 []netip.Addr, err error) {
	seenHost := make(map[netip.Addr]struct{}, len(hosts))
	for _, raw := range hosts {
		a := raw.Unmap()
		if !a.IsValid() {
			continue
		}
		if a.IsLoopback() || a.Zone() != "" {
			return nil, nil, ErrSYNUnavailable
		}
		if _, dup := seenHost[a]; dup {
			continue
		}
		seenHost[a] = struct{}{}
		if a.Is4() {
			v4 = append(v4, a)
		} else if a.Is6() {
			v6 = append(v6, a)
		}
	}
	return v4, v6, nil
}

func sweepSYNFamily(
	ctx context.Context,
	rawFD int,
	srcPort uint16,
	ipv6 bool,
	secret [16]byte,
	hosts []netip.Addr,
	ports []int,
	o SYNOptions,
	waitAfter time.Duration,
	out map[netip.Addr][]int,
) {
	targets := make([]synTarget, 0, len(hosts))
	wanted := make(map[netip.Addr]bool, len(hosts))
	for _, ip := range hosts {
		src, err := routeSourceIP(ip)
		if err != nil {
			continue
		}
		targets = append(targets, synTarget{ip: ip, src: src})
		wanted[ip] = true
	}
	if len(targets) == 0 {
		return
	}

	wantedPorts := make(map[int]bool, len(ports))
	for _, p := range ports {
		wantedPorts[p] = true
	}

	var (
		mu           sync.Mutex
		openSet      = make(map[netip.Addr]map[int]struct{})
		deadlineNano atomic.Int64
		done         = make(chan struct{})
	)

	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for {
			if ctx.Err() != nil {
				return
			}
			if dl := deadlineNano.Load(); dl > 0 && time.Now().UnixNano() >= dl {
				return
			}
			n, from, err := syscall.Recvfrom(rawFD, buf, 0)
			if err != nil {
				if isTempRecvErr(err) {
					continue
				}
				return
			}
			ip, ok := sockaddrToAddr(from)
			if !ok || !wanted[ip] {
				continue
			}
			var (
				remotePort uint16
				ack        uint32
				flags      byte
			)
			if ipv6 {
				remotePort, ack, flags, ok = parseTCPReply6(buf[:n], srcPort)
			} else {
				remotePort, ack, flags, ok = parseTCPReply4(buf[:n], srcPort)
			}
			if !ok || !wantedPorts[int(remotePort)] {
				continue
			}
			expected := synCookie(secret, ip, remotePort)
			if !isValidSYNACK(flags, ack, expected) {
				continue
			}
			mu.Lock()
			if openSet[ip] == nil {
				openSet[ip] = make(map[int]struct{})
			}
			openSet[ip][int(remotePort)] = struct{}{}
			mu.Unlock()
		}
	}()

	synInterleave(targets, ports, func(t synTarget, p int) bool {
		if err := o.HostLimiter.Wait(ctx, t.ip); err != nil {
			return false
		}
		if err := o.Limiter.Wait(ctx); err != nil {
			return false
		}
		dstPort := uint16(p)
		seq := synCookie(secret, t.ip, dstPort)
		var (
			pkt []byte
			sa  syscall.Sockaddr
		)
		if ipv6 {
			pkt = buildTCPSYN6(t.src.As16(), t.ip.As16(), srcPort, dstPort, seq)
			sa = &syscall.SockaddrInet6{Addr: t.ip.As16()}
		} else {
			pkt = buildTCPSYN4(t.src.As4(), t.ip.As4(), srcPort, dstPort, seq)
			sa = &syscall.SockaddrInet4{Addr: t.ip.As4()}
		}
		for {
			err := syscall.Sendto(rawFD, pkt, 0, sa)
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			break
		}
		if o.Probed != nil {
			o.Probed.Add(1)
		}
		return true
	})

	if ctx.Err() != nil {
		deadlineNano.Store(1)
	} else {
		deadlineNano.Store(time.Now().Add(waitAfter).UnixNano())
	}
	<-done

	for ip, set := range openSet {
		list := make([]int, 0, len(set))
		for p := range set {
			list = append(list, p)
		}
		out[ip] = append(out[ip], list...)
	}
}

// synInterleave visits every (target, port) pair in host-interleaved order:
// all targets for port[0], then all targets for port[1], etc.
// Returning false from fn stops iteration early.
func synInterleave[T any](targets []T, ports []int, fn func(T, int) bool) {
	for _, p := range ports {
		for _, t := range targets {
			if !fn(t, p) {
				return
			}
		}
	}
}

func openSYNSocket(family int) (rawFD, reserveFD int, srcPort uint16, err error) {
	rawFD, err = syscall.Socket(family, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.IPPROTO_TCP)
	if err != nil {
		return 0, 0, 0, err
	}
	reserveFD, srcPort, err = reserveTCPPort(family)
	if err != nil {
		_ = syscall.Close(rawFD)
		return 0, 0, 0, err
	}
	tv := syscall.NsecToTimeval(synRecvTimeout.Nanoseconds())
	if err := syscall.SetsockoptTimeval(rawFD, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		_ = syscall.Close(rawFD)
		_ = syscall.Close(reserveFD)
		return 0, 0, 0, err
	}
	_ = syscall.SetsockoptInt(rawFD, syscall.SOL_SOCKET, syscall.SO_RCVBUF, synRecvBufSize)
	// Best-effort kernel BPF filter; userspace still validates dstPort == srcPort.
	_ = attachTCPDstPortFilter(rawFD, family == syscall.AF_INET6, srcPort)
	return rawFD, reserveFD, srcPort, nil
}

// reserveTCPPort binds a TCP socket to an ephemeral port without calling
// Listen(). Keeping the returned fd open prevents other local processes from
// reusing the port while the Linux kernel automatically sends RST on incoming
// unsolicited SYN-ACK packets.
func reserveTCPPort(family int) (int, uint16, error) {
	if family != syscall.AF_INET && family != syscall.AF_INET6 {
		return 0, 0, syscall.EAFNOSUPPORT
	}
	fd, err := syscall.Socket(family, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, syscall.IPPROTO_TCP)
	if err != nil {
		return 0, 0, err
	}
	var sa syscall.Sockaddr
	if family == syscall.AF_INET {
		sa = &syscall.SockaddrInet4{}
	} else {
		_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 1)
		sa = &syscall.SockaddrInet6{}
	}
	if err := syscall.Bind(fd, sa); err != nil {
		_ = syscall.Close(fd)
		return 0, 0, err
	}
	name, err := syscall.Getsockname(fd)
	if err != nil {
		_ = syscall.Close(fd)
		return 0, 0, err
	}
	var port uint16
	switch a := name.(type) {
	case *syscall.SockaddrInet4:
		port = uint16(a.Port)
	case *syscall.SockaddrInet6:
		port = uint16(a.Port)
	}
	if port == 0 {
		_ = syscall.Close(fd)
		return 0, 0, errors.New("failed to reserve ephemeral TCP port")
	}
	return fd, port, nil
}

func bpfFilterTCPDstPort(ipv6 bool, dstPort uint16) []syscall.SockFilter {
	if ipv6 {
		return []syscall.SockFilter{
			{Code: syscall.BPF_LD | syscall.BPF_H | syscall.BPF_ABS, K: 2},
			{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, Jt: 0, Jf: 1, K: uint32(dstPort)},
			{Code: syscall.BPF_RET | syscall.BPF_K, K: 0xffff},
			{Code: syscall.BPF_RET | syscall.BPF_K, K: 0},
		}
	}
	return []syscall.SockFilter{
		{Code: syscall.BPF_LDX | syscall.BPF_B | syscall.BPF_MSH, K: 0},
		{Code: syscall.BPF_LD | syscall.BPF_H | syscall.BPF_IND, K: 2},
		{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, Jt: 0, Jf: 1, K: uint32(dstPort)},
		{Code: syscall.BPF_RET | syscall.BPF_K, K: 0xffff},
		{Code: syscall.BPF_RET | syscall.BPF_K, K: 0},
	}
}

func attachTCPDstPortFilter(fd int, ipv6 bool, dstPort uint16) error {
	insns := bpfFilterTCPDstPort(ipv6, dstPort)
	prog := syscall.SockFprog{
		Len:    uint16(len(insns)),
		Filter: &insns[0],
	}
	_, _, errno := syscall.Syscall6(
		syscall.SYS_SETSOCKOPT,
		uintptr(fd),
		uintptr(syscall.SOL_SOCKET),
		uintptr(syscall.SO_ATTACH_FILTER),
		uintptr(unsafe.Pointer(&prog)),
		unsafe.Sizeof(prog),
		0,
	)
	runtime.KeepAlive(insns)
	if errno != 0 {
		return errno
	}
	return nil
}

func synCookie(secret [16]byte, dst netip.Addr, dstPort uint16) uint32 {
	var buf [16 + 16 + 2]byte
	n := copy(buf[:], secret[:])
	n += copy(buf[n:], dst.Unmap().AsSlice())
	binary.BigEndian.PutUint16(buf[n:n+2], dstPort)
	n += 2
	sum := sha256.Sum256(buf[:n])
	return binary.BigEndian.Uint32(sum[:4])
}

func onesComplementChecksum(sum uint32, b []byte) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func tcpChecksum4(srcIP, dstIP [4]byte, tcpSeg []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(srcIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(srcIP[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[2:4]))
	sum += uint32(syscall.IPPROTO_TCP)
	sum += uint32(len(tcpSeg))
	return onesComplementChecksum(sum, tcpSeg)
}

func tcpChecksum6(srcIP, dstIP [16]byte, tcpSeg []byte) uint16 {
	var sum uint32
	for i := 0; i < 16; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(srcIP[i : i+2]))
		sum += uint32(binary.BigEndian.Uint16(dstIP[i : i+2]))
	}
	segLen := uint32(len(tcpSeg))
	sum += segLen >> 16
	sum += segLen & 0xffff
	sum += uint32(syscall.IPPROTO_TCP)
	return onesComplementChecksum(sum, tcpSeg)
}

func buildTCPSYNHeader(srcPort, dstPort uint16, seq uint32) []byte {
	pkt := make([]byte, 20)
	binary.BigEndian.PutUint16(pkt[0:2], srcPort)
	binary.BigEndian.PutUint16(pkt[2:4], dstPort)
	binary.BigEndian.PutUint32(pkt[4:8], seq)
	pkt[12] = 0x50 // data offset = 5 (20 bytes)
	pkt[13] = 0x02 // SYN
	binary.BigEndian.PutUint16(pkt[14:16], 65535)
	return pkt
}

func buildTCPSYN4(srcIP, dstIP [4]byte, srcPort, dstPort uint16, seq uint32) []byte {
	pkt := buildTCPSYNHeader(srcPort, dstPort, seq)
	binary.BigEndian.PutUint16(pkt[16:18], tcpChecksum4(srcIP, dstIP, pkt))
	return pkt
}

func buildTCPSYN6(srcIP, dstIP [16]byte, srcPort, dstPort uint16, seq uint32) []byte {
	pkt := buildTCPSYNHeader(srcPort, dstPort, seq)
	binary.BigEndian.PutUint16(pkt[16:18], tcpChecksum6(srcIP, dstIP, pkt))
	return pkt
}

func parseTCPReply4(pkt []byte, wantDstPort uint16) (srcPort uint16, ack uint32, flags byte, ok bool) {
	if len(pkt) < 20 {
		return 0, 0, 0, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+20 {
		return 0, 0, 0, false
	}
	return parseTCPReply6(pkt[ihl:], wantDstPort)
}

func parseTCPReply6(pkt []byte, wantDstPort uint16) (srcPort uint16, ack uint32, flags byte, ok bool) {
	if len(pkt) < 20 {
		return 0, 0, 0, false
	}
	dstPort := binary.BigEndian.Uint16(pkt[2:4])
	if dstPort != wantDstPort {
		return 0, 0, 0, false
	}
	srcPort = binary.BigEndian.Uint16(pkt[0:2])
	ack = binary.BigEndian.Uint32(pkt[8:12])
	flags = pkt[13]
	return srcPort, ack, flags, true
}

func isValidSYNACK(flags byte, ack uint32, expectedSeq uint32) bool {
	return (flags&0x12) == 0x12 && (flags&0x04) == 0 && ack == expectedSeq+1
}

func routeSourceIP(dst netip.Addr) (netip.Addr, error) {
	network := "udp4"
	if dst.Is6() {
		network = "udp6"
	}
	conn, err := net.DialUDP(network, nil, &net.UDPAddr{IP: dst.AsSlice(), Port: 80})
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()
	localAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.Addr{}, errors.New("unexpected local address type")
	}
	src := localAddr.AddrPort().Addr().Unmap()
	if !src.IsValid() || src.Is4() != dst.Is4() {
		return netip.Addr{}, errors.New("incompatible route source address")
	}
	return src, nil
}

func sockaddrToAddr(sa syscall.Sockaddr) (netip.Addr, bool) {
	switch a := sa.(type) {
	case *syscall.SockaddrInet4:
		return netip.AddrFrom4(a.Addr), true
	case *syscall.SockaddrInet6:
		return netip.AddrFrom16(a.Addr).Unmap(), true
	default:
		return netip.Addr{}, false
	}
}

func isTempRecvErr(err error) bool {
	return errors.Is(err, syscall.EAGAIN) ||
		errors.Is(err, syscall.EWOULDBLOCK) ||
		errors.Is(err, syscall.EINTR)
}
