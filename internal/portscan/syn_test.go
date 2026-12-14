//go:build linux

package portscan

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"syscall"
	"testing"
	"time"
)

func TestTCPChecksum4AndBuildSYN4(t *testing.T) {
	srcIP := [4]byte{192, 0, 2, 1}
	dstIP := [4]byte{198, 51, 100, 2}
	srcPort := uint16(40000)
	dstPort := uint16(80)
	seq := uint32(0x12345678)

	pkt := buildTCPSYN4(srcIP, dstIP, srcPort, dstPort, seq)
	if len(pkt) != 20 {
		t.Fatalf("len(pkt) = %d, want 20", len(pkt))
	}
	if got := binary.BigEndian.Uint16(pkt[0:2]); got != srcPort {
		t.Fatalf("srcPort = %d, want %d", got, srcPort)
	}
	if got := binary.BigEndian.Uint16(pkt[2:4]); got != dstPort {
		t.Fatalf("dstPort = %d, want %d", got, dstPort)
	}
	if got := binary.BigEndian.Uint32(pkt[4:8]); got != seq {
		t.Fatalf("seq = %#x, want %#x", got, seq)
	}
	if got := binary.BigEndian.Uint32(pkt[8:12]); got != 0 {
		t.Fatalf("ack = %#x, want 0", got)
	}
	if pkt[12] != 0x50 {
		t.Fatalf("dataOffset = %#x, want 0x50", pkt[12])
	}
	if pkt[13] != 0x02 {
		t.Fatalf("flags = %#x, want 0x02 (SYN)", pkt[13])
	}
	if got := binary.BigEndian.Uint16(pkt[14:16]); got != 65535 {
		t.Fatalf("window = %d, want 65535", got)
	}

	const wantChecksum uint16 = 0xbe6e
	if got := binary.BigEndian.Uint16(pkt[16:18]); got != wantChecksum {
		t.Fatalf("checksum = %#04x, want %#04x", got, wantChecksum)
	}
	if verify := tcpChecksum4(srcIP, dstIP, pkt); verify != 0 {
		t.Fatalf("recomputed checksum over signed packet = %#04x, want 0", verify)
	}

	// Verify odd-length TCP segment padding in tcpChecksum4.
	oddSrc := [4]byte{10, 0, 0, 1}
	oddDst := [4]byte{10, 0, 0, 2}
	if got := tcpChecksum4(oddSrc, oddDst, []byte{0x00, 0x50, 0x01}); got != 0xeaa3 {
		t.Fatalf("odd-length checksum = %#04x, want 0xeaa3", got)
	}
}

func TestTCPChecksum6AndBuildSYN6(t *testing.T) {
	srcIP := netip.MustParseAddr("2001:db8::1").As16()
	dstIP := netip.MustParseAddr("2001:db8::2").As16()
	srcPort := uint16(40000)
	dstPort := uint16(443)
	seq := uint32(0xdeadbeef)

	pkt := buildTCPSYN6(srcIP, dstIP, srcPort, dstPort, seq)
	if len(pkt) != 20 {
		t.Fatalf("len(pkt) = %d, want 20", len(pkt))
	}
	if got := binary.BigEndian.Uint16(pkt[0:2]); got != srcPort {
		t.Fatalf("srcPort = %d, want %d", got, srcPort)
	}
	if got := binary.BigEndian.Uint16(pkt[2:4]); got != dstPort {
		t.Fatalf("dstPort = %d, want %d", got, dstPort)
	}
	if got := binary.BigEndian.Uint32(pkt[4:8]); got != seq {
		t.Fatalf("seq = %#x, want %#x", got, seq)
	}
	if pkt[12] != 0x50 || pkt[13] != 0x02 {
		t.Fatalf("header offset/flags = %#x/%#x, want 0x50/0x02", pkt[12], pkt[13])
	}

	const wantChecksum uint16 = 0x18d5
	if got := binary.BigEndian.Uint16(pkt[16:18]); got != wantChecksum {
		t.Fatalf("checksum = %#04x, want %#04x", got, wantChecksum)
	}
	if verify := tcpChecksum6(srcIP, dstIP, pkt); verify != 0 {
		t.Fatalf("recomputed checksum over signed packet = %#04x, want 0", verify)
	}
}

func TestSYNCookieAndValidSYNACK(t *testing.T) {
	secret1 := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	secret2 := [16]byte{16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1}
	ip1 := netip.MustParseAddr("192.0.2.10")
	ip2 := netip.MustParseAddr("192.0.2.11")

	c1 := synCookie(secret1, ip1, 80)
	if c1 != synCookie(secret1, ip1, 80) {
		t.Fatal("synCookie is not deterministic")
	}
	if c1 == synCookie(secret1, ip2, 80) {
		t.Fatal("synCookie did not vary with IP")
	}
	if c1 == synCookie(secret1, ip1, 443) {
		t.Fatal("synCookie did not vary with port")
	}
	if c1 == synCookie(secret2, ip1, 80) {
		t.Fatal("synCookie did not vary with secret")
	}

	// IPv4-mapped IPv6 must produce the same cookie as plain IPv4.
	mapped := netip.MustParseAddr("::ffff:192.0.2.10")
	if synCookie(secret1, mapped, 80) != c1 {
		t.Fatal("synCookie differed for IPv4-mapped IPv6 address")
	}

	tests := []struct {
		name        string
		flags       byte
		ack         uint32
		expectedSeq uint32
		want        bool
	}{
		{"valid SYN-ACK", 0x12, 1001, 1000, true},
		{"valid SYN-ACK with ECE/CWR", 0x12 | 0x40, 1001, 1000, true},
		{"uint32 wraparound", 0x12, 0, 0xffffffff, true},
		{"RST rejected", 0x04, 1001, 1000, false},
		{"RST+ACK rejected", 0x14, 1001, 1000, false},
		{"SYN+ACK+RST rejected", 0x16, 1001, 1000, false},
		{"ACK-only rejected", 0x10, 1001, 1000, false},
		{"SYN-only rejected", 0x02, 1001, 1000, false},
		{"wrong ackNum rejected", 0x12, 1002, 1000, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isValidSYNACK(tc.flags, tc.ack, tc.expectedSeq); got != tc.want {
				t.Fatalf("isValidSYNACK(%#x, %d, %d) = %v, want %v", tc.flags, tc.ack, tc.expectedSeq, got, tc.want)
			}
		})
	}
}

func makeTCPHeader(srcPort, dstPort uint16, seq, ack uint32, flags byte) []byte {
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 0x50
	tcp[13] = flags
	return tcp
}

func TestParseTCPReply4(t *testing.T) {
	tcp := makeTCPHeader(443, 51234, 777, 888, 0x12)

	t.Run("valid 20-byte IP header", func(t *testing.T) {
		pkt := make([]byte, 20+20)
		pkt[0] = 0x45 // version 4, IHL=5 (20 bytes)
		copy(pkt[20:], tcp)
		srcPort, ack, flags, ok := parseTCPReply4(pkt, 51234)
		if !ok || srcPort != 443 || ack != 888 || flags != 0x12 {
			t.Fatalf("got (%d, %d, %#x, %v), want (443, 888, 0x12, true)", srcPort, ack, flags, ok)
		}
	})

	t.Run("valid 24-byte IP header with options", func(t *testing.T) {
		pkt := make([]byte, 24+20)
		pkt[0] = 0x46 // version 4, IHL=6 (24 bytes)
		copy(pkt[24:], tcp)
		srcPort, ack, flags, ok := parseTCPReply4(pkt, 51234)
		if !ok || srcPort != 443 || ack != 888 || flags != 0x12 {
			t.Fatalf("got (%d, %d, %#x, %v), want (443, 888, 0x12, true)", srcPort, ack, flags, ok)
		}
	})

	t.Run("wrong dstPort rejected", func(t *testing.T) {
		pkt := make([]byte, 40)
		pkt[0] = 0x45
		copy(pkt[20:], tcp)
		if _, _, _, ok := parseTCPReply4(pkt, 9999); ok {
			t.Fatal("expected false for wrong dstPort")
		}
	})

	t.Run("ihl < 20 rejected", func(t *testing.T) {
		pkt := make([]byte, 40)
		pkt[0] = 0x44 // IHL=4 (16 bytes < 20)
		copy(pkt[16:], tcp)
		if _, _, _, ok := parseTCPReply4(pkt, 51234); ok {
			t.Fatal("expected false for ihl < 20")
		}
	})

	t.Run("truncated IP header rejected", func(t *testing.T) {
		if _, _, _, ok := parseTCPReply4(make([]byte, 19), 51234); ok {
			t.Fatal("expected false for len < 20")
		}
	})

	t.Run("truncated TCP header rejected", func(t *testing.T) {
		pkt := make([]byte, 39)
		pkt[0] = 0x45
		if _, _, _, ok := parseTCPReply4(pkt, 51234); ok {
			t.Fatal("expected false for truncated TCP payload")
		}
	})
}

func TestParseTCPReply6(t *testing.T) {
	tcp := makeTCPHeader(22, 54321, 111, 222, 0x12)

	srcPort, ack, flags, ok := parseTCPReply6(tcp, 54321)
	if !ok || srcPort != 22 || ack != 222 || flags != 0x12 {
		t.Fatalf("got (%d, %d, %#x, %v), want (22, 222, 0x12, true)", srcPort, ack, flags, ok)
	}
	if _, _, _, ok := parseTCPReply6(tcp, 11111); ok {
		t.Fatal("expected false for wrong dstPort")
	}
	if _, _, _, ok := parseTCPReply6(tcp[:19], 54321); ok {
		t.Fatal("expected false for truncated TCP header")
	}
}

func TestBPFFilterTCPDstPort(t *testing.T) {
	const port uint16 = 45678

	v4 := bpfFilterTCPDstPort(false, port)
	if len(v4) != 5 {
		t.Fatalf("IPv4 BPF len = %d, want 5", len(v4))
	}
	wantV4 := []syscall.SockFilter{
		{Code: syscall.BPF_LDX | syscall.BPF_B | syscall.BPF_MSH, K: 0},
		{Code: syscall.BPF_LD | syscall.BPF_H | syscall.BPF_IND, K: 2},
		{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, Jt: 0, Jf: 1, K: uint32(port)},
		{Code: syscall.BPF_RET | syscall.BPF_K, K: 0xffff},
		{Code: syscall.BPF_RET | syscall.BPF_K, K: 0},
	}
	for i := range wantV4 {
		if v4[i] != wantV4[i] {
			t.Fatalf("IPv4 BPF[%d] = %+v, want %+v", i, v4[i], wantV4[i])
		}
	}

	v6 := bpfFilterTCPDstPort(true, port)
	if len(v6) != 4 {
		t.Fatalf("IPv6 BPF len = %d, want 4", len(v6))
	}
	wantV6 := []syscall.SockFilter{
		{Code: syscall.BPF_LD | syscall.BPF_H | syscall.BPF_ABS, K: 2},
		{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, Jt: 0, Jf: 1, K: uint32(port)},
		{Code: syscall.BPF_RET | syscall.BPF_K, K: 0xffff},
		{Code: syscall.BPF_RET | syscall.BPF_K, K: 0},
	}
	for i := range wantV6 {
		if v6[i] != wantV6[i] {
			t.Fatalf("IPv6 BPF[%d] = %+v, want %+v", i, v6[i], wantV6[i])
		}
	}
}

func TestReserveTCPPort(t *testing.T) {
	fd, port, err := reserveTCPPort(syscall.AF_INET)
	if err != nil {
		t.Fatalf("reserveTCPPort(AF_INET) failed: %v", err)
	}
	if port == 0 {
		_ = syscall.Close(fd)
		t.Fatal("reserveTCPPort returned port 0")
	}
	if err := syscall.Close(fd); err != nil {
		t.Fatalf("closing reserved fd failed: %v", err)
	}

	if fd2, _, err := reserveTCPPort(syscall.AF_UNIX); err == nil {
		_ = syscall.Close(fd2)
		t.Fatal("expected error for unsupported address family")
	}
}

func TestSYNSweepFallbackAndEmpty(t *testing.T) {
	ctx := context.Background()

	res, err := SYNSweep(ctx, nil, []int{80}, SYNOptions{})
	if err != nil || len(res) != 0 {
		t.Fatalf("empty hosts: got (%v, %v), want (empty, nil)", res, err)
	}

	res, err = SYNSweep(ctx, []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil, SYNOptions{})
	if err != nil || len(res) != 0 {
		t.Fatalf("empty ports: got (%v, %v), want (empty, nil)", res, err)
	}

	for _, host := range []netip.Addr{
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("::1"),
		netip.MustParseAddr("fe80::1%eth0"),
	} {
		if _, _, err := classifySYNHosts([]netip.Addr{host}); !errors.Is(err, ErrSYNUnavailable) {
			t.Fatalf("classifySYNHosts(%s): err = %v, want ErrSYNUnavailable", host, err)
		}
		res, err := SYNSweep(ctx, []netip.Addr{host}, []int{80}, SYNOptions{})
		if !errors.Is(err, ErrSYNUnavailable) || res != nil {
			t.Fatalf("unsupported host %s: got (%v, %v), want (nil, ErrSYNUnavailable)", host, res, err)
		}
	}

	// Mixed list containing a loopback or zoned host must still return ErrSYNUnavailable.
	for _, mixed := range [][]netip.Addr{
		{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("127.0.0.1")},
		{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("fe80::1%eth0")},
	} {
		if _, _, err := classifySYNHosts(mixed); !errors.Is(err, ErrSYNUnavailable) {
			t.Fatalf("classifySYNHosts(%v): err = %v, want ErrSYNUnavailable", mixed, err)
		}
		res, err = SYNSweep(ctx, mixed, []int{80}, SYNOptions{})
		if !errors.Is(err, ErrSYNUnavailable) || res != nil {
			t.Fatalf("mixed %v: got (%v, %v), want (nil, ErrSYNUnavailable)", mixed, res, err)
		}
	}
}

func TestAttachTCPDstPortFilterKernel(t *testing.T) {
	t.Run("ipv4", func(t *testing.T) {
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatalf("open AF_INET SOCK_DGRAM: %v", err)
		}
		defer syscall.Close(fd)
		if err := attachTCPDstPortFilter(fd, false, 54321); err != nil {
			t.Fatalf("attachTCPDstPortFilter(IPv4) rejected by kernel: %v", err)
		}
	})

	t.Run("ipv6", func(t *testing.T) {
		fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EPROTONOSUPPORT) {
				t.Skipf("IPv6 disabled on host: %v", err)
			}
			t.Fatalf("open AF_INET6 SOCK_DGRAM: %v", err)
		}
		defer syscall.Close(fd)
		if err := attachTCPDstPortFilter(fd, true, 54321); err != nil {
			t.Fatalf("attachTCPDstPortFilter(IPv6) rejected by kernel: %v", err)
		}
	})
}

func TestSYNInterleaveOrder(t *testing.T) {
	h1 := netip.MustParseAddr("192.0.2.1")
	h2 := netip.MustParseAddr("192.0.2.2")
	type pair struct {
		h netip.Addr
		p int
	}

	var got []pair
	synInterleave([]netip.Addr{h1, h2}, []int{80, 443}, func(h netip.Addr, p int) bool {
		got = append(got, pair{h: h, p: p})
		return true
	})

	want := []pair{
		{h1, 80},
		{h2, 80},
		{h1, 443},
		{h2, 443},
	}
	if len(got) != len(want) {
		t.Fatalf("len(got) = %d, want %d (%v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order[%d] = %v, want %v (full: %v)", i, got[i], want[i], got)
		}
	}

	// Verify early stop.
	var stopped []pair
	synInterleave([]netip.Addr{h1, h2}, []int{80, 443}, func(h netip.Addr, p int) bool {
		stopped = append(stopped, pair{h: h, p: p})
		return len(stopped) < 2
	})
	if len(stopped) != 2 {
		t.Fatalf("early stop len = %d, want 2", len(stopped))
	}
}

func TestSYNPingReplyClassification(t *testing.T) {
	const seq uint32 = 0x12345678
	cases := []struct {
		name    string
		flags   byte
		ack     uint32
		seq     uint32
		wantOp  bool
		wantRST bool
	}{
		{"syn-ack valid", 0x12, seq + 1, seq, true, false},
		{"syn-ack wraparound", 0x12, 0, 0xffffffff, true, false},
		{"rst-ack valid", 0x14, seq + 1, seq, false, true},
		{"rst-ack wraparound", 0x14, 0, 0xffffffff, false, true},
		{"bare rst rejected", 0x04, seq + 1, seq, false, false},
		{"rst-ack wrong ack rejected", 0x14, seq + 2, seq, false, false},
		{"syn-ack-rst rejected as open, accepted as rst", 0x16, seq + 1, seq, false, true},
		{"ack-only rejected", 0x10, seq + 1, seq, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			op, rst := classifySYNPingReply(tc.flags, tc.ack, tc.seq)
			if op != tc.wantOp || rst != tc.wantRST {
				t.Fatalf("classifySYNPingReply(0x%02x, %d, %d) = (%v, %v), want (%v, %v)",
					tc.flags, tc.ack, tc.seq, op, rst, tc.wantOp, tc.wantRST)
			}
		})
	}
}

func TestSYNPingFallbackAndEmpty(t *testing.T) {
	ctx := context.Background()
	res, err := SYNPing(ctx, nil, []int{80}, SYNOptions{})
	if err != nil || len(res) != 0 {
		t.Fatalf("empty hosts: got (%v, %v), want (empty, nil)", res, err)
	}
	res, err = SYNPing(ctx, []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil, SYNOptions{})
	if err != nil || len(res) != 0 {
		t.Fatalf("empty ports: got (%v, %v), want (empty, nil)", res, err)
	}
	for _, addr := range []string{"127.0.0.1", "::1", "fe80::1%eth0"} {
		res, err = SYNPing(ctx, []netip.Addr{netip.MustParseAddr(addr)}, []int{80}, SYNOptions{})
		if !errors.Is(err, ErrSYNUnavailable) || res != nil {
			t.Fatalf("addr %s: got (%v, %v), want (nil, ErrSYNUnavailable)", addr, res, err)
		}
	}
}

func TestSYNPingStateRecordingAndSkip(t *testing.T) {
	h1 := netip.MustParseAddr("192.0.2.1")
	h2 := netip.MustParseAddr("192.0.2.2")
	var secret [16]byte
	secret[0] = 0xab

	st := newSYNPingState(secret, []netip.Addr{h1, h2}, []int{80, 443})
	t0 := time.Now().Add(-15 * time.Millisecond)
	st.markSent(h1, 80, t0)
	st.markSent(h2, 80, t0)

	// Host 1 replies SYN-ACK on port 80; Host 2 replies RST+ACK on port 80.
	seq1 := synCookie(secret, h1, 80)
	seq2 := synCookie(secret, h2, 80)
	if !st.handleReply(h1, 80, seq1+1, 0x12) {
		t.Fatal("expected SYN-ACK for h1:80 to be recorded")
	}
	if !st.isFound(h1) || st.allFound() {
		t.Fatalf("after h1 reply: isFound(h1)=%v allFound=%v", st.isFound(h1), st.allFound())
	}
	// Bare RST (no ACK) for h2 must be ignored.
	if st.handleReply(h2, 80, seq2+1, 0x04) {
		t.Fatal("bare RST without ACK must be rejected")
	}
	if !st.handleReply(h2, 80, seq2+1, 0x14) {
		t.Fatal("expected RST+ACK for h2:80 to be recorded")
	}
	if !st.allFound() {
		t.Fatal("expected allFound() == true after both hosts replied")
	}

	got := st.snapshot()
	if got[h1].OpenPort != 80 || got[h1].RSTPort != 0 || got[h1].RTT < 10*time.Millisecond {
		t.Fatalf("unexpected h1 result: %+v", got[h1])
	}
	if got[h2].OpenPort != 0 || got[h2].RSTPort != 80 || got[h2].RTT < 10*time.Millisecond {
		t.Fatalf("unexpected h2 result: %+v", got[h2])
	}
}
