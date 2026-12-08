package discovery

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"redborder-scanner/internal/netutil"
)

func buildIPv4EchoReply(ihlBytes int, ttl byte, typ, code byte, id, seq uint16, payload string) []byte {
	ip := make([]byte, ihlBytes)
	ip[0] = 0x40 | byte(ihlBytes/4)
	ip[8] = ttl
	icmp := make([]byte, 8+len(payload))
	icmp[0] = typ
	icmp[1] = code
	binary.BigEndian.PutUint16(icmp[4:6], id)
	binary.BigEndian.PutUint16(icmp[6:8], seq)
	copy(icmp[8:], payload)
	binary.BigEndian.PutUint16(icmp[2:4], checksum(icmp))
	return append(ip, icmp...)
}

func TestParseICMPv4Reply(t *testing.T) {
	const wantID = 0x1234

	t.Run("valid raw reply with TTL", func(t *testing.T) {
		pkt := buildIPv4EchoReply(20, 64, 0, 0, wantID, 1, "rbscan01")
		ttl, ok := parseICMPv4Reply(pkt, true, wantID)
		if !ok || ttl != 64 {
			t.Fatalf("got (ttl=%d, ok=%v), want (64, true)", ttl, ok)
		}
	})

	t.Run("valid raw reply with IP options", func(t *testing.T) {
		pkt := buildIPv4EchoReply(24, 52, 0, 0, wantID, 2, "rbscan01")
		ttl, ok := parseICMPv4Reply(pkt, true, wantID)
		if !ok || ttl != 52 {
			t.Fatalf("got (ttl=%d, ok=%v), want (52, true)", ttl, ok)
		}
	})

	t.Run("valid dgram reply ignores kernel-rewritten id", func(t *testing.T) {
		full := buildIPv4EchoReply(20, 64, 0, 0, 0x9999, 1, "rbscan01")
		icmpOnly := full[20:]
		ttl, ok := parseICMPv4Reply(icmpOnly, false, wantID)
		if !ok || ttl != 0 {
			t.Fatalf("got (ttl=%d, ok=%v), want (0, true)", ttl, ok)
		}
	})

	t.Run("wrong id rejected on raw", func(t *testing.T) {
		pkt := buildIPv4EchoReply(20, 64, 0, 0, wantID+1, 1, "rbscan01")
		if _, ok := parseICMPv4Reply(pkt, true, wantID); ok {
			t.Fatal("expected wrong id to be rejected on raw socket")
		}
	})

	t.Run("wrong type rejected", func(t *testing.T) {
		pkt := buildIPv4EchoReply(20, 64, 8, 0, wantID, 1, "rbscan01")
		if _, ok := parseICMPv4Reply(pkt, true, wantID); ok {
			t.Fatal("expected echo request (type 8) to be rejected")
		}
	})

	t.Run("wrong code rejected", func(t *testing.T) {
		pkt := buildIPv4EchoReply(20, 64, 0, 1, wantID, 1, "rbscan01")
		if _, ok := parseICMPv4Reply(pkt, true, wantID); ok {
			t.Fatal("expected non-zero code to be rejected")
		}
	})

	t.Run("wrong payload rejected", func(t *testing.T) {
		pkt := buildIPv4EchoReply(20, 64, 0, 0, wantID, 1, "other123")
		if _, ok := parseICMPv4Reply(pkt, true, wantID); ok {
			t.Fatal("expected wrong payload to be rejected")
		}
	})

	t.Run("bad ihl below 20 rejected", func(t *testing.T) {
		pkt := buildIPv4EchoReply(20, 64, 0, 0, wantID, 1, "rbscan01")
		pkt[0] = 0x44 // ihl = 4*4 = 16 < 20
		if _, ok := parseICMPv4Reply(pkt, true, wantID); ok {
			t.Fatal("expected ihl < 20 to be rejected")
		}
	})

	t.Run("truncated packets rejected", func(t *testing.T) {
		if _, ok := parseICMPv4Reply(make([]byte, 19), true, wantID); ok {
			t.Fatal("expected <20 byte raw packet to be rejected")
		}
		pkt := buildIPv4EchoReply(20, 64, 0, 0, wantID, 1, "rbscan01")
		if _, ok := parseICMPv4Reply(pkt[:28], true, wantID); ok {
			t.Fatal("expected raw packet missing payload to be rejected")
		}
		if _, ok := parseICMPv4Reply(pkt[20:30], false, wantID); ok {
			t.Fatal("expected truncated dgram packet to be rejected")
		}
	})
}

func TestEchoRequestAndChecksum(t *testing.T) {
	req := echoRequest(0xabcd, 0x0007)
	if len(req) != 16 {
		t.Fatalf("len(echoRequest) = %d, want 16", len(req))
	}
	if req[0] != 8 || req[1] != 0 {
		t.Fatalf("type/code = %d/%d, want 8/0", req[0], req[1])
	}
	if got := binary.BigEndian.Uint16(req[4:6]); got != 0xabcd {
		t.Fatalf("id = 0x%x, want 0xabcd", got)
	}
	if got := binary.BigEndian.Uint16(req[6:8]); got != 7 {
		t.Fatalf("seq = %d, want 7", got)
	}
	if string(req[8:16]) != "rbscan01" {
		t.Fatalf("payload = %q, want rbscan01", req[8:16])
	}
	if sum := checksum(req); sum != 0 {
		t.Fatalf("checksum over completed echoRequest = 0x%x, want 0", sum)
	}
	// Odd-length buffer checksum check.
	if got := checksum([]byte{0x01, 0x02, 0x03}); got != ^uint16(0x0102+0x0300) {
		t.Fatalf("odd checksum = 0x%x, want 0x%x", got, ^uint16(0x0102+0x0300))
	}
}

func TestEchoRequest6AndParseICMPv6Reply(t *testing.T) {
	req := echoRequest6(0x4321, 9)
	if len(req) != 16 {
		t.Fatalf("len(echoRequest6) = %d, want 16", len(req))
	}
	if req[0] != 128 || req[1] != 0 {
		t.Fatalf("type/code = %d/%d, want 128/0", req[0], req[1])
	}
	if got := binary.BigEndian.Uint16(req[2:4]); got != 0 {
		t.Fatalf("checksum = 0x%x, want 0 (kernel computes ICMPv6 checksum)", got)
	}
	if got := binary.BigEndian.Uint16(req[4:6]); got != 0x4321 {
		t.Fatalf("id = 0x%x, want 0x4321", got)
	}
	if got := binary.BigEndian.Uint16(req[6:8]); got != 9 {
		t.Fatalf("seq = %d, want 9", got)
	}
	if string(req[8:16]) != "rbscan01" {
		t.Fatalf("payload = %q, want rbscan01", req[8:16])
	}

	makeReply := func(typ, code byte, id uint16, payload string) []byte {
		b := make([]byte, 8+len(payload))
		b[0] = typ
		b[1] = code
		binary.BigEndian.PutUint16(b[4:6], id)
		copy(b[8:], payload)
		return b
	}

	if !parseICMPv6Reply(makeReply(129, 0, 0x4321, "rbscan01"), true, 0x4321) {
		t.Fatal("valid raw ICMPv6 reply rejected")
	}
	if !parseICMPv6Reply(makeReply(129, 0, 0x9999, "rbscan01"), false, 0x4321) {
		t.Fatal("valid dgram ICMPv6 reply rejected")
	}
	if parseICMPv6Reply(makeReply(128, 0, 0x4321, "rbscan01"), true, 0x4321) {
		t.Fatal("wrong type (128) accepted")
	}
	if parseICMPv6Reply(makeReply(129, 1, 0x4321, "rbscan01"), true, 0x4321) {
		t.Fatal("wrong code (1) accepted")
	}
	if parseICMPv6Reply(makeReply(129, 0, 0x1111, "rbscan01"), true, 0x4321) {
		t.Fatal("wrong id accepted on raw socket")
	}
	if parseICMPv6Reply(makeReply(129, 0, 0x4321, "badpayld"), true, 0x4321) {
		t.Fatal("wrong payload accepted")
	}
	if parseICMPv6Reply(makeReply(129, 0, 0x4321, "short"), true, 0x4321) {
		t.Fatal("truncated packet accepted")
	}
}

func TestParseHopLimit(t *testing.T) {
	oob := make([]byte, syscall.CmsgSpace(4))
	hdr := (*syscall.Cmsghdr)(unsafe.Pointer(&oob[0]))
	hdr.Level = syscall.IPPROTO_IPV6
	hdr.Type = syscall.IPV6_HOPLIMIT
	hdr.SetLen(syscall.CmsgLen(4))
	dataOff := syscall.CmsgLen(0)
	binary.NativeEndian.PutUint32(oob[dataOff:dataOff+4], 64)

	if got := parseHopLimit(oob); got != 64 {
		t.Fatalf("parseHopLimit = %d, want 64", got)
	}
	if got := parseHopLimit(nil); got != 0 {
		t.Fatalf("parseHopLimit(nil) = %d, want 0", got)
	}
}

func TestParseProcARP(t *testing.T) {
	input := strings.Join([]string{
		"IP address       HW type     Flags       HW address            Mask     Device",
		"192.168.1.1      0x1         0x2         AA:BB:CC:DD:EE:FF     *        eth0",
		"192.168.1.2      0x1         0x0         11:22:33:44:55:66     *        eth0",
		"192.168.1.3      0x1         0x2         00:00:00:00:00:00     *        eth0",
		"192.168.1.4      0x1         0x2         01:02:03:04:05:06     *        eth0",
		"not-an-ip        0x1         0x2         01:02:03:04:05:07     *        eth0",
		"short line",
	}, "\n")

	got := parseProcARP(strings.NewReader(input))
	if len(got) != 2 {
		t.Fatalf("len(got) = %d (%v), want 2", len(got), got)
	}
	if mac := got[netip.MustParseAddr("192.168.1.1")]; mac != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("192.168.1.1 mac = %q, want aa:bb:cc:dd:ee:ff", mac)
	}
	if mac := got[netip.MustParseAddr("192.168.1.4")]; mac != "01:02:03:04:05:06" {
		t.Fatalf("192.168.1.4 mac = %q, want 01:02:03:04:05:06", mac)
	}
}

func buildNeighMsg(family uint8, state uint16, dst []byte, lladdr []byte) syscall.NetlinkMessage {
	data := make([]byte, 12)
	data[0] = family
	binary.NativeEndian.PutUint16(data[8:10], state)

	appendAttr := func(typ uint16, val []byte) {
		rtaLen := 4 + len(val)
		padded := (rtaLen + 3) &^ 3
		buf := make([]byte, padded)
		binary.NativeEndian.PutUint16(buf[0:2], uint16(rtaLen))
		binary.NativeEndian.PutUint16(buf[2:4], typ)
		copy(buf[4:], val)
		data = append(data, buf...)
	}
	if len(dst) > 0 {
		appendAttr(1, dst) // NDA_DST
	}
	if len(lladdr) > 0 {
		appendAttr(2, lladdr) // NDA_LLADDR
	}
	return syscall.NetlinkMessage{
		Header: syscall.NlMsghdr{Type: syscall.RTM_NEWNEIGH},
		Data:   data,
	}
}

func TestParseNetlinkNeigh(t *testing.T) {
	v4 := netip.MustParseAddr("10.0.0.5")
	v6 := netip.MustParseAddr("fe80::1")
	delayV4 := netip.MustParseAddr("10.0.0.6")
	probeV6 := netip.MustParseAddr("2001:db8::6")
	permV4 := netip.MustParseAddr("10.0.0.7")
	failedV4 := netip.MustParseAddr("10.0.0.9")
	incompleteV6 := netip.MustParseAddr("2001:db8::9")
	zeroMacV4 := netip.MustParseAddr("10.0.0.10")

	v4Bytes := v4.As4()
	v6Bytes := v6.As16()
	delayBytes := delayV4.As4()
	probeBytes := probeV6.As16()
	permBytes := permV4.As4()
	failedBytes := failedV4.As4()
	incBytes := incompleteV6.As16()
	zeroBytes := zeroMacV4.As4()

	msgs := []syscall.NetlinkMessage{
		buildNeighMsg(syscall.AF_INET, nudReachable, v4Bytes[:], []byte{0xaa, 0xbb, 0xcc, 0x01, 0x02, 0x03}),
		buildNeighMsg(syscall.AF_INET6, nudStale, v6Bytes[:], []byte{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc}),
		buildNeighMsg(syscall.AF_INET, nudDelay, delayBytes[:], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}),
		buildNeighMsg(syscall.AF_INET6, nudProbe, probeBytes[:], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}),
		buildNeighMsg(syscall.AF_INET, nudPermanent, permBytes[:], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x03}),
		buildNeighMsg(syscall.AF_INET, 0x20, failedBytes[:], []byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01}),     // NUD_FAILED
		buildNeighMsg(syscall.AF_INET6, 0x01, incBytes[:], []byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x02}),       // NUD_INCOMPLETE
		buildNeighMsg(syscall.AF_INET, nudPermanent, zeroBytes[:], []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00}), // zero MAC
		{Header: syscall.NlMsghdr{Type: syscall.RTM_NEWLINK}, Data: make([]byte, 32)},                        // wrong msg type
		{Header: syscall.NlMsghdr{Type: syscall.RTM_NEWNEIGH}, Data: []byte{syscall.AF_INET, 0, 0}},          // truncated ndmsg
	}

	got := parseNetlinkNeigh(msgs)
	if len(got) != 5 {
		t.Fatalf("len(got) = %d (%v), want 5", len(got), got)
	}
	if got[v4] != "aa:bb:cc:01:02:03" {
		t.Fatalf("v4 mac = %q, want aa:bb:cc:01:02:03", got[v4])
	}
	if got[v6] != "12:34:56:78:9a:bc" {
		t.Fatalf("v6 mac = %q, want 12:34:56:78:9a:bc", got[v6])
	}
	if got[delayV4] != "02:00:00:00:00:01" || got[probeV6] != "02:00:00:00:00:02" || got[permV4] != "02:00:00:00:00:03" {
		t.Fatalf("unexpected delay/probe/perm MACs: %v", got)
	}
}

func TestNeighbourMACsSmoke(t *testing.T) {
	got := NeighbourMACs()
	if got == nil {
		t.Fatal("NeighbourMACs returned nil map")
	}
}

func TestSweepTCPAndCancel(t *testing.T) {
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
	openPort := ln.Addr().(*net.TCPAddr).Port

	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	closedLn.Close()

	ip := netip.MustParseAddr("127.0.0.1")
	d := &netutil.Dialer{Limiter: netutil.NewLimiter(0), Timeout: time.Second}

	t.Run("finds open TCP port", func(t *testing.T) {
		res := Sweep(context.Background(), []netip.Addr{ip}, Options{
			TCP:     true,
			Ports:   []int{openPort},
			Timeout: time.Second,
			Workers: 2,
			Dialer:  d,
		})
		a, ok := res[ip]
		if !ok {
			t.Fatalf("expected %s to be alive", ip)
		}
		wantReason := "tcp/" + itoa(openPort)
		if a.Reason != wantReason {
			t.Fatalf("Reason = %q, want %q", a.Reason, wantReason)
		}
		if len(a.OpenPorts) != 1 || a.OpenPorts[0] != openPort {
			t.Fatalf("OpenPorts = %v, want [%d]", a.OpenPorts, openPort)
		}
	})

	t.Run("detects RST on closed port", func(t *testing.T) {
		res := Sweep(context.Background(), []netip.Addr{ip}, Options{
			TCP:     true,
			Ports:   []int{closedPort},
			Timeout: time.Second,
			Workers: 2,
			Dialer:  d,
		})
		a, ok := res[ip]
		if !ok {
			t.Fatalf("expected %s to be alive via RST", ip)
		}
		wantReason := "tcp-rst/" + itoa(closedPort)
		if a.Reason != wantReason {
			t.Fatalf("Reason = %q, want %q", a.Reason, wantReason)
		}
		if len(a.OpenPorts) != 0 {
			t.Fatalf("OpenPorts = %v, want empty", a.OpenPorts)
		}
	})

	t.Run("respects canceled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		res := Sweep(ctx, []netip.Addr{ip}, Options{
			TCP:     true,
			Ports:   []int{openPort},
			Timeout: time.Second,
			Workers: 2,
			Dialer:  d,
		})
		if len(res) != 0 {
			t.Fatalf("expected empty result on canceled ctx, got %v", res)
		}
	})

	t.Run("ICMP sweep handles loopback safely", func(t *testing.T) {
		res := Sweep(context.Background(), []netip.Addr{
			netip.MustParseAddr("127.0.0.1"),
			netip.MustParseAddr("::1"),
		}, Options{
			ICMP:    true,
			TCP:     false,
			Timeout: 100 * time.Millisecond,
			Dialer:  d,
		})
		for addr, a := range res {
			if a.Reason != "icmp" {
				t.Fatalf("addr %s reason = %q, want icmp", addr, a.Reason)
			}
		}
	})
}

func TestIsTempRecvErrAndWaitRetryDelay(t *testing.T) {
	for _, err := range []error{syscall.EAGAIN, syscall.EWOULDBLOCK, syscall.EINTR} {
		if !isTempRecvErr(err) {
			t.Fatalf("isTempRecvErr(%v) = false, want true", err)
		}
	}
	for _, err := range []error{syscall.EBADF, syscall.EINVAL, syscall.ENETDOWN} {
		if isTempRecvErr(err) {
			t.Fatalf("isTempRecvErr(%v) = true, want false", err)
		}
	}

	// waitRetryDelay returns immediately when done is closed.
	closed := make(chan struct{})
	close(closed)
	start := time.Now()
	waitRetryDelay(context.Background(), closed, time.Second)
	if time.Since(start) >= 100*time.Millisecond {
		t.Fatal("waitRetryDelay did not exit promptly when done closed")
	}

	// waitRetryDelay returns immediately when ctx is canceled.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start = time.Now()
	waitRetryDelay(ctx, make(chan struct{}), time.Second)
	if time.Since(start) >= 100*time.Millisecond {
		t.Fatal("waitRetryDelay did not exit promptly when ctx canceled")
	}
}
