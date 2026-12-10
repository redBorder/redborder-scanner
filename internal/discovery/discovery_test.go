package discovery

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"redborder-scanner/internal/netutil"
	"redborder-scanner/internal/portscan"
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
		pkt := buildIPv4EchoReply(20, 64, 0, 0, wantID, 7, "rbscan01")
		ttl, seq, ok := parseICMPv4Reply(pkt, true, wantID)
		if !ok || ttl != 64 || seq != 7 {
			t.Fatalf("got (ttl=%d, seq=%d, ok=%v), want (64, 7, true)", ttl, seq, ok)
		}
	})

	t.Run("valid raw reply with IP options", func(t *testing.T) {
		pkt := buildIPv4EchoReply(24, 52, 0, 0, wantID, 42, "rbscan01")
		ttl, seq, ok := parseICMPv4Reply(pkt, true, wantID)
		if !ok || ttl != 52 || seq != 42 {
			t.Fatalf("got (ttl=%d, seq=%d, ok=%v), want (52, 42, true)", ttl, seq, ok)
		}
	})

	t.Run("valid dgram reply ignores kernel-rewritten id", func(t *testing.T) {
		full := buildIPv4EchoReply(20, 64, 0, 0, 0x9999, 513, "rbscan01")
		icmpOnly := full[20:]
		ttl, seq, ok := parseICMPv4Reply(icmpOnly, false, wantID)
		if !ok || ttl != 0 || seq != 513 {
			t.Fatalf("got (ttl=%d, seq=%d, ok=%v), want (0, 513, true)", ttl, seq, ok)
		}
	})

	t.Run("wrong id rejected on raw", func(t *testing.T) {
		pkt := buildIPv4EchoReply(20, 64, 0, 0, wantID+1, 1, "rbscan01")
		if _, _, ok := parseICMPv4Reply(pkt, true, wantID); ok {
			t.Fatal("expected wrong id to be rejected on raw socket")
		}
	})

	t.Run("wrong type rejected", func(t *testing.T) {
		pkt := buildIPv4EchoReply(20, 64, 8, 0, wantID, 1, "rbscan01")
		if _, _, ok := parseICMPv4Reply(pkt, true, wantID); ok {
			t.Fatal("expected echo request (type 8) to be rejected")
		}
	})

	t.Run("wrong code rejected", func(t *testing.T) {
		pkt := buildIPv4EchoReply(20, 64, 0, 1, wantID, 1, "rbscan01")
		if _, _, ok := parseICMPv4Reply(pkt, true, wantID); ok {
			t.Fatal("expected non-zero code to be rejected")
		}
	})

	t.Run("wrong payload rejected", func(t *testing.T) {
		pkt := buildIPv4EchoReply(20, 64, 0, 0, wantID, 1, "other123")
		if _, _, ok := parseICMPv4Reply(pkt, true, wantID); ok {
			t.Fatal("expected wrong payload to be rejected")
		}
	})

	t.Run("bad ihl below 20 rejected", func(t *testing.T) {
		pkt := buildIPv4EchoReply(20, 64, 0, 0, wantID, 1, "rbscan01")
		pkt[0] = 0x44 // ihl = 4*4 = 16 < 20
		if _, _, ok := parseICMPv4Reply(pkt, true, wantID); ok {
			t.Fatal("expected ihl < 20 to be rejected")
		}
	})

	t.Run("truncated packets rejected", func(t *testing.T) {
		if _, _, ok := parseICMPv4Reply(make([]byte, 19), true, wantID); ok {
			t.Fatal("expected <20 byte raw packet to be rejected")
		}
		pkt := buildIPv4EchoReply(20, 64, 0, 0, wantID, 1, "rbscan01")
		if _, _, ok := parseICMPv4Reply(pkt[:28], true, wantID); ok {
			t.Fatal("expected raw packet missing payload to be rejected")
		}
		if _, _, ok := parseICMPv4Reply(pkt[20:30], false, wantID); ok {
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

	makeReply := func(typ, code byte, id, seq uint16, payload string) []byte {
		b := make([]byte, 8+len(payload))
		b[0] = typ
		b[1] = code
		binary.BigEndian.PutUint16(b[4:6], id)
		binary.BigEndian.PutUint16(b[6:8], seq)
		copy(b[8:], payload)
		return b
	}

	if seq, ok := parseICMPv6Reply(makeReply(129, 0, 0x4321, 11, "rbscan01"), true, 0x4321); !ok || seq != 11 {
		t.Fatalf("valid raw ICMPv6 reply got (seq=%d, ok=%v), want (11, true)", seq, ok)
	}
	if seq, ok := parseICMPv6Reply(makeReply(129, 0, 0x9999, 259, "rbscan01"), false, 0x4321); !ok || seq != 259 {
		t.Fatalf("valid dgram ICMPv6 reply got (seq=%d, ok=%v), want (259, true)", seq, ok)
	}
	if _, ok := parseICMPv6Reply(makeReply(128, 0, 0x4321, 1, "rbscan01"), true, 0x4321); ok {
		t.Fatal("wrong type (128) accepted")
	}
	if _, ok := parseICMPv6Reply(makeReply(129, 1, 0x4321, 1, "rbscan01"), true, 0x4321); ok {
		t.Fatal("wrong code (1) accepted")
	}
	if _, ok := parseICMPv6Reply(makeReply(129, 0, 0x1111, 1, "rbscan01"), true, 0x4321); ok {
		t.Fatal("wrong id accepted on raw socket")
	}
	if _, ok := parseICMPv6Reply(makeReply(129, 0, 0x4321, 1, "badpayld"), true, 0x4321); ok {
		t.Fatal("wrong payload accepted")
	}
	if _, ok := parseICMPv6Reply(makeReply(129, 0, 0x4321, 1, "short"), true, 0x4321); ok {
		t.Fatal("truncated packet accepted")
	}
}

func TestICMPRetryPreservesOriginalSeqRTT(t *testing.T) {
	t.Run("ipv4 late seq 0 after seq 1 retry uses seq 0 send time", func(t *testing.T) {
		ip := netip.MustParseAddr("192.0.2.10")
		k := ip.As4()
		wanted := map[[4]byte]netip.Addr{k: ip}
		sentAt := map[icmpKey4]time.Time{
			{addr: k, seq: 0}: time.Now().Add(-80 * time.Millisecond),
			{addr: k, seq: 1}: time.Now().Add(-5 * time.Millisecond),
		}
		res := map[netip.Addr]pingResult{}
		done := recordICMP4Reply(res, nil, wanted, sentAt, k, 64, 0)
		if !done {
			t.Fatal("expected done=true after sole target replied")
		}
		got := res[ip]
		if got.ttl != 64 {
			t.Fatalf("ttl = %d, want 64", got.ttl)
		}
		if got.rtt < 50*time.Millisecond {
			t.Fatalf("late seq=0 reply RTT = %v, want >= 50ms (must use seq=0 send time, not seq=1 retry)", got.rtt)
		}

		// Unknown seq leaves RTT as 0.
		resUnknown := map[netip.Addr]pingResult{}
		recordICMP4Reply(resUnknown, nil, wanted, sentAt, k, 64, 99)
		if resUnknown[ip].rtt != 0 {
			t.Fatalf("unknown seq RTT = %v, want 0", resUnknown[ip].rtt)
		}
	})

	t.Run("ipv6 late seq 0 after seq 1 retry uses seq 0 send time", func(t *testing.T) {
		ip := netip.MustParseAddr("2001:db8::10")
		k := ip.As16()
		wanted := map[[16]byte]netip.Addr{k: ip}
		sentAt := map[icmpKey6]time.Time{
			{addr: k, seq: 0}: time.Now().Add(-80 * time.Millisecond),
			{addr: k, seq: 1}: time.Now().Add(-5 * time.Millisecond),
		}
		res := map[netip.Addr]pingResult{}
		done := recordICMP6Reply(res, nil, wanted, sentAt, k, 64, 0)
		if !done {
			t.Fatal("expected done=true after sole target replied")
		}
		got := res[ip]
		if got.ttl != 64 {
			t.Fatalf("ttl = %d, want 64", got.ttl)
		}
		if got.rtt < 50*time.Millisecond {
			t.Fatalf("late seq=0 reply RTT = %v, want >= 50ms (must use seq=0 send time, not seq=1 retry)", got.rtt)
		}

		// Unknown seq leaves RTT as 0.
		resUnknown := map[netip.Addr]pingResult{}
		recordICMP6Reply(resUnknown, nil, wanted, sentAt, k, 64, 99)
		if resUnknown[ip].rtt != 0 {
			t.Fatalf("unknown seq RTT = %v, want 0", resUnknown[ip].rtt)
		}
	})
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
		if a.RTT <= 0 {
			t.Fatalf("RTT = %v, want > 0", a.RTT)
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
		if a.RTT <= 0 {
			t.Fatalf("RTT = %v, want > 0", a.RTT)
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
			if a.RTT <= 0 {
				t.Fatalf("addr %s ICMP RTT = %v, want > 0", addr, a.RTT)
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

type fakeTimeoutErr struct{}

func (fakeTimeoutErr) Error() string   { return "i/o timeout" }
func (fakeTimeoutErr) Timeout() bool   { return true }
func (fakeTimeoutErr) Temporary() bool { return true }

func TestTCPPingParallelFasterThanSequential(t *testing.T) {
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

	openPort := ln.Addr().(*net.TCPAddr).Port
	ip := netip.MustParseAddr("127.0.0.1")
	d := &netutil.Dialer{Timeout: 120 * time.Millisecond}

	// 9 stalling/blackhole ports followed by 1 real open listener at index 9.
	// Sequentially this would take 9 * 120ms = 1080ms.
	// In parallel (concurrency 5), batch 1 (5 stalling ports) times out in ~120ms,
	// then batch 2 immediately finds openPort and cancels the remaining 4 stalling probes.
	ports := []int{60001, 60002, 60003, 60004, 60005, 60006, 60007, 60008, 60009, openPort}
	probeTimeout := tcpPingProbeTimeout(d)

	start := time.Now()
	reason, open, rtt := tcpPingWithDial(context.Background(), ip, ports, func(pctx context.Context, addr netip.Addr, port int) (net.Conn, time.Duration, error) {
		if port == openPort {
			return d.DialTimed(pctx, addr, port, probeTimeout)
		}
		t := time.NewTimer(probeTimeout)
		defer t.Stop()
		select {
		case <-pctx.Done():
			return nil, 0, pctx.Err()
		case <-t.C:
			return nil, probeTimeout, fakeTimeoutErr{}
		}
	})
	elapsed := time.Since(start)

	if elapsed >= 300*time.Millisecond {
		t.Fatalf("parallel tcpPing too slow: took %v, want < 300ms", elapsed)
	}
	wantReason := "tcp/" + itoa(openPort)
	if reason != wantReason {
		t.Fatalf("reason = %q, want %q", reason, wantReason)
	}
	if len(open) != 1 || open[0] != openPort {
		t.Fatalf("open = %v, want [%d]", open, openPort)
	}
	if rtt <= 0 {
		t.Fatalf("rtt = %v, want > 0", rtt)
	}
}

func TestTCPPingUnreachableAbortsEarly(t *testing.T) {
	ip := netip.MustParseAddr("127.0.0.1")
	ports := []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}

	start := time.Now()
	reason, open, rtt := tcpPingWithDial(context.Background(), ip, ports, func(pctx context.Context, _ netip.Addr, port int) (net.Conn, time.Duration, error) {
		if port == 1 {
			return nil, time.Millisecond, syscall.EHOSTUNREACH
		}
		t := time.NewTimer(time.Second)
		defer t.Stop()
		select {
		case <-pctx.Done():
			return nil, 0, pctx.Err()
		case <-t.C:
			return nil, time.Second, fakeTimeoutErr{}
		}
	})
	elapsed := time.Since(start)

	if elapsed >= 200*time.Millisecond {
		t.Fatalf("EHOSTUNREACH did not abort remaining probes promptly: took %v", elapsed)
	}
	if reason != "" || len(open) != 0 || rtt != 0 {
		t.Fatalf("got (%q, %v, %v), want empty", reason, open, rtt)
	}
}

func TestTCPPingProbeTimeout(t *testing.T) {
	if got := tcpPingProbeTimeout(&netutil.Dialer{Timeout: 2 * time.Second}); got != tcpPingMaxTimeout {
		t.Fatalf("timeout 2s capped to %v, want %v", got, tcpPingMaxTimeout)
	}
	if got := tcpPingProbeTimeout(&netutil.Dialer{Timeout: 150 * time.Millisecond}); got != 150*time.Millisecond {
		t.Fatalf("timeout 150ms = %v, want 150ms", got)
	}
	if got := tcpPingProbeTimeout(&netutil.Dialer{Timeout: 0}); got != tcpPingMaxTimeout {
		t.Fatalf("timeout 0 = %v, want %v", got, tcpPingMaxTimeout)
	}
	if got := tcpPingProbeTimeout(nil); got != tcpPingMaxTimeout {
		t.Fatalf("nil dialer timeout = %v, want %v", got, tcpPingMaxTimeout)
	}
}

func TestMeasuredRTT(t *testing.T) {
	if got := measuredRTT(time.Time{}); got != 0 {
		t.Fatalf("measuredRTT(zero) = %v, want 0", got)
	}
	if got := measuredRTT(time.Now().Add(time.Second)); got != 0 {
		t.Fatalf("measuredRTT(future) = %v, want 0", got)
	}
	if got := measuredRTT(time.Now().Add(-5 * time.Millisecond)); got <= 0 {
		t.Fatalf("measuredRTT(past) = %v, want > 0", got)
	}
}

func TestSweepRawSYNPingAndFallback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	openPort := ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	d := &netutil.Dialer{Timeout: 500 * time.Millisecond}
	h1 := netip.MustParseAddr("192.0.2.10")
	h2 := netip.MustParseAddr("192.0.2.11")
	lo := netip.MustParseAddr("127.0.0.1")
	zoned := netip.MustParseAddr("fe80::1%eth0")

	t.Run("raw SYN finds open and RST hosts while loopback bypasses SYN", func(t *testing.T) {
		orig := synPingFn
		t.Cleanup(func() { synPingFn = orig })
		var sawHosts []netip.Addr
		synPingFn = func(_ context.Context, hosts []netip.Addr, ports []int, o portscan.SYNOptions) (map[netip.Addr]portscan.SYNPingResult, error) {
			sawHosts = append(sawHosts, hosts...)
			return map[netip.Addr]portscan.SYNPingResult{
				h1: {OpenPort: 443, RTT: 3 * time.Millisecond},
				h2: {RSTPort: 80, RTT: 5 * time.Millisecond},
			}, nil
		}

		res := Sweep(context.Background(), []netip.Addr{h1, h2, lo, zoned}, Options{
			TCP:     true,
			RawSYN:  true,
			Ports:   []int{openPort},
			Timeout: time.Second,
			Workers: 4,
			Dialer:  d,
		})
		if len(sawHosts) != 2 || sawHosts[0] != h1 || sawHosts[1] != h2 {
			t.Fatalf("synPingFn saw hosts %v, want [%s %s] (must exclude loopback & zoned)", sawHosts, h1, h2)
		}
		if a := res[h1]; a == nil || a.Reason != "tcp/443" || len(a.OpenPorts) != 1 || a.OpenPorts[0] != 443 || a.RTT != 3*time.Millisecond {
			t.Fatalf("unexpected h1 alive: %+v", a)
		}
		if a := res[h2]; a == nil || a.Reason != "tcp-rst/80" || len(a.OpenPorts) != 0 || a.RTT != 5*time.Millisecond {
			t.Fatalf("unexpected h2 alive: %+v", a)
		}
		if a := res[lo]; a == nil || a.Reason != "tcp/"+itoa(openPort) {
			t.Fatalf("expected loopback %s discovered via tcpPing fallback, got %+v", lo, a)
		}
	})

	t.Run("ErrSYNUnavailable triggers callback and falls back to tcpPing", func(t *testing.T) {
		origSYN := synPingFn
		origTCP := tcpPingFn
		t.Cleanup(func() {
			synPingFn = origSYN
			tcpPingFn = origTCP
		})
		synPingFn = func(_ context.Context, _ []netip.Addr, _ []int, _ portscan.SYNOptions) (map[netip.Addr]portscan.SYNPingResult, error) {
			return nil, portscan.ErrSYNUnavailable
		}
		var (
			mu         sync.Mutex
			tcpTargets = map[netip.Addr]bool{}
		)
		tcpPingFn = func(_ context.Context, a netip.Addr, _ []int, _ *netutil.Dialer) (string, []int, time.Duration) {
			mu.Lock()
			tcpTargets[a] = true
			mu.Unlock()
			return "tcp/" + itoa(openPort), []int{openPort}, time.Millisecond
		}
		unavailCalled := 0
		res := Sweep(context.Background(), []netip.Addr{h1, lo}, Options{
			TCP:                 true,
			RawSYN:              true,
			OnRawSYNUnavailable: func() { unavailCalled++ },
			Ports:               []int{openPort},
			Timeout:             200 * time.Millisecond,
			Workers:             2,
			Dialer:              &netutil.Dialer{Timeout: 100 * time.Millisecond},
		})
		if unavailCalled != 1 {
			t.Fatalf("OnRawSYNUnavailable called %d times, want 1", unavailCalled)
		}
		if !tcpTargets[h1] || !tcpTargets[lo] {
			t.Fatalf("expected both routable %s and loopback %s to fall back to tcpPing, saw %v", h1, lo, tcpTargets)
		}
		if a := res[h1]; a == nil || a.Reason != "tcp/"+itoa(openPort) {
			t.Fatalf("expected routable host %s alive via tcpPing fallback, got %+v", h1, a)
		}
		if a := res[lo]; a == nil || a.Reason != "tcp/"+itoa(openPort) {
			t.Fatalf("expected loopback alive via tcpPing, got %+v", a)
		}
	})

	t.Run("mixed IPv4 and IPv6 keeps IPv4 SYN when IPv6 unavailable", func(t *testing.T) {
		origSYN := synPingFn
		origTCP := tcpPingFn
		t.Cleanup(func() {
			synPingFn = origSYN
			tcpPingFn = origTCP
		})
		h6 := netip.MustParseAddr("2001:db8::10")
		synPingFn = func(_ context.Context, hosts []netip.Addr, _ []int, _ portscan.SYNOptions) (map[netip.Addr]portscan.SYNPingResult, error) {
			if len(hosts) > 0 && hosts[0].Unmap().Is6() {
				return nil, portscan.ErrSYNUnavailable
			}
			return map[netip.Addr]portscan.SYNPingResult{
				h1: {OpenPort: 443, RTT: 2 * time.Millisecond},
			}, nil
		}
		var (
			mu         sync.Mutex
			tcpTargets = map[netip.Addr]bool{}
		)
		tcpPingFn = func(_ context.Context, a netip.Addr, _ []int, _ *netutil.Dialer) (string, []int, time.Duration) {
			mu.Lock()
			tcpTargets[a] = true
			mu.Unlock()
			return "tcp-rst/80", nil, 4 * time.Millisecond
		}
		unavailCalled := 0
		res := Sweep(context.Background(), []netip.Addr{h1, h6}, Options{
			TCP:                 true,
			RawSYN:              true,
			OnRawSYNUnavailable: func() { unavailCalled++ },
			Ports:               []int{80, 443},
			Timeout:             200 * time.Millisecond,
			Workers:             2,
			Dialer:              d,
		})
		if unavailCalled != 0 {
			t.Fatalf("OnRawSYNUnavailable called %d times when IPv4 SYN succeeded, want 0", unavailCalled)
		}
		if a := res[h1]; a == nil || a.Reason != "tcp/443" {
			t.Fatalf("expected IPv4 %s alive via raw SYN, got %+v", h1, a)
		}
		if !tcpTargets[h6] || tcpTargets[h1] {
			t.Fatalf("expected only IPv6 %s to fall back to tcpPing, saw %v", h6, tcpTargets)
		}
		if a := res[h6]; a == nil || a.Reason != "tcp-rst/80" {
			t.Fatalf("expected IPv6 %s alive via tcpPing fallback, got %+v", h6, a)
		}
	})

	t.Run("IPv4-mapped IPv6 key preserved in alive map", func(t *testing.T) {
		origSYN := synPingFn
		t.Cleanup(func() { synPingFn = origSYN })
		mapped := netip.MustParseAddr("::ffff:192.0.2.10")
		synPingFn = func(_ context.Context, _ []netip.Addr, _ []int, _ portscan.SYNOptions) (map[netip.Addr]portscan.SYNPingResult, error) {
			return map[netip.Addr]portscan.SYNPingResult{
				mapped.Unmap(): {OpenPort: 443, RTT: time.Millisecond},
			}, nil
		}
		res := Sweep(context.Background(), []netip.Addr{mapped}, Options{
			TCP:     true,
			RawSYN:  true,
			Ports:   []int{443},
			Timeout: 200 * time.Millisecond,
			Workers: 2,
			Dialer:  d,
		})
		if a := res[mapped]; a == nil || a.Reason != "tcp/443" {
			t.Fatalf("expected original mapped key %s in alive map, got %+v", mapped, res)
		}
	})
}

func buildICMPv4Unreachable(outerIHL, code byte, innerIHL byte, innerProto byte, dst [4]byte, innerType byte, id uint16) []byte {
	outerLen := int(outerIHL) * 4
	innerLen := int(innerIHL) * 4
	pkt := make([]byte, outerLen+8+innerLen+8)
	pkt[0] = 0x40 | (outerIHL & 0x0f)
	pkt[9] = syscall.IPPROTO_ICMP
	icmp := pkt[outerLen:]
	icmp[0] = 3 // Destination Unreachable
	icmp[1] = code
	inner := icmp[8:]
	inner[0] = 0x40 | (innerIHL & 0x0f)
	inner[9] = innerProto
	copy(inner[16:20], dst[:])
	innerICMP := inner[innerLen:]
	innerICMP[0] = innerType
	binary.BigEndian.PutUint16(innerICMP[4:6], id)
	return pkt
}

func buildICMPv6Unreachable(code byte, innerNext byte, dst [16]byte, innerType byte, id uint16) []byte {
	pkt := make([]byte, 8+40+8)
	pkt[0] = 1 // Destination Unreachable
	pkt[1] = code
	inner := pkt[8:48]
	inner[0] = 0x60 // version 6
	inner[6] = innerNext
	copy(inner[24:40], dst[:])
	innerICMP := pkt[48:56]
	innerICMP[0] = innerType
	binary.BigEndian.PutUint16(innerICMP[4:6], id)
	return pkt
}

func TestParseICMPv4Unreachable(t *testing.T) {
	dst := [4]byte{10, 1, 99, 5}
	const wantID uint16 = 0x1234

	for _, tc := range []struct {
		name   string
		pkt    []byte
		raw    bool
		wantOK bool
	}{
		{"net unreachable (code 0)", buildICMPv4Unreachable(5, 0, 5, syscall.IPPROTO_ICMP, dst, 8, wantID), true, true},
		{"host unreachable (code 1) with IP options", buildICMPv4Unreachable(6, 1, 6, syscall.IPPROTO_ICMP, dst, 8, wantID), true, true},
		{"admin prohibited (code 13) ignored", buildICMPv4Unreachable(5, 13, 5, syscall.IPPROTO_ICMP, dst, 8, wantID), true, false},
		{"port unreachable (code 3) ignored", buildICMPv4Unreachable(5, 3, 5, syscall.IPPROTO_ICMP, dst, 8, wantID), true, false},
		{"wrong scanner ID ignored", buildICMPv4Unreachable(5, 1, 5, syscall.IPPROTO_ICMP, dst, 8, wantID+1), true, false},
		{"non-IPv4 inner version ignored", func() []byte {
			p := buildICMPv4Unreachable(5, 1, 5, syscall.IPPROTO_ICMP, dst, 8, wantID)
			p[28] = 0x65 // version 6, low nibble 5
			return p
		}(), true, false},
		{"non-ICMP inner proto ignored", buildICMPv4Unreachable(5, 1, 5, syscall.IPPROTO_TCP, dst, 8, wantID), true, false},
		{"non-echo inner type ignored", buildICMPv4Unreachable(5, 1, 5, syscall.IPPROTO_ICMP, dst, 0, wantID), true, false},
		{"non-raw socket ignored", buildICMPv4Unreachable(5, 1, 5, syscall.IPPROTO_ICMP, dst, 8, wantID), false, false},
		{"truncated packet ignored", make([]byte, 40), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseICMPv4Unreachable(tc.pkt, tc.raw, wantID)
			if ok != tc.wantOK {
				t.Fatalf("parseICMPv4Unreachable ok = %v, want %v", ok, tc.wantOK)
			}
			if ok && got != dst {
				t.Fatalf("dst = %v, want %v", got, dst)
			}
		})
	}
}

func TestParseICMPv6Unreachable(t *testing.T) {
	dst := netip.MustParseAddr("2001:db8::99").As16()
	const wantID uint16 = 0x5678

	for _, tc := range []struct {
		name   string
		pkt    []byte
		raw    bool
		wantOK bool
	}{
		{"no route (code 0)", buildICMPv6Unreachable(0, syscall.IPPROTO_ICMPV6, dst, 128, wantID), true, true},
		{"address unreachable (code 3)", buildICMPv6Unreachable(3, syscall.IPPROTO_ICMPV6, dst, 128, wantID), true, true},
		{"admin prohibited (code 1) ignored", buildICMPv6Unreachable(1, syscall.IPPROTO_ICMPV6, dst, 128, wantID), true, false},
		{"port unreachable (code 4) ignored", buildICMPv6Unreachable(4, syscall.IPPROTO_ICMPV6, dst, 128, wantID), true, false},
		{"wrong scanner ID ignored", buildICMPv6Unreachable(3, syscall.IPPROTO_ICMPV6, dst, 128, wantID+1), true, false},
		{"non-ICMPv6 inner proto ignored", buildICMPv6Unreachable(3, syscall.IPPROTO_TCP, dst, 128, wantID), true, false},
		{"non-echo inner type ignored", buildICMPv6Unreachable(3, syscall.IPPROTO_ICMPV6, dst, 129, wantID), true, false},
		{"non-raw socket ignored", buildICMPv6Unreachable(3, syscall.IPPROTO_ICMPV6, dst, 128, wantID), false, false},
		{"truncated packet ignored", make([]byte, 55), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseICMPv6Unreachable(tc.pkt, tc.raw, wantID)
			if ok != tc.wantOK {
				t.Fatalf("parseICMPv6Unreachable ok = %v, want %v", ok, tc.wantOK)
			}
			if ok && got != dst {
				t.Fatalf("dst = %v, want %v", got, dst)
			}
		})
	}
}

func TestRecordICMPUnreachableAndEchoPrecedence(t *testing.T) {
	h1 := netip.MustParseAddr("10.1.0.1")
	h2 := netip.MustParseAddr("10.1.0.2")
	wanted := map[[4]byte]netip.Addr{h1.As4(): h1, h2.As4(): h2}
	res := map[netip.Addr]pingResult{}
	unreach := map[netip.Addr]bool{}
	sentAt := map[icmpKey4]time.Time{{addr: h1.As4(), seq: 0}: time.Now().Add(-2 * time.Millisecond)}

	if done := recordICMP4Unreachable(res, unreach, wanted, h1.As4()); done {
		t.Fatal("should not be done with 1 of 2 hosts settled")
	}
	if !unreach[h1] {
		t.Fatal("expected h1 marked unreachable")
	}
	// Late Echo Reply must override a prior unreachable mark.
	if done := recordICMP4Reply(res, unreach, wanted, sentAt, h1.As4(), 64, 0); done {
		t.Fatal("should not be done with only h1 settled")
	}
	if unreach[h1] {
		t.Fatal("echo reply must clear unreachable mark for h1")
	}
	// Subsequent unreachable for already-alive h1 must be ignored.
	if done := recordICMP4Unreachable(res, unreach, wanted, h1.As4()); done {
		t.Fatal("stale unreachable for alive host must not finish sweep")
	}
	if unreach[h1] {
		t.Fatal("already-alive h1 must not be marked unreachable")
	}
	// Unreachable for h2 settles all wanted hosts.
	if done := recordICMP4Unreachable(res, unreach, wanted, h2.As4()); !done {
		t.Fatal("expected done=true once h1 alive and h2 unreachable")
	}

	// Verify IPv6 recordICMP6Unreachable / recordICMP6Reply parity.
	v6a := netip.MustParseAddr("2001:db8::1")
	v6b := netip.MustParseAddr("2001:db8::2")
	wanted6 := map[[16]byte]netip.Addr{v6a.As16(): v6a, v6b.As16(): v6b}
	res6 := map[netip.Addr]pingResult{}
	unreach6 := map[netip.Addr]bool{}
	sentAt6 := map[icmpKey6]time.Time{{addr: v6a.As16(), seq: 0}: time.Now().Add(-2 * time.Millisecond)}

	if done := recordICMP6Unreachable(res6, unreach6, wanted6, v6a.As16()); done {
		t.Fatal("v6: should not be done with 1 of 2 hosts settled")
	}
	if !unreach6[v6a] {
		t.Fatal("v6: expected v6a marked unreachable")
	}
	if done := recordICMP6Reply(res6, unreach6, wanted6, sentAt6, v6a.As16(), 64, 0); done {
		t.Fatal("v6: should not be done with only v6a settled")
	}
	if unreach6[v6a] {
		t.Fatal("v6: echo reply must clear unreachable mark for v6a")
	}
	if done := recordICMP6Unreachable(res6, unreach6, wanted6, v6a.As16()); done {
		t.Fatal("v6: stale unreachable for alive host must not finish sweep")
	}
	if unreach6[v6a] {
		t.Fatal("v6: already-alive v6a must not be marked unreachable")
	}
	if done := recordICMP6Unreachable(res6, unreach6, wanted6, v6b.As16()); !done {
		t.Fatal("v6: expected done=true once v6a alive and v6b unreachable")
	}
}

func TestSweepSkipsICMPUnreachableHosts(t *testing.T) {
	origP4 := pingSweep4Fn
	origP6 := pingSweep6Fn
	origSYN := synPingFn
	origTCP := tcpPingFn
	t.Cleanup(func() {
		pingSweep4Fn = origP4
		pingSweep6Fn = origP6
		synPingFn = origSYN
		tcpPingFn = origTCP
	})

	alive4 := netip.MustParseAddr("10.1.0.1")
	unreach4 := netip.MustParseAddr("10.1.0.2")
	silent4 := netip.MustParseAddr("10.1.0.3")
	unreach6 := netip.MustParseAddr("2001:db8::2")
	silent6 := netip.MustParseAddr("2001:db8::3")

	pingSweep4Fn = func(_ context.Context, _ []netip.Addr, _ *netutil.Limiter, _ time.Duration) (map[netip.Addr]pingResult, map[netip.Addr]bool) {
		return map[netip.Addr]pingResult{alive4: {ttl: 64, rtt: time.Millisecond}}, map[netip.Addr]bool{unreach4: true}
	}
	pingSweep6Fn = func(_ context.Context, _ []netip.Addr, _ *netutil.Limiter, _ time.Duration) (map[netip.Addr]pingResult, map[netip.Addr]bool) {
		return map[netip.Addr]pingResult{}, map[netip.Addr]bool{unreach6: true}
	}

	var synSaw []netip.Addr
	synPingFn = func(_ context.Context, hosts []netip.Addr, _ []int, _ portscan.SYNOptions) (map[netip.Addr]portscan.SYNPingResult, error) {
		synSaw = append(synSaw, hosts...)
		return map[netip.Addr]portscan.SYNPingResult{
			silent4: {OpenPort: 443, RTT: 2 * time.Millisecond},
		}, nil
	}
	var (
		mu     sync.Mutex
		tcpSaw = map[netip.Addr]bool{}
	)
	tcpPingFn = func(_ context.Context, a netip.Addr, _ []int, _ *netutil.Dialer) (string, []int, time.Duration) {
		mu.Lock()
		tcpSaw[a] = true
		mu.Unlock()
		return "tcp/443", []int{443}, time.Millisecond
	}

	res := Sweep(context.Background(), []netip.Addr{alive4, unreach4, silent4, unreach6, silent6}, Options{
		ICMP:    true,
		TCP:     true,
		RawSYN:  true,
		Ports:   []int{80, 443},
		Timeout: 200 * time.Millisecond,
		Workers: 2,
		Dialer:  &netutil.Dialer{Timeout: 100 * time.Millisecond},
	})
	if len(synSaw) != 2 || synSaw[0] != silent4 || synSaw[1] != silent6 {
		t.Fatalf("SYNPing saw %v, want [%s %s] (must exclude alive and ICMP-unreachable hosts)", synSaw, silent4, silent6)
	}
	if len(tcpSaw) != 0 {
		t.Fatalf("tcpPing saw %v, want empty", tcpSaw)
	}
	if res[alive4] == nil || res[silent4] == nil || res[unreach4] != nil || res[unreach6] != nil {
		t.Fatalf("unexpected alive set: %+v", res)
	}

	// Verify RawSYN=false (safe_mode / connect path) also skips ICMP-unreachable hosts.
	synSaw = nil
	resConnect := Sweep(context.Background(), []netip.Addr{alive4, unreach4, silent4, unreach6, silent6}, Options{
		ICMP:    true,
		TCP:     true,
		RawSYN:  false,
		Ports:   []int{80, 443},
		Timeout: 200 * time.Millisecond,
		Workers: 2,
		Dialer:  &netutil.Dialer{Timeout: 100 * time.Millisecond},
	})
	if len(synSaw) != 0 {
		t.Fatalf("RawSYN=false should not invoke SYNPing, saw %v", synSaw)
	}
	if len(tcpSaw) != 2 || !tcpSaw[silent4] || !tcpSaw[silent6] {
		t.Fatalf("RawSYN=false tcpPing saw %v, want only {%s, %s}", tcpSaw, silent4, silent6)
	}
	if resConnect[alive4] == nil || resConnect[silent4] == nil || resConnect[silent6] == nil || resConnect[unreach4] != nil || resConnect[unreach6] != nil {
		t.Fatalf("RawSYN=false unexpected alive set: %+v", resConnect)
	}
}

func TestReverseNameConcurrencyRateAndCancel(t *testing.T) {
	t.Run("caps concurrent in-flight PTR lookups and trims trailing dot", func(t *testing.T) {
		origSem := reverseDNSSem
		origLim := reverseDNSLimiter
		origLookup := lookupAddrFn
		t.Cleanup(func() {
			reverseDNSSem = origSem
			reverseDNSLimiter = origLim
			lookupAddrFn = origLookup
		})
		reverseDNSSem = make(chan struct{}, 2)
		reverseDNSLimiter = nil

		var inFlight, maxInFlight atomic.Int32
		lookupAddrFn = func(_ context.Context, addr string) ([]string, error) {
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(30 * time.Millisecond)
			inFlight.Add(-1)
			return []string{"host-" + addr + "."}, nil
		}

		var wg sync.WaitGroup
		errs := make(chan string, 8)
		for i := 1; i <= 8; i++ {
			wg.Add(1)
			ip := netip.AddrFrom4([4]byte{10, 1, 0, byte(i)})
			go func() {
				defer wg.Done()
				got := ReverseName(context.Background(), ip)
				want := "host-" + ip.String()
				if got != want {
					errs <- got + " != " + want
				}
			}()
		}
		wg.Wait()
		close(errs)
		for e := range errs {
			t.Fatal(e)
		}
		if got := maxInFlight.Load(); got > 2 {
			t.Fatalf("max concurrent PTR lookups = %d, want <= 2", got)
		}
	})

	t.Run("paces PTR lookups via rate limiter", func(t *testing.T) {
		origSem := reverseDNSSem
		origLim := reverseDNSLimiter
		origLookup := lookupAddrFn
		t.Cleanup(func() {
			reverseDNSSem = origSem
			reverseDNSLimiter = origLim
			lookupAddrFn = origLookup
		})
		reverseDNSSem = make(chan struct{}, 4)
		reverseDNSLimiter = netutil.NewLimiter(40) // 25ms per lookup
		lookupAddrFn = func(_ context.Context, _ string) ([]string, error) {
			return []string{"srv.local."}, nil
		}

		start := time.Now()
		for i := 0; i < 5; i++ {
			if got := ReverseName(context.Background(), netip.MustParseAddr("10.1.0.10")); got != "srv.local" {
				t.Fatalf("got %q, want srv.local", got)
			}
		}
		if elapsed := time.Since(start); elapsed < 80*time.Millisecond {
			t.Fatalf("5 rate-limited PTR lookups finished in %v, expected >= 80ms", elapsed)
		}
	})

	t.Run("canceled context returns empty without calling resolver", func(t *testing.T) {
		origSem := reverseDNSSem
		origLim := reverseDNSLimiter
		origLookup := lookupAddrFn
		t.Cleanup(func() {
			reverseDNSSem = origSem
			reverseDNSLimiter = origLim
			lookupAddrFn = origLookup
		})
		reverseDNSSem = make(chan struct{}, 1)
		reverseDNSLimiter = nil
		var called atomic.Int32
		lookupAddrFn = func(_ context.Context, _ string) ([]string, error) {
			called.Add(1)
			return []string{"should-not-run."}, nil
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if got := ReverseName(ctx, netip.MustParseAddr("10.1.0.10")); got != "" {
			t.Fatalf("got %q on canceled ctx, want empty", got)
		}
		if called.Load() != 0 {
			t.Fatalf("lookupAddrFn called %d times on canceled ctx, want 0", called.Load())
		}

		// Also verify a caller blocked on a full semaphore unblocks on cancel.
		reverseDNSSem <- struct{}{}
		defer func() { <-reverseDNSSem }()
		ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel2()
		if got := ReverseName(ctx2, netip.MustParseAddr("10.1.0.10")); got != "" {
			t.Fatalf("got %q while semaphore full and ctx expired, want empty", got)
		}
		if called.Load() != 0 {
			t.Fatalf("lookupAddrFn called %d times while blocked on semaphore, want 0", called.Load())
		}
	})
}
