package topology

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"redborder-scanner/internal/report"
)

func a(s string) netip.Addr   { return netip.MustParseAddr(s) }
func p(s string) netip.Prefix { return netip.MustParsePrefix(s) }

const procRoute = `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eth0	00000000	0101A8C0	0003	0	0	100	00000000	0	0	0
eth0	0001A8C0	00000000	0001	0	0	100	00FFFFFF	0	0	0
eth1	00000A0A	FE0A0A0A	0003	0	0	0	0000FFFF	0	0	0
eth0	0002A8C0	00000000	0201	0	0	0	00FFFFFF	0	0	0
eth9	0003A8C0	00000000	0000	0	0	0	00FFFFFF	0	0	0
`

const procIPv6Route = `20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0
fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003     eth0
20010db8000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000002 00000000 80200001       lo
ff000000000000000000000000000000 08 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0
`

func TestParseRoutes4(t *testing.T) {
	got := parseRoutes4(strings.NewReader(procRoute))
	want := []Route{
		{Dst: p("0.0.0.0/0"), Gateway: a("192.168.1.1"), Interface: "eth0", Metric: 100},
		{Dst: p("192.168.1.0/24"), Interface: "eth0", Metric: 100},
		{Dst: p("10.10.0.0/16"), Gateway: a("10.10.10.254"), Interface: "eth1"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("routes:\n got %+v\nwant %+v", got, want)
	}
}

func TestParseRoutes6(t *testing.T) {
	got := parseRoutes6(strings.NewReader(procIPv6Route))
	want := []Route{
		{Dst: p("2001:db8::/64"), Interface: "eth0", Metric: 256},
		{Dst: p("::/0"), Gateway: a("fe80::1"), Interface: "eth0", Metric: 1024},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("routes:\n got %+v\nwant %+v", got, want)
	}
}

func TestLocalNetwork(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "route"), []byte(procRoute), 0o600); err != nil {
		t.Fatal(err)
	}
	oldProc, oldIfaces := procNet, interfacesFn
	t.Cleanup(func() { procNet, interfacesFn = oldProc, oldIfaces })
	procNet = dir
	interfacesFn = func() ([]net.Interface, error) {
		return []net.Interface{{Name: "lo", Flags: net.FlagUp | net.FlagLoopback}, {Name: "down0"}}, nil
	}
	nw := LocalNetwork()
	if len(nw.Interfaces) != 0 {
		t.Fatalf("loopback and down interfaces must be left out: %+v", nw.Interfaces)
	}
	if len(nw.Routes) != 3 {
		t.Fatalf("IPv4 routes only (no ipv6_route file): %+v", nw.Routes)
	}
}

func TestIPNetPrefix(t *testing.T) {
	_, n, _ := net.ParseCIDR("192.168.1.0/24")
	n.IP = net.ParseIP("192.168.1.10") // 16 bytes, mask of 4
	pr, ok := ipNetPrefix(n)
	if !ok || pr != p("192.168.1.10/24") {
		t.Fatalf("got %v %v", pr, ok)
	}
	n16 := &net.IPNet{IP: net.ParseIP("192.168.1.10"), Mask: net.CIDRMask(120, 128)}
	if pr, ok := ipNetPrefix(n16); !ok || pr != p("192.168.1.10/24") {
		t.Fatalf("v4 in a 128 bit mask: got %v %v", pr, ok)
	}
	if _, ok := ipNetPrefix(&net.IPAddr{IP: net.ParseIP("10.0.0.1")}); ok {
		t.Fatal("not an IPNet")
	}
}

func testNetwork() Network {
	return Network{
		Interfaces: []Interface{
			{Name: "eth0", MAC: "52:54:00:00:00:01", Prefixes: []netip.Prefix{p("192.168.1.10/24"), p("fe80::5054:ff:fe00:1/64")}},
			{Name: "tun0", Prefixes: []netip.Prefix{p("10.99.0.2/32")}},
		},
		Routes: []Route{
			{Dst: p("0.0.0.0/0"), Gateway: a("192.168.1.1"), Interface: "eth0", Metric: 100},
			{Dst: p("192.168.1.0/24"), Interface: "eth0", Metric: 100},
			{Dst: p("10.20.0.0/16"), Gateway: a("192.168.1.254"), Interface: "eth0", Metric: 10},
			{Dst: p("10.20.0.0/16"), Gateway: a("192.168.1.253"), Interface: "eth0", Metric: 5},
		},
	}
}

func TestGroup(t *testing.T) {
	nw := testNetwork()
	groups := nw.group([]Host{
		{Addr: a("10.20.3.9")},
		{Addr: a("10.20.3.7")},
		{Addr: a("10.20.3.8"), ICMP: true},
		{Addr: a("192.168.1.50")},
		{Addr: a("::ffff:192.168.1.10")}, // the scanner itself, mapped
		{Addr: a("192.168.1.50")},        // duplicated
		{Addr: a("127.0.0.1")},
		{Addr: a("fe80::1%eth0")},
		{Addr: a("8.8.8.8")},
		{Addr: a("2001:db8:1::5")},
	})
	type g struct {
		prefix, source, iface, nextHop, target string
		hosts                                  int
	}
	var got []g
	for _, x := range groups {
		nh := ""
		if x.nextHop.IsValid() {
			nh = x.nextHop.String()
		}
		got = append(got, g{x.prefix.String(), x.source, x.iface, nh, x.target.String(), len(x.hosts)})
	}
	want := []g{
		{"8.8.8.0/24", SourceGuessed, "eth0", "192.168.1.1", "8.8.8.8", 1},
		{"10.20.3.0/24", SourceGuessed, "eth0", "192.168.1.253", "10.20.3.8", 3}, // ICMP host, lowest metric route
		{"192.168.1.0/24", SourceConnected, "eth0", "", "192.168.1.10", 2},
		{"2001:db8:1::/64", SourceGuessed, "", "", "2001:db8:1::5", 1}, // no IPv6 route
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("groups:\n got %+v\nwant %+v", got, want)
	}
}

func TestLastRouter(t *testing.T) {
	for _, tc := range []struct {
		tr   report.Trace
		want string
	}{
		{report.Trace{Target: "10.0.0.5", Reached: true, Hops: []report.Hop{{IP: "192.168.1.1"}, {IP: "10.0.0.1"}, {IP: "10.0.0.5"}}}, "10.0.0.1"},
		{report.Trace{Target: "10.0.0.5", Reached: true, Hops: []report.Hop{{IP: "192.168.1.1"}, {}, {IP: "10.0.0.5"}}}, "192.168.1.1"},
		{report.Trace{Target: "10.0.0.5", Hops: []report.Hop{{IP: "192.168.1.1"}, {IP: "172.16.0.1", Unreachable: true}}}, "172.16.0.1"},
		{report.Trace{Target: "10.0.0.5", Hops: []report.Hop{}}, ""},
	} {
		if got := lastRouter(&tc.tr); got != tc.want {
			t.Errorf("%+v: got %q want %q", tc.tr.Hops, got, tc.want)
		}
	}
}

func TestCollect(t *testing.T) {
	oldNet, oldTrace, oldHost := localNetworkFn, traceFn, hostnameFn
	t.Cleanup(func() { localNetworkFn, traceFn, hostnameFn = oldNet, oldTrace, oldHost })
	localNetworkFn = testNetwork
	hostnameFn = func() (string, error) { return "scanner1", nil }
	var gotTargets []netip.Addr
	var gotFirst map[netip.Addr]netip.Addr
	var gotRate int
	traceFn = func(_ context.Context, targets []netip.Addr, firstHop map[netip.Addr]netip.Addr, o TraceOptions) (map[netip.Addr]*report.Trace, error) {
		gotTargets, gotFirst, gotRate = targets, firstHop, o.Rate
		return map[netip.Addr]*report.Trace{
			a("10.20.3.8"): {Target: "10.20.3.8", Reached: true, Hops: []report.Hop{
				{TTL: 1, IP: "192.168.1.253", FromRoute: true}, {TTL: 2, IP: "10.20.3.1"}, {TTL: 3, IP: "10.20.3.8"}}},
		}, nil
	}

	topo := Collect(context.Background(), []Host{
		{Addr: a("192.168.1.50")}, {Addr: a("10.20.3.8"), ICMP: true}, {Addr: a("10.20.3.9")},
	}, map[netip.Addr]string{a("192.168.1.1"): "aa:bb:cc:dd:ee:01"}, Options{Rate: 50})

	if !reflect.DeepEqual(gotTargets, []netip.Addr{a("10.20.3.8")}) || gotFirst[a("10.20.3.8")] != a("192.168.1.253") || gotRate != 50 {
		t.Fatalf("trace call: targets=%v first=%v rate=%d", gotTargets, gotFirst, gotRate)
	}
	if topo.TraceMethod != MethodICMP || topo.Scanner.Hostname != "scanner1" {
		t.Fatalf("method=%q hostname=%q", topo.TraceMethod, topo.Scanner.Hostname)
	}
	if len(topo.Scanner.Interfaces) != 2 || topo.Scanner.Interfaces[0].Addrs[0] != "192.168.1.10/24" {
		t.Fatalf("interfaces: %+v", topo.Scanner.Interfaces)
	}
	if r := topo.Scanner.Routes[0]; r.Dst != "0.0.0.0/0" || r.GatewayMAC != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("default route first with the gateway MAC: %+v", topo.Scanner.Routes)
	}
	if len(topo.Subnets) != 2 {
		t.Fatalf("subnets: %+v", topo.Subnets)
	}
	remote, local := topo.Subnets[0], topo.Subnets[1]
	if remote.Prefix != "10.20.3.0/24" || remote.Gateway != "10.20.3.1" || remote.NextHop != "192.168.1.253" ||
		remote.Trace == nil || !reflect.DeepEqual(remote.Hosts, []string{"10.20.3.8", "10.20.3.9"}) {
		t.Fatalf("remote subnet: %+v", remote)
	}
	if local.Prefix != "192.168.1.0/24" || local.Source != SourceConnected || local.Trace != nil || local.NextHop != "" {
		t.Fatalf("connected subnet: %+v", local)
	}
}

func TestCollectUnavailableAndNothingToTrace(t *testing.T) {
	oldNet, oldTrace := localNetworkFn, traceFn
	t.Cleanup(func() { localNetworkFn, traceFn = oldNet, oldTrace })
	localNetworkFn = testNetwork
	calls := 0
	traceFn = func(context.Context, []netip.Addr, map[netip.Addr]netip.Addr, TraceOptions) (map[netip.Addr]*report.Trace, error) {
		calls++
		return nil, ErrUnavailable
	}
	topo := Collect(context.Background(), []Host{{Addr: a("192.168.1.50")}}, nil, Options{})
	if calls != 0 || topo.TraceMethod != MethodNone {
		t.Fatalf("only connected hosts: calls=%d method=%s", calls, topo.TraceMethod)
	}
	topo = Collect(context.Background(), []Host{{Addr: a("10.20.3.8")}}, nil, Options{})
	if calls != 1 || topo.TraceMethod != MethodUnavailable || topo.Subnets[0].Trace != nil || topo.Subnets[0].NextHop != "192.168.1.253" {
		t.Fatalf("unavailable: calls=%d %+v", calls, topo)
	}
	if topo.Subnets == nil || topo.Scanner.Routes == nil {
		t.Fatal("empty lists must be sent as [] not null")
	}
}

// fakeNet answers the probes like a network: paths[target] are the routers
// and the target; silent TTLs and dropped attempts are listed.
type fakeNet struct {
	paths   map[netip.Addr][]netip.Addr
	silent  map[netip.Addr]map[int]bool // never answered
	dropOne map[netip.Addr]map[int]bool // the first attempt is lost
	unreach map[netip.Addr]int          // TTL whose router answers unreachable
	noReply map[netip.Addr]bool         // the target does not answer
	replies chan probeReply
	sent    []string
}

func (f *fakeNet) send(dst netip.Addr, ttl int, seq uint16) error {
	f.sent = append(f.sent, fmt.Sprintf("%s/%02d", dst, ttl))
	path := f.paths[dst]
	if f.silent[dst][ttl] || (f.dropOne[dst][ttl] && seq>>8 == 0) || ttl > len(path) {
		return nil
	}
	hop := path[ttl-1]
	kind := kindTimeExceeded
	switch {
	case f.unreach[dst] == ttl:
		kind = kindUnreachable
	case hop == dst:
		if f.noReply[dst] {
			return nil
		}
		kind = kindEchoReply
	}
	f.replies <- probeReply{kind: kind, from: hop, target: dst, seq: seq, at: time.Now()}
	return nil
}

func hopIPs(tr *report.Trace) []string {
	var out []string
	for _, h := range tr.Hops {
		out = append(out, h.IP)
	}
	return out
}

func TestTraceRounds(t *testing.T) {
	t1, t2, t3, t4 := a("10.0.1.5"), a("10.0.2.5"), a("10.0.3.5"), a("10.0.4.5")
	gw, r2, r3 := a("192.168.1.1"), a("10.255.0.1"), a("10.0.1.1")
	f := &fakeNet{
		replies: make(chan probeReply, 1024),
		paths: map[netip.Addr][]netip.Addr{
			t1: {gw, r2, r3, t1},
			t2: {gw, r2, a("10.0.2.1"), t2},
			t3: {gw, r2, a("10.0.3.1"), a("10.0.3.2"), t3},
			t4: {gw, a("172.16.0.1")},
		},
		silent:  map[netip.Addr]map[int]bool{t2: {3: true}, t3: {3: true, 4: true, 5: true, 6: true, 7: true, 8: true, 9: true}},
		dropOne: map[netip.Addr]map[int]bool{t1: {3: true}},
		unreach: map[netip.Addr]int{t4: 2},
		noReply: map[netip.Addr]bool{t3: true},
	}
	o := TraceOptions{Rate: 100000, Attempts: 2, HopTimeout: 30 * time.Millisecond, GapLimit: 3}
	res := traceRounds(context.Background(), []netip.Addr{t1, t2, t3, t4, t1}, map[netip.Addr]netip.Addr{t1: gw, t2: gw, t3: gw}, o, f.send, f.replies)

	if tr := res[t1]; !tr.Reached || !reflect.DeepEqual(hopIPs(tr), []string{"192.168.1.1", "10.255.0.1", "10.0.1.1", "10.0.1.5"}) ||
		!tr.Hops[0].FromRoute || tr.Hops[1].FromRoute || tr.Hops[2].TTL != 3 {
		t.Errorf("t1 (second attempt at TTL 3): %+v", tr)
	}
	if tr := res[t2]; !tr.Reached || !reflect.DeepEqual(hopIPs(tr), []string{"192.168.1.1", "10.255.0.1", "", "10.0.2.5"}) {
		t.Errorf("t2 (silent TTL 3 kept as a gap): %+v", tr)
	}
	if tr := res[t3]; tr.Reached || !reflect.DeepEqual(hopIPs(tr), []string{"192.168.1.1", "10.255.0.1"}) {
		t.Errorf("t3 (gap limit, trailing silent hops trimmed): %+v", tr)
	}
	if tr := res[t4]; tr.Reached || !reflect.DeepEqual(hopIPs(tr), []string{"192.168.1.1", "172.16.0.1"}) || !tr.Hops[1].Unreachable || tr.Hops[0].FromRoute {
		t.Errorf("t4 (probed from TTL 1, unreachable at 2): %+v", tr)
	}
	for _, s := range f.sent {
		if strings.HasSuffix(s, "/01") && !strings.HasPrefix(s, "10.0.4.5") {
			t.Errorf("TTL 1 probed for a target with a route gateway: %s", s)
		}
	}
	// t3: TTL 3..5 silent (gap 3), 2 attempts each
	n := 0
	for _, s := range f.sent {
		if strings.HasPrefix(s, "10.0.3.5/") {
			n++
		}
	}
	if n != 1+3*2 {
		t.Errorf("t3 probes: %d (%v)", n, f.sent)
	}
}

func TestTraceRoundsLateAnswerAndHostReject(t *testing.T) {
	t1, t2 := a("10.0.1.5"), a("10.0.2.5")
	replies := make(chan probeReply, 16)
	sends := 0
	send := func(dst netip.Addr, ttl int, seq uint16) error {
		sends++
		switch {
		case dst == t1 && ttl == 2:
			// the answer to TTL 1 arrives late, during TTL 2
			replies <- probeReply{kind: kindTimeExceeded, from: a("192.168.1.1"), target: t1, seq: probeSeq(1, 0)}
			replies <- probeReply{kind: kindEchoReply, from: t1, target: t1, seq: seq}
		case dst == t2 && ttl == 1:
			// the host itself answers admin prohibited
			replies <- probeReply{kind: kindUnreachable, from: t2, target: t2, seq: seq}
		}
		return nil
	}
	o := TraceOptions{Rate: 100000, Attempts: 1, HopTimeout: 20 * time.Millisecond}
	res := traceRounds(context.Background(), []netip.Addr{t1, t2}, nil, o, send, replies)
	if tr := res[t1]; !tr.Reached || !reflect.DeepEqual(hopIPs(tr), []string{"192.168.1.1", "10.0.1.5"}) {
		t.Errorf("late answer: %+v", tr)
	}
	if tr := res[t2]; !tr.Reached || len(tr.Hops) != 1 || tr.Hops[0].Unreachable {
		t.Errorf("host reject counts as reached: %+v", tr)
	}
}

func TestTraceRoundsCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := traceRounds(ctx, []netip.Addr{a("10.0.0.1")}, nil, TraceOptions{}, func(netip.Addr, int, uint16) error { return nil }, make(chan probeReply))
	if tr := res[a("10.0.0.1")]; tr == nil || len(tr.Hops) != 0 {
		t.Fatalf("canceled: %+v", res)
	}
}

func ipv4Header(src, dst [4]byte, proto byte, payloadLen int) []byte {
	h := make([]byte, 20)
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:], uint16(20+payloadLen))
	h[8] = 64
	h[9] = proto
	copy(h[12:16], src[:])
	copy(h[16:20], dst[:])
	return h
}

func TestParseReply4(t *testing.T) {
	const id = 0x1234
	me, router, target := [4]byte{192, 168, 1, 10}, [4]byte{10, 0, 0, 1}, [4]byte{10, 0, 1, 5}
	probe := echoPacket4(id, probeSeq(3, 1))
	if icmpChecksum(probe) != 0 {
		t.Fatal("bad echo checksum")
	}

	// time exceeded quoting the probe
	quoted := append(ipv4Header(me, target, 1, len(probe)), probe[:8]...)
	te := append([]byte{11, 0, 0, 0, 0, 0, 0, 0}, quoted...)
	pkt := append(ipv4Header(router, me, 1, len(te)), te...)
	r, ok := parseReply4(pkt, netip.AddrFrom4(router), id)
	if !ok || r.kind != kindTimeExceeded || r.target != netip.AddrFrom4(target) || seqTTL(r.seq) != 3 || r.seq>>8 != 1 {
		t.Fatalf("time exceeded: %+v %v", r, ok)
	}
	// destination unreachable (admin prohibited)
	du := append([]byte{3, 13, 0, 0, 0, 0, 0, 0}, quoted...)
	if r, ok := parseReply4(append(ipv4Header(router, me, 1, len(du)), du...), netip.AddrFrom4(router), id); !ok || r.kind != kindUnreachable {
		t.Fatalf("unreachable: %+v %v", r, ok)
	}
	// echo reply
	reply := append([]byte(nil), probe...)
	reply[0] = 0
	if r, ok := parseReply4(append(ipv4Header(target, me, 1, len(reply)), reply...), netip.AddrFrom4(target), id); !ok ||
		r.kind != kindEchoReply || r.target != netip.AddrFrom4(target) {
		t.Fatalf("echo reply: %+v %v", r, ok)
	}
	// someone else's: other id, other payload, other quoted protocol, short
	if _, ok := parseReply4(pkt, netip.AddrFrom4(router), id+1); ok {
		t.Fatal("other id accepted")
	}
	other := append([]byte(nil), reply...)
	copy(other[8:], "rbscan01")
	if _, ok := parseReply4(append(ipv4Header(target, me, 1, len(other)), other...), netip.AddrFrom4(target), id); ok {
		t.Fatal("discovery echo reply accepted")
	}
	udpQuoted := append(ipv4Header(me, target, 17, 8), make([]byte, 8)...)
	teUDP := append([]byte{11, 0, 0, 0, 0, 0, 0, 0}, udpQuoted...)
	if _, ok := parseReply4(append(ipv4Header(router, me, 1, len(teUDP)), teUDP...), netip.AddrFrom4(router), id); ok {
		t.Fatal("quoted UDP accepted")
	}
	for i := 0; i < len(pkt); i++ {
		parseReply4(pkt[:i], netip.AddrFrom4(router), id) // no panic on truncated packets
	}
}

func TestParseReply6(t *testing.T) {
	const id = 0x4321
	router, target := a("2001:db8::1"), a("2001:db8:1::5")
	probe := echoPacket6(id, probeSeq(2, 0))
	inner := make([]byte, 40)
	inner[0] = 0x60
	inner[6] = 58
	copy(inner[24:40], target.AsSlice())
	te := append(append([]byte{3, 0, 0, 0, 0, 0, 0, 0}, inner...), probe[:8]...)
	r, ok := parseReply6(te, router, id)
	if !ok || r.kind != kindTimeExceeded || r.target != target || seqTTL(r.seq) != 2 {
		t.Fatalf("time exceeded: %+v %v", r, ok)
	}
	du := append([]byte{1, 1}, te[2:]...)
	if r, ok := parseReply6(du, router, id); !ok || r.kind != kindUnreachable {
		t.Fatalf("unreachable: %+v %v", r, ok)
	}
	reply := append([]byte(nil), probe...)
	reply[0] = 129
	if r, ok := parseReply6(reply, target, id); !ok || r.kind != kindEchoReply || r.target != target {
		t.Fatalf("echo reply: %+v %v", r, ok)
	}
	if _, ok := parseReply6(te, router, id+1); ok {
		t.Fatal("other id accepted")
	}
	for i := 0; i < len(te); i++ {
		parseReply6(te[:i], router, id)
	}
}
