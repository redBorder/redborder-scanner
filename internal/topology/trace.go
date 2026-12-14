package topology

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"net/netip"
	"time"

	"redborder-scanner/internal/netutil"
	"redborder-scanner/internal/report"
)

// ErrUnavailable is returned by Trace when raw ICMP sockets cannot be opened
// (no CAP_NET_RAW).
var ErrUnavailable = errors.New("traceroute unavailable: no raw ICMP socket (CAP_NET_RAW)")

// TraceOptions tune Trace (zero values take the defaults).
type TraceOptions struct {
	Rate       int           // probes per second (default DefaultRate)
	MaxTTL     int           // default 30
	GapLimit   int           // consecutive silent hops before giving up on a target (default 5)
	Attempts   int           // probes per hop (default 3)
	HopTimeout time.Duration // wait for the answers of one attempt (default 1s)
}

func (o TraceOptions) withDefaults() TraceOptions {
	if o.Rate <= 0 {
		o.Rate = DefaultRate
	}
	if o.MaxTTL <= 0 || o.MaxTTL > 64 {
		o.MaxTTL = 30
	}
	if o.GapLimit <= 0 {
		o.GapLimit = 5
	}
	if o.Attempts <= 0 {
		o.Attempts = 3
	}
	if o.HopTimeout <= 0 {
		o.HopTimeout = time.Second
	}
	return o
}

// tracePayload marks the echo requests of the traces.
const tracePayload = "rbtrace1"

type replyKind int

const (
	kindTimeExceeded replyKind = iota
	kindEchoReply
	kindUnreachable
)

// probeReply is an ICMP answer to one of the probes.
type probeReply struct {
	kind   replyKind
	from   netip.Addr // who answered: a router or the target
	target netip.Addr // the destination of the probe
	seq    uint16
	at     time.Time
}

// probeSeq: the TTL in the low byte (the answers quote it back), the
// attempt in the high byte.
func probeSeq(ttl, attempt int) uint16 { return uint16(attempt&0xff)<<8 | uint16(ttl&0xff) }

func seqTTL(seq uint16) int { return int(seq & 0xff) }

type traceState struct {
	tr     *report.Trace
	sent   map[uint16]time.Time
	silent int
	done   bool
}

// traceRounds runs the traces TTL by TTL: every round probes the next TTL
// of the targets still running (up to Attempts times for the silent ones),
// so that each router gets few probes at once (routers rate limit their
// "time exceeded" answers). A target stops when it answers, when a router
// answers unreachable or after GapLimit silent hops. firstHop gives the
// first hop of a target from the routing table, so TTL 1 (the gateway of
// the scanner, the busiest router) is not probed.
func traceRounds(ctx context.Context, targets []netip.Addr, firstHop map[netip.Addr]netip.Addr, o TraceOptions,
	send func(dst netip.Addr, ttl int, seq uint16) error, replies <-chan probeReply) map[netip.Addr]*report.Trace {
	o = o.withDefaults()
	st := make(map[netip.Addr]*traceState, len(targets))
	order := make([]netip.Addr, 0, len(targets))
	for _, t := range targets {
		if _, dup := st[t]; dup {
			continue
		}
		s := &traceState{tr: &report.Trace{Target: t.String(), Hops: []report.Hop{}}, sent: map[uint16]time.Time{}}
		if gw, ok := firstHop[t]; ok && gw.IsValid() && gw != t {
			s.tr.Hops = append(s.tr.Hops, report.Hop{TTL: 1, IP: gw.String(), FromRoute: true})
		}
		st[t] = s
		order = append(order, t)
	}
	result := func() map[netip.Addr]*report.Trace {
		out := make(map[netip.Addr]*report.Trace, len(st))
		for t, s := range st {
			if !s.tr.Reached {
				// trailing silent hops say nothing
				n := len(s.tr.Hops)
				for n > 0 && s.tr.Hops[n-1].IP == "" {
					n--
				}
				s.tr.Hops = s.tr.Hops[:n]
			}
			out[t] = s.tr
		}
		return out
	}

	lim := netutil.NewLimiter(o.Rate)
	for ttl := 1; ttl <= o.MaxTTL; ttl++ {
		var active []netip.Addr
		running := false
		for _, t := range order {
			s := st[t]
			if s.done {
				continue
			}
			running = true
			if len(s.tr.Hops) == ttl-1 {
				active = append(active, t)
			}
		}
		if !running {
			break
		}
		if len(active) == 0 {
			continue
		}
		answered := map[netip.Addr]bool{}
		for attempt := 0; attempt < o.Attempts; attempt++ {
			var pending []netip.Addr
			for _, t := range active {
				if !answered[t] && !st[t].done {
					pending = append(pending, t)
				}
			}
			if len(pending) == 0 {
				break
			}
			seq := probeSeq(ttl, attempt)
			for _, t := range pending {
				if lim.Wait(ctx) != nil {
					return result()
				}
				st[t].sent[seq] = time.Now()
				_ = send(t, ttl, seq) // a send error (no route) is a silent hop
			}
			if !waitAnswers(ctx, pending, st, answered, ttl, o.HopTimeout, replies) {
				return result()
			}
		}
		for _, t := range active {
			s := st[t]
			if s.done && len(s.tr.Hops) <= ttl {
				continue
			}
			if answered[t] {
				s.silent = 0
				continue
			}
			s.tr.Hops = append(s.tr.Hops, report.Hop{TTL: ttl})
			s.silent++
			if s.silent >= o.GapLimit {
				s.done = true
			}
		}
	}
	return result()
}

// waitAnswers handles the answers until every pending target answered or
// timeout. It returns false when ctx ended or replies was closed.
func waitAnswers(ctx context.Context, pending []netip.Addr, st map[netip.Addr]*traceState, answered map[netip.Addr]bool,
	ttl int, timeout time.Duration, replies <-chan probeReply) bool {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		all := true
		for _, t := range pending {
			if !answered[t] && !st[t].done {
				all = false
				break
			}
		}
		if all {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return true
		case r, ok := <-replies:
			if !ok {
				return false
			}
			handleReply(r, st, answered, ttl)
		}
	}
}

func handleReply(r probeReply, st map[netip.Addr]*traceState, answered map[netip.Addr]bool, ttl int) {
	s, ok := st[r.target]
	if !ok {
		return
	}
	rttl := seqTTL(r.seq)
	if rttl < 1 || rttl > ttl {
		return
	}
	kind := r.kind
	if kind == kindUnreachable && r.from == r.target {
		// the host itself rejects the echo (a host firewall): it was reached
		kind = kindEchoReply
	}
	hop := report.Hop{TTL: rttl, IP: r.from.String(), Unreachable: kind == kindUnreachable}
	if sent, ok := s.sent[r.seq]; ok && !r.at.IsZero() {
		hop.RTTMs = math.Round(float64(r.at.Sub(sent).Microseconds())/10) / 100
	}
	switch {
	case rttl == ttl:
		if s.done || answered[r.target] || len(s.tr.Hops) != ttl-1 {
			return
		}
		s.tr.Hops = append(s.tr.Hops, hop)
		answered[r.target] = true
	default:
		// a late answer to an earlier TTL fills its silent hop
		i := rttl - 1
		if i >= len(s.tr.Hops) || s.tr.Hops[i].IP != "" {
			return
		}
		s.tr.Hops[i] = hop
	}
	if kind == kindEchoReply || kind == kindUnreachable {
		s.tr.Reached = kind == kindEchoReply
		s.done = true
		s.tr.Hops = s.tr.Hops[:rttl]
	}
}

// echoPacket4 builds an ICMPv4 echo request.
func echoPacket4(id, seq uint16) []byte {
	b := make([]byte, 8+len(tracePayload))
	b[0] = 8
	binary.BigEndian.PutUint16(b[4:], id)
	binary.BigEndian.PutUint16(b[6:], seq)
	copy(b[8:], tracePayload)
	binary.BigEndian.PutUint16(b[2:], icmpChecksum(b))
	return b
}

// echoPacket6 builds an ICMPv6 echo request (the kernel fills the checksum
// of raw ICMPv6 sockets).
func echoPacket6(id, seq uint16) []byte {
	b := make([]byte, 8+len(tracePayload))
	b[0] = 128
	binary.BigEndian.PutUint16(b[4:], id)
	binary.BigEndian.PutUint16(b[6:], seq)
	copy(b[8:], tracePayload)
	return b
}

func icmpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// parseReply4 parses what a raw ICMPv4 socket reads (IPv4 header included):
// an echo reply to one of our probes, or a time exceeded / destination
// unreachable quoting one of them.
func parseReply4(pkt []byte, from netip.Addr, id uint16) (probeReply, bool) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return probeReply{}, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return probeReply{}, false
	}
	icmp := pkt[ihl:]
	switch {
	case icmp[0] == 0 && icmp[1] == 0:
		if len(icmp) < 8+len(tracePayload) || binary.BigEndian.Uint16(icmp[4:6]) != id ||
			string(icmp[8:8+len(tracePayload)]) != tracePayload {
			return probeReply{}, false
		}
		return probeReply{kind: kindEchoReply, from: from, target: from, seq: binary.BigEndian.Uint16(icmp[6:8])}, true
	case (icmp[0] == 11 && icmp[1] == 0) || icmp[0] == 3:
		inner := icmp[8:]
		if len(inner) < 20 || inner[0]>>4 != 4 || inner[9] != 1 {
			return probeReply{}, false
		}
		innerIHL := int(inner[0]&0x0f) * 4
		if innerIHL < 20 || len(inner) < innerIHL+8 {
			return probeReply{}, false
		}
		echo := inner[innerIHL:]
		if echo[0] != 8 || binary.BigEndian.Uint16(echo[4:6]) != id {
			return probeReply{}, false
		}
		kind := kindTimeExceeded
		if icmp[0] == 3 {
			kind = kindUnreachable
		}
		return probeReply{kind: kind, from: from, target: netip.AddrFrom4([4]byte(inner[16:20])),
			seq: binary.BigEndian.Uint16(echo[6:8])}, true
	}
	return probeReply{}, false
}

// parseReply6 parses what a raw ICMPv6 socket reads (no IPv6 header).
func parseReply6(pkt []byte, from netip.Addr, id uint16) (probeReply, bool) {
	if len(pkt) < 8 {
		return probeReply{}, false
	}
	switch {
	case pkt[0] == 129 && pkt[1] == 0:
		if len(pkt) < 8+len(tracePayload) || binary.BigEndian.Uint16(pkt[4:6]) != id ||
			string(pkt[8:8+len(tracePayload)]) != tracePayload {
			return probeReply{}, false
		}
		return probeReply{kind: kindEchoReply, from: from, target: from, seq: binary.BigEndian.Uint16(pkt[6:8])}, true
	case (pkt[0] == 3 && pkt[1] == 0) || pkt[0] == 1:
		if len(pkt) < 8+40+8 {
			return probeReply{}, false
		}
		inner := pkt[8:48]
		if inner[0]>>4 != 6 || inner[6] != 58 {
			return probeReply{}, false
		}
		echo := pkt[48:56]
		if echo[0] != 128 || binary.BigEndian.Uint16(echo[4:6]) != id {
			return probeReply{}, false
		}
		kind := kindTimeExceeded
		if pkt[0] == 1 {
			kind = kindUnreachable
		}
		return probeReply{kind: kind, from: from, target: netip.AddrFrom16([16]byte(inner[24:40])),
			seq: binary.BigEndian.Uint16(echo[6:8])}, true
	}
	return probeReply{}, false
}
