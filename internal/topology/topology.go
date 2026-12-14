// Package topology describes how the live hosts of a run are reached from
// the scanner, so that the webui can draw a layer 3 map: the interfaces and
// routes of the scanner, the subnets of the hosts and a traceroute (ICMP
// echo with a growing TTL) to one host of every remote subnet.
package topology

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
	"sort"

	"redborder-scanner/internal/report"
)

// Host is a live host of the run.
type Host struct {
	Addr netip.Addr
	// ICMP: it answered the ICMP echo of the discovery, so it should answer
	// the echo of the trace too (preferred as the trace target of its subnet).
	ICMP bool
}

// Options of Collect.
type Options struct {
	// Rate: trace probes per second (default DefaultRate). Routers answer a
	// few "time exceeded" per second to each source, so it is kept low.
	Rate int
}

// DefaultRate of the trace probes per second.
const DefaultRate = 100

// MaxTraced caps the subnets traced in one run (the rest only get the next
// hop of their route).
const MaxTraced = 1024

// Trace methods reported in report.Topology.
const (
	MethodICMP        = "icmp"
	MethodUnavailable = "unavailable"
	MethodNone        = "none" // no remote subnet to trace
)

// Subnet sources reported in report.Subnet.
const (
	SourceConnected = "connected"
	SourceGuessed   = "guessed"
)

// Variables for the tests.
var (
	localNetworkFn = LocalNetwork
	traceFn        = Trace
	hostnameFn     = os.Hostname
)

type group struct {
	prefix    netip.Prefix
	source    string
	iface     string
	hosts     []Host
	nextHop   netip.Addr
	target    netip.Addr
	connected bool
}

// Collect builds the topology of the live hosts. neighbours (IP to MAC, the
// kernel neighbour table) gives the MAC of the gateways.
func Collect(ctx context.Context, hosts []Host, neighbours map[netip.Addr]string, o Options) report.Topology {
	nw := localNetworkFn()
	hostname, _ := hostnameFn()
	topo := report.Topology{
		Scanner:     report.ScannerNetwork{Hostname: hostname, Interfaces: nw.reportInterfaces(), Routes: nw.reportRoutes(neighbours)},
		TraceMethod: MethodNone,
		Subnets:     []report.Subnet{},
	}

	groups := nw.group(hosts)
	var targets []netip.Addr
	firstHop := map[netip.Addr]netip.Addr{}
	for _, g := range groups {
		if g.connected || len(targets) >= MaxTraced {
			continue
		}
		targets = append(targets, g.target)
		if g.nextHop.IsValid() {
			firstHop[g.target] = g.nextHop
		}
	}

	var traces map[netip.Addr]*report.Trace
	if len(targets) > 0 && ctx.Err() == nil {
		rate := o.Rate
		if rate <= 0 {
			rate = DefaultRate
		}
		var err error
		traces, err = traceFn(ctx, targets, firstHop, TraceOptions{Rate: rate})
		switch {
		case errors.Is(err, ErrUnavailable):
			topo.TraceMethod = MethodUnavailable
		case err == nil:
			topo.TraceMethod = MethodICMP
		default:
			topo.TraceMethod = MethodUnavailable
		}
	}

	for _, g := range groups {
		s := report.Subnet{Prefix: g.prefix.String(), Source: g.source, Interface: g.iface, Hosts: make([]string, 0, len(g.hosts))}
		for _, h := range g.hosts {
			s.Hosts = append(s.Hosts, h.Addr.String())
		}
		if g.nextHop.IsValid() {
			s.NextHop = g.nextHop.String()
		}
		if tr := traces[g.target]; tr != nil && !g.connected {
			s.Trace = tr
			s.Gateway = lastRouter(tr)
		}
		topo.Subnets = append(topo.Subnets, s)
	}
	return topo
}

// lastRouter is the last router that answered before the target: the
// gateway of its subnet as seen from the scanner.
func lastRouter(tr *report.Trace) string {
	for i := len(tr.Hops) - 1; i >= 0; i-- {
		h := tr.Hops[i]
		if h.IP == "" || h.IP == tr.Target {
			continue
		}
		return h.IP
	}
	return ""
}

// group puts the hosts in their subnets: the network of a scanner interface
// when they are on it, a /24 (IPv4) or /64 (IPv6) otherwise.
func (nw Network) group(hosts []Host) []*group {
	connected := nw.connectedPrefixes()
	byPrefix := map[netip.Prefix]*group{}
	seen := map[netip.Addr]bool{}
	for _, h := range hosts {
		a := h.Addr.Unmap()
		if !a.IsValid() || a.IsLoopback() || a.IsUnspecified() || a.Zone() != "" || seen[a] {
			continue
		}
		seen[a] = true
		h.Addr = a
		var key netip.Prefix
		var iface string
		isConnected := false
		for _, c := range connected {
			if c.prefix.Contains(a) && (!isConnected || c.prefix.Bits() > key.Bits()) {
				key, iface, isConnected = c.prefix, c.iface, true
			}
		}
		if !isConnected {
			bits := 24
			if a.Is6() {
				bits = 64
			}
			key, _ = a.Prefix(bits)
		}
		g := byPrefix[key]
		if g == nil {
			g = &group{prefix: key, iface: iface, connected: isConnected, source: SourceGuessed}
			if isConnected {
				g.source = SourceConnected
			}
			byPrefix[key] = g
		}
		g.hosts = append(g.hosts, h)
	}

	out := make([]*group, 0, len(byPrefix))
	for _, g := range byPrefix {
		sort.Slice(g.hosts, func(i, j int) bool { return g.hosts[i].Addr.Less(g.hosts[j].Addr) })
		g.target = g.hosts[0].Addr
		for _, h := range g.hosts {
			if h.ICMP {
				g.target = h.Addr
				break
			}
		}
		if !g.connected {
			if r, ok := nw.lookup(g.target); ok {
				g.nextHop = r.Gateway
				if g.iface == "" {
					g.iface = r.Interface
				}
			}
		}
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].prefix, out[j].prefix
		if a.Addr() != b.Addr() {
			return a.Addr().Less(b.Addr())
		}
		return a.Bits() < b.Bits()
	})
	return out
}

type connectedPrefix struct {
	prefix netip.Prefix
	iface  string
}

// connectedPrefixes are the networks of the interfaces, without link-local
// and host (/32, /128) prefixes.
func (nw Network) connectedPrefixes() []connectedPrefix {
	var out []connectedPrefix
	for _, i := range nw.Interfaces {
		for _, p := range i.Prefixes {
			a := p.Addr()
			if a.IsLinkLocalUnicast() || a.IsLoopback() || p.Bits() >= a.BitLen() {
				continue
			}
			out = append(out, connectedPrefix{prefix: p.Masked(), iface: i.Name})
		}
	}
	return out
}

// lookup returns the route the kernel would pick for dst: the longest
// matching prefix, then the lowest metric.
func (nw Network) lookup(dst netip.Addr) (Route, bool) {
	var best Route
	found := false
	for _, r := range nw.Routes {
		if r.Dst.Addr().Is4() != dst.Is4() || !r.Dst.Contains(dst) {
			continue
		}
		if !found || r.Dst.Bits() > best.Dst.Bits() || (r.Dst.Bits() == best.Dst.Bits() && r.Metric < best.Metric) {
			best, found = r, true
		}
	}
	return best, found
}

func (nw Network) reportInterfaces() []report.NetInterface {
	out := make([]report.NetInterface, 0, len(nw.Interfaces))
	for _, i := range nw.Interfaces {
		ri := report.NetInterface{Name: i.Name, MAC: i.MAC, Addrs: make([]string, 0, len(i.Prefixes))}
		for _, p := range i.Prefixes {
			ri.Addrs = append(ri.Addrs, p.String())
		}
		out = append(out, ri)
	}
	return out
}

func (nw Network) reportRoutes(neighbours map[netip.Addr]string) []report.Route {
	out := make([]report.Route, 0, len(nw.Routes))
	for _, r := range nw.Routes {
		rr := report.Route{Dst: r.Dst.String(), Interface: r.Interface, Metric: r.Metric}
		if r.Gateway.IsValid() {
			rr.Gateway = r.Gateway.String()
			rr.GatewayMAC = neighbours[r.Gateway]
		}
		out = append(out, rr)
	}
	slices.SortStableFunc(out, func(a, b report.Route) int {
		pa, pb := netip.MustParsePrefix(a.Dst), netip.MustParsePrefix(b.Dst)
		if pa.Addr().Is4() != pb.Addr().Is4() {
			if pa.Addr().Is4() {
				return -1
			}
			return 1
		}
		if c := pa.Addr().Compare(pb.Addr()); c != 0 {
			return c
		}
		return pa.Bits() - pb.Bits()
	})
	return out
}
