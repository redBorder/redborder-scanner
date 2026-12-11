package job

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// TargetSpec is one parsed target entry: a prefix, a range, a single address
// or a hostname (resolved at expansion time).
type TargetSpec struct {
	Raw      string
	Prefix   netip.Prefix
	From, To netip.Addr
	Hostname string
}

var hostnameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9\-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9\-]{0,62}[A-Za-z0-9])?)*$`)

// ParseTargetList parses entries separated by commas, spaces or new lines.
// Accepted forms: 10.0.0.1, 10.0.0.0/24, 10.0.0.1-10.0.0.50, 10.0.0.1-50,
// 2001:db8::1, 2001:db8::/120 and host names.
func ParseTargetList(entries []string) ([]TargetSpec, error) {
	var specs []TargetSpec
	for _, entry := range entries {
		for _, raw := range strings.FieldsFunc(entry, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' || r == ';'
		}) {
			spec, err := parseTarget(raw)
			if err != nil {
				return nil, err
			}
			specs = append(specs, spec)
		}
	}
	return specs, nil
}

func parseTarget(raw string) (TargetSpec, error) {
	s := TargetSpec{Raw: raw}
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return s, fmt.Errorf("invalid network %q", raw)
		}
		p = p.Masked()
		if p.Addr().Is4() && p.Bits() < 16 {
			return s, fmt.Errorf("network %q is too large (minimum /16)", raw)
		}
		if p.Addr().Is6() && p.Bits() < 112 {
			return s, fmt.Errorf("IPv6 network %q is too large (minimum /112)", raw)
		}
		s.Prefix = p
		return s, nil
	}
	if i := strings.Index(raw, "-"); i > 0 && looksLikeIPRange(raw) {
		from, _ := netip.ParseAddr(raw[:i])
		from = from.Unmap()
		endRaw := raw[i+1:]
		var to netip.Addr
		if from.Is4() && !strings.ContainsAny(endRaw, ".:") {
			// short form 10.0.0.1-50
			b := from.As4()
			last, err := strconv.Atoi(endRaw)
			if err != nil || last < 0 || last > 255 {
				return s, fmt.Errorf("invalid range %q", raw)
			}
			b[3] = byte(last)
			to = netip.AddrFrom4(b)
		} else {
			var err error
			to, err = netip.ParseAddr(endRaw)
			if err != nil {
				return s, fmt.Errorf("invalid range %q", raw)
			}
			to = to.Unmap()
		}
		if from.BitLen() != to.BitLen() || to.Less(from) {
			return s, fmt.Errorf("invalid range %q", raw)
		}
		s.From, s.To = from, to
		return s, nil
	}
	if a, err := netip.ParseAddr(raw); err == nil {
		s.From, s.To = a.Unmap(), a.Unmap()
		return s, nil
	}
	if len(raw) <= 253 && hostnameRe.MatchString(raw) {
		s.Hostname = strings.ToLower(raw)
		return s, nil
	}
	return s, fmt.Errorf("invalid target %q", raw)
}

func looksLikeIPRange(raw string) bool {
	i := strings.Index(raw, "-")
	_, err := netip.ParseAddr(raw[:i])
	return err == nil
}

// AllowLoopback lets tests scan listeners on 127.0.0.1; jobs never set it.
var AllowLoopback = false

func unmapPrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
	}
	return p
}

// Expand turns targets minus exclusions into a sorted, de-duplicated list
// of addresses. Network and broadcast addresses of IPv4 prefixes shorter
// than /31 are skipped. Host names are resolved (all A/AAAA records);
// exclusion hostnames fail closed if they cannot be resolved.
// Loopback, unspecified, and multicast addresses are always dropped.
func Expand(ctx context.Context, targets, exclusions []TargetSpec) ([]netip.Addr, map[netip.Addr]string, error) {
	excluded := map[netip.Addr]bool{}
	var exPrefixes []netip.Prefix
	names := map[netip.Addr]string{}

	for _, e := range exclusions {
		switch {
		case e.Prefix.IsValid():
			exPrefixes = append(exPrefixes, unmapPrefix(e.Prefix))
		case e.Hostname != "":
			ips, err := resolve(ctx, e.Hostname)
			if err != nil {
				return nil, nil, fmt.Errorf("cannot resolve excluded host %q: %w", e.Hostname, err)
			}
			if len(ips) == 0 {
				return nil, nil, fmt.Errorf("cannot resolve excluded host %q: no addresses", e.Hostname)
			}
			for _, a := range ips {
				excluded[a.Unmap()] = true
			}
		default:
			if err := walkRange(e.From.Unmap(), e.To.Unmap(), func(a netip.Addr) { excluded[a.Unmap()] = true }); err != nil {
				return nil, nil, err
			}
		}
	}
	isExcluded := func(a netip.Addr) bool {
		a = a.Unmap()
		if excluded[a] {
			return true
		}
		var a16 netip.Addr
		if a.Is4() {
			a16 = netip.AddrFrom16(a.As16())
		}
		for _, p := range exPrefixes {
			if p.Contains(a) || (a16.IsValid() && p.Contains(a16)) {
				return true
			}
		}
		return false
	}

	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	add := func(a netip.Addr) (bool, error) {
		a = a.Unmap()
		// never the scanner itself through loopback: it would report the
		// services that only listen inside the box (127.0.0.0/8, ::1)
		if seen[a] || isExcluded(a) || (!AllowLoopback && a.IsLoopback()) || a.IsUnspecified() || a.IsMulticast() {
			return false, nil
		}
		if len(out) >= MaxTargetHosts {
			return false, fmt.Errorf("too many target hosts (maximum %d)", MaxTargetHosts)
		}
		seen[a] = true
		out = append(out, a)
		return true, nil
	}

	for _, t := range targets {
		switch {
		case t.Prefix.IsValid():
			p := unmapPrefix(t.Prefix)
			first := p.Addr()
			last := lastAddr(p)
			skipEdges := first.Is4() && p.Bits() < 31
			for a := first; ; a = a.Next() {
				if !skipEdges || (a != first && a != last) {
					if _, err := add(a); err != nil {
						return nil, nil, err
					}
				}
				if a == last {
					break
				}
			}
		case t.Hostname != "":
			ips, err := resolve(ctx, t.Hostname)
			if err != nil {
				if ctx.Err() != nil {
					return nil, nil, ctx.Err()
				}
				continue
			}
			for _, a := range ips {
				a = a.Unmap()
				added, err := add(a)
				if err != nil {
					return nil, nil, err
				}
				if added {
					if _, exists := names[a]; !exists {
						names[a] = t.Hostname
					}
				}
			}
		default:
			var addErr error
			if err := walkRange(t.From.Unmap(), t.To.Unmap(), func(a netip.Addr) {
				if addErr == nil {
					_, addErr = add(a)
				}
			}); err != nil {
				return nil, nil, err
			}
			if addErr != nil {
				return nil, nil, addErr
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out, names, nil
}

func walkRange(from, to netip.Addr, fn func(netip.Addr)) error {
	n := 0
	for a := from; ; a = a.Next() {
		n++
		if n > MaxTargetHosts {
			return fmt.Errorf("range %s-%s is too large (maximum %d hosts)", from, to, MaxTargetHosts)
		}
		fn(a)
		if a == to || !a.IsValid() {
			return nil
		}
	}
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	bits := p.Bits()
	for i := range b {
		for bit := 0; bit < 8; bit++ {
			if i*8+bit >= bits {
				b[i] |= 0x80 >> bit
			}
		}
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

var lookupNetIP = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

func resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := lookupNetIP(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.Unmap())
	}
	return out, nil
}
