// Package ports holds the port lists the policies refer to and the parser of
// custom port specifications ("22,80,8000-8100").
package ports

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"redborder-scanner/internal/rules"
)

// Common is a curated, deduplicated list of TCP ports where services worth
// assessing usually listen: remote administration, web, mail, file sharing,
// databases, directory, virtualization, monitoring and industrial (OT) protocols.
var Common []int

// DiscoveryTCP are the ports used to tell whether a host is up when ICMP is
// filtered: a SYN-ACK or a RST from any of them proves the host exists.
var DiscoveryTCP []int

// UDP ports the engine has protocol probes for.
var UDP []int

func init() {
	if p, err := rules.TryDefault(); err == nil {
		Common = p.CommonPorts()
		DiscoveryTCP = p.DiscoveryTCPPorts()
		UDP = p.UDPPorts()
	}
}

func packOrDefault(p *rules.Pack) *rules.Pack {
	if p == nil {
		return rules.Default()
	}
	return p
}

func uniqSorted(in []int) []int {
	seen := map[int]bool{}
	out := make([]int, 0, len(in))
	for _, p := range in {
		if p > 0 && p < 65536 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

// CommonSorted returns the common list without duplicates.
func CommonSorted() []int { return uniqSorted(Common) }

// CommonFrom returns the sorted, deduplicated common TCP ports from p
// (falling back to rules.Default() when p is nil).
func CommonFrom(p *rules.Pack) []int {
	return uniqSorted(packOrDefault(p).Ports.Common)
}

// WellKnown returns 1-1024 plus the common list.
func WellKnown() []int {
	return wellKnownWith(Common)
}

// WellKnownFrom returns 1-1024 plus the common list from p
// (falling back to rules.Default() when p is nil).
func WellKnownFrom(p *rules.Pack) []int {
	return wellKnownWith(packOrDefault(p).Ports.Common)
}

func wellKnownWith(common []int) []int {
	out := make([]int, 0, 1024+len(common))
	for p := 1; p <= 1024; p++ {
		out = append(out, p)
	}
	return uniqSorted(append(out, common...))
}

// DiscoveryTCPFrom returns the TCP discovery ports from p
// (falling back to rules.Default() when p is nil).
func DiscoveryTCPFrom(p *rules.Pack) []int {
	return packOrDefault(p).DiscoveryTCPPorts()
}

// DiscoveryTCPLargeFrom returns the large-subnet TCP discovery ports from p
// (falling back to DiscoveryTCPFrom when not configured).
func DiscoveryTCPLargeFrom(p *rules.Pack) []int {
	return packOrDefault(p).DiscoveryTCPLargePorts()
}

// UDPFrom returns the UDP probe ports from p
// (falling back to rules.Default() when p is nil).
func UDPFrom(p *rules.Pack) []int {
	return packOrDefault(p).UDPPorts()
}

// All returns 1-65535.
func All() []int {
	out := make([]int, 65535)
	for i := range out {
		out[i] = i + 1
	}
	return out
}

// Parse parses "22,80,8000-8100". All Unicode whitespace is ignored.
func Parse(spec string) ([]int, error) {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, spec)
	var out []int
	for _, part := range strings.Split(cleaned, ",") {
		if part == "" {
			continue
		}
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			a, err1 := strconv.Atoi(lo)
			b, err2 := strconv.Atoi(hi)
			if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
			for p := a; p <= b; p++ {
				out = append(out, p)
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port %q", part)
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty port list")
	}
	return uniqSorted(out), nil
}
