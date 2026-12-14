package rules

import "sort"

// Pack is an immutable, validated collection of scanner rules.
type Pack struct {
	Ports        PortsConfig
	Checks       map[string]CheckDef
	BannerRules  []BannerRule
	OSHints      []string
	SNMPProducts []SNMPProductRule
	OS           OSRules
	Crypto       CryptoRules
	Probes       []ProbeRule
}

// Check returns the check definition for id.
func (p *Pack) Check(id string) (CheckDef, bool) {
	c, ok := p.Checks[id]
	return c, ok
}

// CheckList returns all checks in the pack sorted by ID.
func (p *Pack) CheckList() []CheckDef {
	out := make([]CheckDef, 0, len(p.Checks))
	for _, c := range p.Checks {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// CommonPorts returns a copy of the common TCP ports list.
func (p *Pack) CommonPorts() []int {
	return append([]int(nil), p.Ports.Common...)
}

// DiscoveryTCPPorts returns a copy of the TCP discovery ports list.
func (p *Pack) DiscoveryTCPPorts() []int {
	return append([]int(nil), p.Ports.DiscoveryTCP...)
}

// DiscoveryTCPLargePorts returns a copy of the large-subnet TCP discovery ports
// list, falling back to DiscoveryTCPPorts when not configured.
func (p *Pack) DiscoveryTCPLargePorts() []int {
	if len(p.Ports.DiscoveryTCPLarge) == 0 {
		return p.DiscoveryTCPPorts()
	}
	return append([]int(nil), p.Ports.DiscoveryTCPLarge...)
}

// UDPPorts returns a copy of the UDP probe ports list.
func (p *Pack) UDPPorts() []int {
	return append([]int(nil), p.Ports.UDP...)
}

// IsTLSPort reports whether port should be tried with TLS first.
func (p *Pack) IsTLSPort(port int) bool {
	return p.Ports.TLSPorts[port]
}

// IsHTTPPort reports whether port should be tried with plain HTTP first.
func (p *Pack) IsHTTPPort(port int) bool {
	return p.Ports.HTTPPorts[port]
}

// WellKnownName returns the fallback service name for port, or "".
func (p *Pack) WellKnownName(port int) string {
	return p.Ports.WellKnownNames[port]
}

// OTPortInfo returns the OT port descriptor if port is an industrial port.
func (p *Pack) OTPortInfo(port int) (OTPort, bool) {
	info, ok := p.Ports.OTPorts[port]
	return info, ok
}
