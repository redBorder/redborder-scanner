package fingerprint

import (
	"strings"

	"redborder-scanner/internal/report"
	"redborder-scanner/internal/rules"
)

// OSGuess is the operating system inferred for a host.
type OSGuess struct {
	Name       string
	Family     string // Windows, Linux, Unix, Network, Printer, OT, Embedded
	DeviceType string
	Confidence int
}

// GuessOS combines the strongest available evidence using rules.Default(): the
// NTLM version from SMB, the SNMP sysDescr, service banners, the open ports
// profile and the ICMP TTL, in that order.
func GuessOS(info *HostInfo, services []report.Service, ttl int) OSGuess {
	return GuessOSWithRules(rules.Default(), info, services, ttl)
}

// GuessOSWithRules combines OS evidence using the supplied rules pack (or
// rules.Default() when pack is nil).
func GuessOSWithRules(pack *rules.Pack, info *HostInfo, services []report.Service, ttl int) OSGuess {
	if pack == nil {
		pack = rules.Default()
	}
	if info == nil {
		info = &HostInfo{}
	}
	ports := map[int]bool{}
	for _, s := range services {
		if s.Protocol == "tcp" {
			ports[s.Port] = true
		}
	}
	if info.WindowsOS != "" {
		return OSGuess{Name: info.WindowsOS, Family: "Windows", DeviceType: windowsType(info.WindowsOS), Confidence: 95}
	}
	if d := info.SysDescr; d != "" {
		ld := strings.ToLower(d)
		for _, r := range pack.OS.SNMPSysDescr {
			if name, ok := matchSNMPSysDescr(d, ld, r); ok {
				return OSGuess{Name: name, Family: r.Family, DeviceType: r.DeviceType, Confidence: r.Confidence}
			}
		}
	}
	if len(info.Hints) > 0 {
		lowerHints := make([]string, len(info.Hints))
		for i, h := range info.Hints {
			lowerHints[i] = strings.ToLower(h)
		}
		joined := strings.Join(lowerHints, " ")
		for _, hr := range pack.OS.HintRules {
			if matchOSHintRule(lowerHints, joined, hr) {
				return OSGuess{Name: hr.Name, Family: hr.Family, DeviceType: hr.DeviceType, Confidence: hr.Confidence}
			}
		}
	}
	if strings.Contains(info.SSHBanner, "OpenSSH") && !strings.Contains(info.SSHBanner, "Windows") {
		return OSGuess{Name: "Linux/Unix", Family: "Linux", DeviceType: "server", Confidence: 50}
	}
	switch {
	case ports[135] && ports[445], ports[3389]:
		return OSGuess{Name: "Windows", Family: "Windows", DeviceType: "server", Confidence: 60}
	case ports[9100] && (ports[515] || ports[631]):
		return OSGuess{Name: "Network printer", Family: "Printer", DeviceType: "printer", Confidence: 55}
	}
	switch {
	case ttl > 0 && ttl <= 64:
		return OSGuess{Name: "Linux/Unix", Family: "Linux", Confidence: 35}
	case ttl > 64 && ttl <= 128:
		return OSGuess{Name: "Windows", Family: "Windows", Confidence: 35}
	case ttl > 128:
		return OSGuess{Name: "Network device", Family: "Network", DeviceType: "network", Confidence: 35}
	}
	return OSGuess{}
}

func matchSNMPSysDescr(d, ld string, r rules.SNMPSysDescrRule) (string, bool) {
	for _, sub := range r.Contains {
		if !strings.Contains(d, sub) {
			return "", false
		}
	}
	if len(r.ContainsAny) > 0 {
		found := false
		for _, sub := range r.ContainsAny {
			if strings.Contains(ld, strings.ToLower(sub)) {
				found = true
				break
			}
		}
		if !found {
			return "", false
		}
	}
	var loc []int
	if r.Compiled != nil {
		loc = r.Compiled.FindStringSubmatchIndex(d)
		if loc == nil {
			return "", false
		}
	}
	name := r.Name
	if strings.Contains(name, "{{raw}}") {
		name = strings.ReplaceAll(name, "{{raw}}", d)
	}
	if loc != nil && strings.Contains(name, "$") {
		name = string(r.Compiled.ExpandString(nil, name, d, loc))
	}
	return name, true
}

func matchOSHintRule(lowerHints []string, joined string, hr rules.OSHintRule) bool {
	for _, want := range hr.Hints {
		lw := strings.ToLower(want)
		if hr.Exact {
			if contains(lowerHints, lw) {
				return true
			}
		} else if strings.Contains(joined, lw) {
			return true
		}
	}
	return false
}

func windowsType(name string) string {
	if strings.Contains(name, "Server") && !strings.Contains(name, "/") {
		return "server"
	}
	if strings.HasPrefix(name, "Windows 10") || strings.HasPrefix(name, "Windows 11") || strings.HasPrefix(name, "Windows 7") || strings.HasPrefix(name, "Windows XP") {
		if !strings.Contains(name, "Server") {
			return "workstation"
		}
	}
	return "server"
}
