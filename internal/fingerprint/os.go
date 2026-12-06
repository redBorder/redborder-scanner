package fingerprint

import (
	"regexp"
	"strings"

	"redborder-scanner/internal/report"
)

// OSGuess is the operating system inferred for a host.
type OSGuess struct {
	Name       string
	Family     string // Windows, Linux, Unix, Network, Printer, OT, Embedded
	DeviceType string
	Confidence int
}

var (
	linuxKernelRe = regexp.MustCompile(`Linux \S+ ([0-9]+\.[0-9]+[\w.\-]*)`)
	winSNMPRe     = regexp.MustCompile(`Software: Windows Version ([0-9.]+) \(Build ([0-9]+)`)
)

// GuessOS combines the strongest available evidence: the NTLM version from
// SMB, the SNMP sysDescr, service banners, the open ports profile and the
// ICMP TTL, in that order.
func GuessOS(info *HostInfo, services []report.Service, ttl int) OSGuess {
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
		switch {
		case strings.Contains(d, "Cisco IOS"), strings.Contains(d, "Cisco Adaptive Security"), strings.Contains(d, "NX-OS"):
			name := "Cisco IOS"
			if m := iosVersionRe.FindStringSubmatch(d); m != nil {
				name += " " + m[1]
			}
			if strings.Contains(d, "Adaptive Security") {
				name = "Cisco ASA"
			}
			if strings.Contains(d, "NX-OS") {
				name = "Cisco NX-OS"
			}
			return OSGuess{Name: name, Family: "Network", DeviceType: "network", Confidence: 90}
		case strings.Contains(ld, "routeros"):
			return OSGuess{Name: "MikroTik RouterOS", Family: "Network", DeviceType: "network", Confidence: 90}
		case strings.Contains(ld, "fortigate"), strings.Contains(ld, "fortios"):
			return OSGuess{Name: "Fortinet FortiOS", Family: "Network", DeviceType: "firewall", Confidence: 90}
		case strings.Contains(ld, "junos"):
			return OSGuess{Name: "Juniper Junos", Family: "Network", DeviceType: "network", Confidence: 90}
		case strings.Contains(ld, "jetdirect"), strings.Contains(ld, "printer"):
			return OSGuess{Name: d, Family: "Printer", DeviceType: "printer", Confidence: 85}
		case winSNMPRe.MatchString(d):
			m := winSNMPRe.FindStringSubmatch(d)
			return OSGuess{Name: "Windows " + m[1] + " (build " + m[2] + ")", Family: "Windows", DeviceType: "server", Confidence: 85}
		case linuxKernelRe.MatchString(d):
			return OSGuess{Name: "Linux " + linuxKernelRe.FindStringSubmatch(d)[1], Family: "Linux", DeviceType: "server", Confidence: 85}
		}
	}
	hints := strings.Join(info.Hints, " ")
	switch {
	case contains(info.Hints, "ot"):
		return OSGuess{Name: "Industrial controller", Family: "OT", DeviceType: "ot", Confidence: 60}
	case strings.Contains(hints, "ubuntu"):
		return OSGuess{Name: "Ubuntu Linux", Family: "Linux", DeviceType: "server", Confidence: 75}
	case strings.Contains(hints, "debian"), strings.Contains(hints, "raspbian"):
		return OSGuess{Name: "Debian Linux", Family: "Linux", DeviceType: "server", Confidence: 75}
	case strings.Contains(hints, "centos"), strings.Contains(hints, "red hat"), strings.Contains(hints, "rocky"), strings.Contains(hints, "almalinux"), strings.Contains(hints, "fedora"):
		return OSGuess{Name: "Red Hat family Linux", Family: "Linux", DeviceType: "server", Confidence: 70}
	case strings.Contains(hints, "freebsd"):
		return OSGuess{Name: "FreeBSD", Family: "Unix", DeviceType: "server", Confidence: 70}
	case strings.Contains(hints, "mikrotik"):
		return OSGuess{Name: "MikroTik RouterOS", Family: "Network", DeviceType: "network", Confidence: 70}
	case strings.Contains(hints, "synology"), strings.Contains(hints, "qnap"):
		return OSGuess{Name: "NAS (Linux)", Family: "Linux", DeviceType: "storage", Confidence: 65}
	case strings.Contains(hints, "windows"):
		return OSGuess{Name: "Windows", Family: "Windows", DeviceType: "server", Confidence: 70}
	}
	if strings.Contains(info.SSHBanner, "OpenSSH") && !strings.Contains(info.SSHBanner, "Windows") {
		g := OSGuess{Name: "Linux/Unix", Family: "Linux", DeviceType: "server", Confidence: 50}
		return g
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
