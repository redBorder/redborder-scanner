package fingerprint

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"redborder-scanner/internal/checks"
	"redborder-scanner/internal/portscan"
	"redborder-scanner/internal/report"
)

// UDP probes the UDP services the engine knows and analyses the answers.
func UDP(ctx context.Context, ip netip.Addr, ports []int, o Options, info *HostInfo) []Result {
	want := map[int]bool{}
	for _, p := range ports {
		want[p] = true
	}
	timeout := o.ReadTimeout
	if timeout > 3*time.Second {
		timeout = 3 * time.Second
	}
	var probes []portscan.UDPProbe
	add := func(port int, name string, payload []byte) {
		if want[port] {
			probes = append(probes, portscan.UDPProbe{Port: port, Name: name, Payload: func() []byte { return payload }})
		}
	}
	add(53, "domain", dnsQuery(0x7262, "version.bind", 16, 3, false))
	add(123, "ntp", append([]byte{0x1b}, make([]byte, 47)...))
	add(1900, "ssdp", []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"))
	add(11211, "memcached", append([]byte{0, 1, 0, 0, 0, 1, 0, 0}, []byte("version\r\n")...))
	if !o.Safe {
		add(47808, "bacnet", []byte{0x81, 0x0a, 0x00, 0x0c, 0x01, 0x20, 0xff, 0xff, 0x00, 0xff, 0x10, 0x08})
	}

	var out []Result
	for _, r := range portscan.UDP(ctx, ip, probes, timeout, o.Dialer) {
		res := Result{Service: report.Service{Port: r.Port, Protocol: "udp", Name: r.Name}}
		a := &analyzer{ctx: ctx, ip: ip, port: r.Port, o: o, info: info, res: res}
		switch r.Port {
		case 53:
			a.dns(r.Response, timeout)
		case 123:
			a.res.Service.Product = "NTP"
			if len(r.Response) > 0 {
				a.res.Service.Version = fmt.Sprintf("v%d", (r.Response[0]>>3)&0x07)
			}
		case 1900:
			srv := headerValue(string(r.Response), "SERVER")
			a.res.Service.Banner = printable(r.Response)
			a.res.Service.Product = srv
			a.finding(checks.SSDPExposed, "SSDP answer: SERVER: "+srv)
		case 11211:
			a.res.Service.Product = "memcached"
			a.finding(checks.MemcachedUDP, "The memcached UDP listener answered the 'version' command.")
		case 47808:
			a.res.Service.Product = "BACnet/IP"
			a.info.Hints = append(a.info.Hints, "ot")
			a.finding(checks.OTProtocolExposed, "A BACnet Who-Is request got an I-Am answer.")
		}
		out = append(out, a.res)
	}

	// SNMP: one GET of sysDescr.0 per community; the first that answers wins.
	if want[161] {
		communities := o.SNMPCommunities
		defaults := map[string]bool{"public": true, "private": true}
		if o.Active && !o.Safe {
			for c := range defaults {
				if !contains(communities, c) {
					communities = append(communities, c)
				}
			}
		}
		for _, community := range communities {
			resp := portscan.Exchange(ctx, ip, 161, snmpGetSysDescr(community), timeout, o.Dialer)
			descr, ok := parseSNMPString(resp)
			if !ok {
				continue
			}
			a := &analyzer{ctx: ctx, ip: ip, port: 161, o: o, info: info,
				res: Result{Service: report.Service{Port: 161, Protocol: "udp", Name: "snmp", Product: "SNMP agent", Banner: descr}}}
			info.SysDescr = descr
			a.snmpProducts(descr)
			if defaults[community] {
				a.finding(checks.SNMPDefaultCommunity, "The agent answered sysDescr.0 to the community '"+community+"'.")
			}
			out = append(out, a.res)
			break
		}
	}
	return out
}

func contains(list []string, s string) bool {
	for _, e := range list {
		if e == s {
			return true
		}
	}
	return false
}

func headerValue(text, name string) string {
	for _, line := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// ---------------------------------------------------------------------
// DNS
// ---------------------------------------------------------------------

func dnsQuery(id uint16, name string, qtype, qclass uint16, recursion bool) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:], id)
	if recursion {
		b[2] = 0x01
	}
	binary.BigEndian.PutUint16(b[4:], 1)
	for _, label := range strings.Split(name, ".") {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0, byte(qtype>>8), byte(qtype), byte(qclass>>8), byte(qclass))
	return b
}

var bindVersionRe = regexp.MustCompile(`(?i)\b(?:bind\s*)?([0-9]+\.[0-9]+\.[0-9]+)`)

func (a *analyzer) dns(resp []byte, timeout time.Duration) {
	a.res.Service.Product = "DNS server"
	if len(resp) > 12 && binary.BigEndian.Uint16(resp[6:]) > 0 {
		// the TXT answer is the tail of the message
		txt := printable(resp[len(resp)-minInt(len(resp)-12, 64):])
		a.res.Service.Banner = "version.bind: " + txt
		lower := strings.ToLower(txt)
		switch {
		case strings.Contains(lower, "dnsmasq"):
			a.res.Service.Product = "dnsmasq"
			if m := regexp.MustCompile(`dnsmasq-([0-9.]+)`).FindStringSubmatch(lower); m != nil {
				a.res.Service.Version = m[1]
				a.res.Service.CPE = appendCPE(a.res.Service.CPE, makeCPE("a", "thekelleys", "dnsmasq", m[1]))
			}
		case strings.Contains(lower, "unbound"):
			a.res.Service.Product = "Unbound"
		case strings.Contains(lower, "microsoft"):
			a.res.Service.Product = "Microsoft DNS"
		default:
			if m := bindVersionRe.FindStringSubmatch(txt); m != nil {
				a.res.Service.Product, a.res.Service.Version = "ISC BIND", m[1]
				a.res.Service.CPE = appendCPE(a.res.Service.CPE, makeCPE("a", "isc", "bind", m[1]))
			}
		}
	}
	if !a.o.Active || a.o.Safe {
		return
	}
	// Open resolver: ask for a public name with recursion desired.
	q := dnsQuery(0x7263, "www.example.com", 1, 1, true)
	r := portscan.Exchange(a.ctx, a.ip, 53, q, timeout, a.o.Dialer)
	if len(r) > 12 && r[3]&0x80 != 0 && r[3]&0x0f == 0 && binary.BigEndian.Uint16(r[6:]) > 0 {
		a.finding(checks.DNSOpenResolver, "A recursive query for www.example.com was answered.")
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ---------------------------------------------------------------------
// SNMP v2c GET sysDescr.0 (hand-made BER)
// ---------------------------------------------------------------------

func ber(tag byte, content []byte) []byte {
	l := len(content)
	if l < 128 {
		return append([]byte{tag, byte(l)}, content...)
	}
	return append([]byte{tag, 0x82, byte(l >> 8), byte(l)}, content...)
}

func snmpGetSysDescr(community string) []byte {
	oid := []byte{0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00}
	varbind := ber(0x30, append(oid, 0x05, 0x00))
	pdu := ber(0xa0, append([]byte{0x02, 0x04, 0x72, 0x62, 0x73, 0x63, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00}, ber(0x30, varbind)...))
	msg := append([]byte{0x02, 0x01, 0x01}, ber(0x04, []byte(community))...)
	return ber(0x30, append(msg, pdu...))
}

// parseSNMPString returns the first OCTET STRING value after the sysDescr
// OID in a GetResponse.
func parseSNMPString(b []byte) (string, bool) {
	if len(b) == 0 {
		return "", false
	}
	oid := []byte{0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00}
	i := strings.Index(string(b), string(oid))
	if i < 0 || i+len(oid)+2 > len(b) {
		return "", false
	}
	p := i + len(oid)
	if b[p] != 0x04 {
		return "", false
	}
	l := int(b[p+1])
	p += 2
	if l&0x80 != 0 {
		n := l & 0x7f
		if p+n > len(b) {
			return "", false
		}
		l = 0
		for k := 0; k < n; k++ {
			l = l<<8 | int(b[p+k])
		}
		p += n
	}
	if p+l > len(b) {
		return "", false
	}
	return printable(b[p : p+l]), true
}

var (
	iosVersionRe = regexp.MustCompile(`Cisco IOS.*Version ([0-9][\w.()]*)`)
	nxosRe       = regexp.MustCompile(`NX-OS.*Version ([0-9][\w.()]*)`)
)

func (a *analyzer) snmpProducts(descr string) {
	switch {
	case iosVersionRe.MatchString(descr):
		v := strings.ToLower(iosVersionRe.FindStringSubmatch(descr)[1])
		a.res.Service.CPE = appendCPE(a.res.Service.CPE, report.CPE{Part: "o", Vendor: "cisco", Product: "ios", Version: v})
	case nxosRe.MatchString(descr):
		v := strings.ToLower(nxosRe.FindStringSubmatch(descr)[1])
		a.res.Service.CPE = appendCPE(a.res.Service.CPE, report.CPE{Part: "o", Vendor: "cisco", Product: "nx-os", Version: v})
	}
}
