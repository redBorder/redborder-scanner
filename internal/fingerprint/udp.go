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
	if info == nil {
		info = &HostInfo{}
	}
	pack := o.pack()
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
	add(5353, "mdns", dnsQuery(0, "_services._dns-sd._udp.local", 12, 0x8001, false))

	yamlProbes, yamlByKey := udpYAMLProbes(pack, want, o)
	probes = append(probes, yamlProbes...)

	var out []Result
	for _, r := range portscan.UDP(ctx, ip, probes, timeout, o.Dialer) {
		if pr, ok := yamlByKey[r.Name]; ok {
			matched, version := matchProbe(pr.Match, 0, r.Response)
			if !matched {
				continue
			}
			svcName := pr.Service.Name
			if svcName == "" {
				svcName = pack.WellKnownName(r.Port)
			}
			a := &analyzer{
				ctx: ctx, ip: ip, port: r.Port, o: o, info: info,
				res: Result{Service: report.Service{Port: r.Port, Protocol: "udp", Name: svcName}},
			}
			a.applyProbe(pr, version, r.Response)
			if pr.ID == "ssdp-udp-exposed" || r.Port == 1900 {
				srv := headerValue(string(r.Response), "SERVER")
				a.res.Service.Banner = printable(r.Response)
				if srv != "" {
					a.res.Service.Product = srv
					for i := range a.res.Findings {
						if a.res.Findings[i].CheckID == checks.SSDPExposed {
							a.res.Findings[i].Evidence = "SSDP answer: SERVER: " + srv
						}
					}
				}
			}
			out = append(out, a.res)
			continue
		}

		res := Result{Service: report.Service{Port: r.Port, Protocol: "udp", Name: r.Name}}
		a := &analyzer{ctx: ctx, ip: ip, port: r.Port, o: o, info: info, res: res}
		switch r.Port {
		case 53:
			if !a.dns(r.Response, timeout) {
				continue
			}
		case 123:
			if len(r.Response) < 48 || (r.Response[0]&0x07) != 4 {
				continue
			}
			a.res.Service.Product = "NTP"
			a.res.Service.Version = fmt.Sprintf("v%d", (r.Response[0]>>3)&0x07)
		case 5353:
			if !a.mdns(r.Response) {
				continue
			}
		default:
			continue
		}
		out = append(out, a.res)
	}

	// SNMP: one GET of sysDescr.0 per community (SNMPv2c with SNMPv1 fallback);
	// the first that answers wins.
	if want[161] {
		if res, ok := probeSNMP(ctx, ip, 161, timeout, o, info); ok {
			out = append(out, res)
		}
	}
	return out
}

func probeSNMP(ctx context.Context, ip netip.Addr, port int, timeout time.Duration, o Options, info *HostInfo) (Result, bool) {
	if info == nil {
		info = &HostInfo{}
	}
	communities := append([]string(nil), o.SNMPCommunities...)
	defaults := map[string]bool{"public": true, "private": true}
	if o.Active && !o.Safe {
		for _, c := range []string{"public", "private"} {
			if !contains(communities, c) {
				communities = append(communities, c)
			}
		}
	}
	for _, community := range communities {
		if ctx.Err() != nil {
			break
		}
		resp := portscan.Exchange(ctx, ip, port, snmpGetSysDescrVersion(community, 1), timeout, o.Dialer)
		descr, ok := parseSNMPString(resp)
		if !ok && ctx.Err() == nil {
			resp = portscan.Exchange(ctx, ip, port, snmpGetSysDescrVersion(community, 0), timeout, o.Dialer)
			descr, ok = parseSNMPString(resp)
		}
		if !ok {
			continue
		}
		a := &analyzer{ctx: ctx, ip: ip, port: port, o: o, info: info,
			res: Result{Service: report.Service{Port: port, Protocol: "udp", Name: "snmp", Product: "SNMP agent", Banner: descr}}}
		info.SysDescr = descr
		a.snmpProducts(descr)
		if defaults[community] {
			a.finding(checks.SNMPDefaultCommunity, "The agent answered sysDescr.0 to the community '"+community+"'.")
		}
		return a.res, true
	}
	return Result{}, false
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
// DNS & mDNS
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

// parseDNSName decodes a DNS wire-format domain name starting at off,
// following RFC 1035 compression pointers with a loop guard. Returns the
// decoded name, the offset immediately after the name in the wire stream, and
// whether decoding succeeded.
func parseDNSName(msg []byte, off int) (string, int, bool) {
	if off < 0 || off >= len(msg) {
		return "", 0, false
	}
	var labels []string
	cur := off
	origEnd := -1
	jumps := 0
	for {
		if cur >= len(msg) {
			return "", 0, false
		}
		l := int(msg[cur])
		if l == 0 {
			if origEnd < 0 {
				origEnd = cur + 1
			}
			break
		}
		if l&0xc0 == 0xc0 {
			if cur+1 >= len(msg) {
				return "", 0, false
			}
			ptr := int(l&0x3f)<<8 | int(msg[cur+1])
			if ptr >= len(msg) {
				return "", 0, false
			}
			if origEnd < 0 {
				origEnd = cur + 2
			}
			cur = ptr
			jumps++
			if jumps > 16 {
				return "", 0, false
			}
			continue
		}
		if l&0xc0 != 0 {
			return "", 0, false
		}
		cur++
		if cur+l > len(msg) {
			return "", 0, false
		}
		labels = append(labels, string(msg[cur:cur+l]))
		cur += l
	}
	return strings.Join(labels, "."), origEnd, true
}

// parseDNSTXT extracts the first TXT record's concatenated character-strings
// from the answer section of a DNS message.
func parseDNSTXT(msg []byte) string {
	if len(msg) < 12 {
		return ""
	}
	qdcount := int(binary.BigEndian.Uint16(msg[4:6]))
	ancount := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	for i := 0; i < qdcount; i++ {
		_, next, ok := parseDNSName(msg, off)
		if !ok || next+4 > len(msg) {
			return ""
		}
		off = next + 4
	}
	for i := 0; i < ancount; i++ {
		_, next, ok := parseDNSName(msg, off)
		if !ok || next+10 > len(msg) {
			break
		}
		rtype := binary.BigEndian.Uint16(msg[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdataStart := next + 10
		if rdataStart+rdlen > len(msg) {
			break
		}
		if rtype == 16 { // TXT
			rdata := msg[rdataStart : rdataStart+rdlen]
			var chunks []byte
			for p := 0; p < len(rdata); {
				sl := int(rdata[p])
				p++
				if p+sl > len(rdata) {
					break
				}
				chunks = append(chunks, rdata[p:p+sl]...)
				p += sl
			}
			if len(chunks) > 0 {
				return printable(chunks)
			}
		}
		off = rdataStart + rdlen
	}
	return ""
}

// parseMDNSPTRs extracts unique PTR target names from a DNS/mDNS response's
// answer section.
func parseMDNSPTRs(msg []byte) []string {
	if len(msg) < 12 {
		return nil
	}
	qdcount := int(binary.BigEndian.Uint16(msg[4:6]))
	ancount := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	for i := 0; i < qdcount; i++ {
		_, next, ok := parseDNSName(msg, off)
		if !ok || next+4 > len(msg) {
			return nil
		}
		off = next + 4
	}
	var names []string
	for i := 0; i < ancount; i++ {
		_, next, ok := parseDNSName(msg, off)
		if !ok || next+10 > len(msg) {
			break
		}
		rtype := binary.BigEndian.Uint16(msg[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdataStart := next + 10
		if rdataStart+rdlen > len(msg) {
			break
		}
		if rtype == 12 { // PTR
			if name, _, ok := parseDNSName(msg, rdataStart); ok && name != "" {
				names = append(names, printable([]byte(name)))
			}
		}
		off = rdataStart + rdlen
	}
	return uniq(names)
}

var (
	bindVersionRe    = regexp.MustCompile(`(?i)\b(?:bind\s*)?([0-9]+\.[0-9]+\.[0-9]+)`)
	dnsmasqVersionRe = regexp.MustCompile(`dnsmasq-([0-9.]+)`)
)

func (a *analyzer) dns(resp []byte, timeout time.Duration) bool {
	if len(resp) < 12 || binary.BigEndian.Uint16(resp[0:2]) != 0x7262 || resp[2]&0x80 == 0 {
		return false
	}
	a.res.Service.Product = "DNS server"
	if binary.BigEndian.Uint16(resp[6:8]) > 0 {
		if txt := parseDNSTXT(resp); txt != "" {
			a.res.Service.Banner = "version.bind: " + txt
			lower := strings.ToLower(txt)
			switch {
			case strings.Contains(lower, "dnsmasq"):
				a.res.Service.Product = "dnsmasq"
				if m := dnsmasqVersionRe.FindStringSubmatch(lower); m != nil {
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
	}
	if !a.o.Active || a.o.Safe {
		return true
	}
	// Open resolver: ask for a public name with recursion desired.
	q := dnsQuery(0x7263, "www.example.com", 1, 1, true)
	r := portscan.Exchange(a.ctx, a.ip, a.port, q, timeout, a.o.Dialer)
	if len(r) >= 12 &&
		binary.BigEndian.Uint16(r[0:2]) == 0x7263 &&
		r[2]&0x80 != 0 &&
		r[3]&0x80 != 0 &&
		r[3]&0x0f == 0 &&
		binary.BigEndian.Uint16(r[6:8]) > 0 {
		a.finding(checks.DNSOpenResolver, "A recursive query for www.example.com was answered.")
	}
	return true
}

func (a *analyzer) mdns(resp []byte) bool {
	if len(resp) < 12 || resp[2]&0x80 == 0 || binary.BigEndian.Uint16(resp[6:8]) == 0 {
		return false
	}
	a.res.Service.Name = "mdns"
	a.res.Service.Product = "mDNS"
	if names := parseMDNSPTRs(resp); len(names) > 0 {
		a.res.Service.Banner = strings.Join(names, ", ")
	}
	return true
}

// ---------------------------------------------------------------------
// SNMP v2c / v1 GET sysDescr.0 (hand-made BER)
// ---------------------------------------------------------------------

func ber(tag byte, content []byte) []byte {
	l := len(content)
	if l < 128 {
		return append([]byte{tag, byte(l)}, content...)
	}
	return append([]byte{tag, 0x82, byte(l >> 8), byte(l)}, content...)
}

func snmpGetSysDescr(community string) []byte {
	return snmpGetSysDescrVersion(community, 1)
}

// snmpGetSysDescrVersion builds an SNMP GET sysDescr.0 packet with version
// 0 (SNMPv1) or 1 (SNMPv2c).
func snmpGetSysDescrVersion(community string, version byte) []byte {
	oid := []byte{0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00}
	varbind := ber(0x30, append(oid, 0x05, 0x00))
	pdu := ber(0xa0, append([]byte{0x02, 0x04, 0x72, 0x62, 0x73, 0x63, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00}, ber(0x30, varbind)...))
	msg := append([]byte{0x02, 0x01, version}, ber(0x04, []byte(community))...)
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
		if n == 0 || n > 4 || p+n > len(b) {
			return "", false
		}
		l = 0
		for k := 0; k < n; k++ {
			l = l<<8 | int(b[p+k])
		}
		p += n
	}
	if l < 0 || l > len(b)-p {
		return "", false
	}
	return printable(b[p : p+l]), true
}

func (a *analyzer) snmpProducts(descr string) {
	for _, rule := range a.pack().SNMPProducts {
		if rule.Compiled == nil {
			continue
		}
		if m := rule.Compiled.FindStringSubmatch(descr); m != nil {
			ver := ""
			if len(m) > 1 {
				ver = strings.ToLower(m[1])
			}
			part := rule.Part
			if part == "" {
				part = "o"
			}
			a.res.Service.CPE = appendCPE(a.res.Service.CPE, report.CPE{
				Part: part, Vendor: rule.Vendor, Product: rule.CPEProduct, Version: ver,
			})
			break
		}
	}
}
