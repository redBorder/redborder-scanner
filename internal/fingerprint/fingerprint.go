// Package fingerprint identifies the service behind an open port (product,
// version, CPE, TLS details) and runs the checks that only need that
// conversation (weak TLS/SSH, unauthenticated services, cleartext logins).
package fingerprint

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
	"unicode"

	"redborder-scanner/internal/checks"
	"redborder-scanner/internal/netutil"
	"redborder-scanner/internal/report"
	"redborder-scanner/internal/rules"
)

// Options for one host.
type Options struct {
	Dialer          *netutil.Dialer
	ReadTimeout     time.Duration
	Active          bool // run active checks (anonymous logins, default communities...)
	Safe            bool // fragile networks: no protocol payloads on OT ports, no intrusive checks
	SNMPCommunities []string
	Rules           *rules.Pack // optional custom rules pack; nil uses rules.Default()
	Hostname        string      // target hostname when known (used for TLS SNI and HTTP Host)
}

func (o Options) pack() *rules.Pack {
	if o.Rules != nil {
		return o.Rules
	}
	return rules.Default()
}

// HostInfo gathers the OS hints the probes find (SMB, SNMP, banners).
type HostInfo struct {
	NetBIOSName string
	DNSName     string
	Domain      string
	WindowsOS   string // from the NTLM challenge
	SysDescr    string // SNMP sysDescr.0
	SSHBanner   string
	HTTPServers []string
	Hints       []string
}

// Result of analysing one port.
type Result struct {
	Service  report.Service
	Findings []report.Finding
}

type analyzer struct {
	ctx  context.Context
	ip   netip.Addr
	port int
	o    Options
	info *HostInfo
	res  Result
}

func (a *analyzer) pack() *rules.Pack {
	return a.o.pack()
}

func (a *analyzer) finding(id, evidence string) {
	c, ok := checks.Lookup(a.pack(), id)
	if !ok {
		return
	}
	if c.Intrusive && (a.o.Safe || !a.o.Active) {
		return
	}
	a.res.Findings = append(a.res.Findings, checks.NewFrom(a.pack(), id, a.port, a.res.Service.Protocol, evidence))
}

func (a *analyzer) dial() (net.Conn, error) { return a.o.Dialer.Dial(a.ctx, a.ip, a.port) }

// TCP analyses an open TCP port.
func TCP(ctx context.Context, ip netip.Addr, port int, o Options, info *HostInfo) Result {
	if info == nil {
		info = &HostInfo{}
	}
	a := &analyzer{ctx: ctx, ip: ip, port: port, o: o, info: info}
	pack := a.pack()
	a.res.Service = report.Service{Port: port, Protocol: "tcp", Name: pack.WellKnownName(port)}

	if ot, ok := pack.OTPortInfo(port); ok {
		a.res.Service.Name = pack.WellKnownName(port)
		if ot.VerifyNonOT {
			if a.tryHTTP() {
				return a.res
			}
			if a.tryTLS() && (a.res.Service.Name == "https" || a.res.Service.Extra["http_status"] != "") {
				return a.res
			}
			a.finding(checks.OTProtocolExposed, fmt.Sprintf("Port %d/tcp is open (%s).", port, ot.Name))
			return a.res
		}
		a.finding(checks.OTProtocolExposed, fmt.Sprintf("Port %d/tcp is open (%s).", port, ot.Name))
		if ot.AllowTLS {
			a.tryTLS()
		}
		if !o.Safe && port == 502 {
			a.modbusDeviceID()
		}
		return a.res
	}
	switch port {
	case 512, 513, 514:
		if a.rservice() {
			return a.res
		}
		// not an r-service: 514/tcp is usually syslog over TCP (RFC 6587)
		a.res.Service.Name = ""
		if port == 514 {
			a.res.Service.Name = "syslog"
		}
	case 445, 139:
		a.smb()
		return a.res
	case 3389:
		a.rdp()
		return a.res
	case 6379:
		if a.redis() {
			return a.res
		}
	case 5432:
		if a.postgresql() {
			return a.res
		}
	case 27017:
		if a.mongodb() {
			return a.res
		}
	}

	if a.runTCPProbes() {
		return a.res
	}

	if pack.IsTLSPort(port) {
		if a.tryTLS() {
			return a.res
		}
		if a.serverFirst() {
			return a.res
		}
		a.tryHTTP()
		return a.res
	}
	if pack.IsHTTPPort(port) {
		if a.tryHTTP() {
			return a.res
		}
		if a.serverFirst() {
			return a.res
		}
		a.tryTLS()
		return a.res
	}
	if a.serverFirst() {
		return a.res
	}
	if a.tryHTTP() {
		return a.res
	}
	a.tryTLS()
	return a.res
}

// serverFirst handles protocols where the server talks first.
func (a *analyzer) serverFirst() bool {
	c, err := a.dial()
	if err != nil {
		return false
	}
	defer c.Close()
	wait := 2500 * time.Millisecond
	if a.o.ReadTimeout < wait {
		wait = a.o.ReadTimeout
	}
	_ = c.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 2048)
	n, _ := c.Read(buf)
	if n == 0 {
		return false
	}
	data := buf[:n]
	_ = c.SetDeadline(time.Now().Add(a.o.ReadTimeout))

	switch {
	case bytes.HasPrefix(data, []byte("SSH-")) || bytes.Contains(data, []byte("\nSSH-")):
		a.ssh(c, data)
	case bytes.HasPrefix(data, []byte("RFB ")):
		a.vnc(c, data)
	case data[0] == 0xff && n > 1 && data[1] >= 0xfb: // telnet IAC negotiation
		a.res.Service.Name = "telnet"
		a.res.Service.Banner = printable(data)
		a.finding(checks.TelnetEnabled, "Telnet option negotiation received on the port.")
	case isMySQLHandshake(data):
		a.mysql(data)
	case bytes.HasPrefix(data, []byte("220")):
		a.banner220(c, data)
	case bytes.HasPrefix(data, []byte("+OK")):
		a.res.Service.Name = "pop3"
		a.setBanner(data)
		a.starttlsPOP3(c)
	case bytes.HasPrefix(data, []byte("* OK")):
		a.res.Service.Name = "imap"
		a.setBanner(data)
		a.starttlsIMAP(c)
	default:
		a.setBanner(data)
		if a.port == 23 {
			a.res.Service.Name = "telnet"
			a.finding(checks.TelnetEnabled, "Port 23/tcp answered with a banner.")
		}
	}
	return true
}

func (a *analyzer) setBanner(data []byte) {
	b := printable(data)
	a.res.Service.Banner = b
	prods, vers, cpes, svc := matchProducts(a.pack(), b)
	if svc != "" {
		a.res.Service.Name = svc
	}
	if len(prods) > 0 && a.res.Service.Product == "" {
		a.res.Service.Product, a.res.Service.Version = prods[0], vers[0]
	}
	a.res.Service.CPE = appendCPE(a.res.Service.CPE, cpes...)
	lower := strings.ToLower(b)
	for _, hint := range a.pack().OSHints {
		if strings.Contains(lower, strings.ToLower(hint)) {
			a.info.Hints = append(a.info.Hints, hint)
		}
	}
}

// banner220 is FTP or SMTP.
func (a *analyzer) banner220(c net.Conn, data []byte) {
	// Drain any remaining lines of a multiline 220- greeting before sending commands.
	greeting := append([]byte(nil), data...)
	if !ftpReplyComplete(greeting) {
		buf := make([]byte, 4096)
		for !ftpReplyComplete(greeting) && len(greeting) < 16384 {
			n, err := c.Read(buf)
			if n > 0 {
				greeting = append(greeting, buf[:n]...)
			}
			if err != nil {
				break
			}
		}
	}
	a.setBanner(greeting)
	b := strings.ToLower(string(greeting))
	if a.res.Service.Name == "smtp" || strings.Contains(b, "smtp") || strings.Contains(b, "mail") || a.port == 25 || a.port == 587 {
		a.res.Service.Name = "smtp"
		a.starttlsSMTP(c)
		return
	}
	a.res.Service.Name = "ftp"
	feat := ftpCmd(c, "FEAT")
	upperFeat := strings.ToUpper(feat)
	if feat != "" && !strings.Contains(upperFeat, "AUTH TLS") && !strings.Contains(upperFeat, "AUTH SSL") {
		a.finding(checks.FTPCleartext, "The FEAT reply does not list AUTH TLS.")
	}
	ranAnon := false
	if a.o.Active && !a.o.Safe {
		ranAnon = true
		if r := ftpCmd(c, "USER anonymous"); strings.HasPrefix(r, "331") || strings.HasPrefix(r, "230") {
			if strings.HasPrefix(r, "230") || strings.HasPrefix(ftpCmd(c, "PASS scanner@redborder.local"), "230") {
				a.finding(checks.FTPAnonymous, "Logged in as 'anonymous'.")
			}
		}
	}
	upgraded := false
	if strings.Contains(upperFeat, "AUTH TLS") {
		upgraded = a.starttlsFTP(c, ranAnon)
	}
	if ranAnon && !upgraded {
		_ = ftpCmd(c, "QUIT")
	}
}

func ftpCmd(c net.Conn, cmd string) string {
	if _, err := c.Write([]byte(cmd + "\r\n")); err != nil {
		return ""
	}
	buf := make([]byte, 4096)
	var out []byte
	for {
		n, err := c.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil || ftpReplyComplete(out) || len(out) > 16384 {
			break
		}
	}
	return string(out)
}

// ftpReplyComplete reports whether b ends with a final "ddd ..." reply line.
func ftpReplyComplete(b []byte) bool {
	trimmed := strings.TrimRight(string(b), "\r\n")
	if trimmed == "" {
		return false
	}
	lines := strings.Split(trimmed, "\n")
	last := strings.TrimRight(lines[len(lines)-1], "\r")
	return len(last) >= 4 && last[3] == ' ' &&
		unicode.IsDigit(rune(last[0])) && unicode.IsDigit(rune(last[1])) && unicode.IsDigit(rune(last[2]))
}

func isMySQLHandshake(b []byte) bool {
	if len(b) < 6 {
		return false
	}
	plen := int(b[0]) | int(b[1])<<8 | int(b[2])<<16
	return plen+4 <= len(b)+64 && (b[4] == 0x0a || b[4] == 0xff) && b[3] == 0
}

func (a *analyzer) mysql(b []byte) {
	a.res.Service.Name = "mysql"
	if b[4] == 0xff { // error packet: host not allowed
		a.res.Service.Product = "MySQL"
		if len(b) > 7 {
			a.res.Service.Banner = printable(b[7:])
		}
		return
	}
	end := bytes.IndexByte(b[5:], 0)
	if end < 0 {
		return
	}
	ver := string(b[5 : 5+end])
	a.res.Service.Banner = ver
	a.res.Service.Version = ver
	if strings.Contains(strings.ToLower(ver), "mariadb") {
		a.res.Service.Product = "MariaDB"
		v := strings.TrimPrefix(ver, "5.5.5-")
		v = strings.SplitN(v, "-", 2)[0]
		a.res.Service.Version = v
		a.res.Service.CPE = appendCPE(a.res.Service.CPE, makeCPE("a", "mariadb", "mariadb", v))
		return
	}
	a.res.Service.Product = "MySQL"
	v := strings.SplitN(ver, "-", 2)[0]
	a.res.Service.Version = v
	a.res.Service.CPE = appendCPE(a.res.Service.CPE, makeCPE("a", "oracle", "mysql", v))
}

func (a *analyzer) vnc(c net.Conn, data []byte) {
	a.res.Service.Name = "vnc"
	a.res.Service.Banner = printable(data)
	ver := strings.TrimSpace(string(data))
	if _, err := c.Write([]byte(ver + "\n")); err != nil {
		return
	}
	buf := make([]byte, 64)
	n, _ := c.Read(buf)
	if n == 0 {
		return
	}
	if strings.HasSuffix(ver, "003.003") {
		if n >= 4 && buf[3] == 1 {
			a.finding(checks.VNCNoAuth, "The server selected security type 1 (None).")
		}
		return
	}
	count := int(buf[0])
	for i := 1; i <= count && i < n; i++ {
		if buf[i] == 1 {
			a.finding(checks.VNCNoAuth, "The server offers security type 1 (None).")
			return
		}
	}
}

func (a *analyzer) redis() bool {
	c, err := a.dial()
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(a.o.ReadTimeout))

	pr, hasProbe := findProbe(a.pack(), "redis-noauth")
	payload := []byte("INFO server\r\n")
	if hasProbe && len(pr.SendBytes) > 0 {
		payload = pr.SendBytes
	}
	if _, err := c.Write(payload); err != nil {
		return false
	}
	buf := make([]byte, 8192)
	n, _ := c.Read(buf)
	if n == 0 {
		return false
	}
	data := buf[:n]
	resp := string(data)
	switch {
	case strings.HasPrefix(resp, "-NOAUTH"), strings.Contains(resp, "Authentication required"):
		a.res.Service.Name, a.res.Service.Product = "redis", "Redis"
		return true
	case strings.HasPrefix(resp, "-DENIED"):
		a.res.Service.Name, a.res.Service.Product = "redis", "Redis (protected mode)"
		return true
	}
	if hasProbe && !probeSkip(pr, a.o) {
		if ok, version := matchProbe(pr.Match, 0, data); ok {
			a.applyProbe(pr, version, data)
			return true
		}
	}
	return false
}

// rservice confirms rexec (512), rlogin (513) or rsh (514) with the client
// half of their handshake for a user that does not exist, so nothing is ever
// executed: the server always answers with a status byte, 0 (continue) or 1
// followed by an error such as "Permission denied". Services that only share
// the port (syslog over TCP on 514) never answer.
func (a *analyzer) rservice() bool {
	var probe string
	const user = "rbscan-nonexistent"
	switch a.port {
	case 512: // rexec: stderr port, user, password, command
		probe = "0\x00" + user + "\x00x\x00true\x00"
	case 513: // rlogin: empty, client user, server user, terminal
		probe = "\x00" + user + "\x00" + user + "\x00dumb/9600\x00"
	default: // rsh: stderr port, client user, server user, command
		probe = "0\x00" + user + "\x00" + user + "\x00true\x00"
	}
	c, err := a.dial()
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(a.o.ReadTimeout))
	if _, err := c.Write([]byte(probe)); err != nil {
		return false
	}
	buf := make([]byte, 256)
	n, _ := c.Read(buf)
	if n == 0 || buf[0] > 1 {
		return false
	}
	msg := strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 32 || r > 126 {
			return -1
		}
		return r
	}, string(buf[1:n])))
	evidence := fmt.Sprintf("Port %d/tcp answered the %s handshake", a.port, a.pack().WellKnownName(a.port))
	if msg != "" {
		evidence += fmt.Sprintf(" (%q)", msg)
	}
	a.finding(checks.RemoteShell, evidence+".")
	return true
}

func (a *analyzer) rdp() {
	c, err := a.dial()
	if err != nil {
		return
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(a.o.ReadTimeout))
	// X.224 Connection Request with RDP_NEG_REQ (TLS | CredSSP)
	req := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0, 0, 0, 0, 0, 0x01, 0x00, 0x08, 0x00, 0x03, 0, 0, 0}
	if _, err := c.Write(req); err != nil {
		return
	}
	buf := make([]byte, 64)
	n, _ := c.Read(buf)
	if n < 11 || buf[0] != 0x03 || buf[5] != 0xd0 {
		return
	}
	a.res.Service.Name, a.res.Service.Product = "ms-wbt-server", "Microsoft Terminal Services"
	a.info.Hints = append(a.info.Hints, "windows")
	ev := "The host answered an RDP connection request."
	if n >= 19 && buf[11] == 0x02 {
		switch buf[15] {
		case 0:
			ev += " Selected protocol: standard RDP security (no NLA)."
		case 1:
			ev += " Selected protocol: TLS."
		case 2, 8:
			ev += " Selected protocol: CredSSP (NLA)."
		}
	}
	a.finding(checks.RDPExposed, ev)
}

func (a *analyzer) modbusDeviceID() {
	c, err := a.dial()
	if err != nil {
		return
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(a.o.ReadTimeout))
	// MBAP: transaction 1, protocol 0, length 5, unit 0; FC 0x2B MEI 0x0E read basic device id
	req := []byte{0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x2b, 0x0e, 0x01, 0x00}
	if _, err := c.Write(req); err != nil {
		return
	}
	buf := make([]byte, 512)
	n, _ := c.Read(buf)
	if n < 15 || buf[7] != 0x2b {
		return
	}
	objs := int(buf[13])
	pos := 14
	var vals []string
	for i := 0; i < objs && pos+2 <= n; i++ {
		l := int(buf[pos+1])
		if pos+2+l > n {
			break
		}
		vals = append(vals, printable(buf[pos+2:pos+2+l]))
		pos += 2 + l
	}
	if len(vals) > 0 {
		a.res.Service.Product = strings.Join(vals, " ")
		if len(vals) > 2 {
			a.res.Service.Version = vals[2]
		}
		a.info.Hints = append(a.info.Hints, "ot")
	}
}

// ---------------------------------------------------------------------

func appendCPE(list []report.CPE, add ...report.CPE) []report.CPE {
	for _, c := range add {
		dup := false
		for _, e := range list {
			if e == c {
				dup = true
				break
			}
		}
		if !dup {
			list = append(list, c)
		}
	}
	return list
}

// printable keeps the readable part of a banner (max 512 chars).
func printable(b []byte) string {
	var sb strings.Builder
	for _, r := range string(b) {
		if r == '\n' || r == '\r' || r == '\t' || (unicode.IsPrint(r) && r != unicode.ReplacementChar) {
			sb.WriteRune(r)
		}
		if sb.Len() >= 512 {
			break
		}
	}
	return strings.TrimSpace(sb.String())
}
