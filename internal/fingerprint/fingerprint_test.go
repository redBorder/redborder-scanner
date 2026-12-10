package fingerprint

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"redborder-scanner/internal/checks"
	"redborder-scanner/internal/netutil"
	"redborder-scanner/internal/report"
	"redborder-scanner/internal/rules"
)

func opts() Options {
	return Options{Dialer: &netutil.Dialer{Limiter: netutil.NewLimiter(0), Timeout: time.Second}, ReadTimeout: 2 * time.Second, Active: true}
}

func hostPort(t *testing.T, addr string) (netip.Addr, int) {
	t.Helper()
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return ap.Addr(), int(ap.Port())
}

// serve runs handler for every connection on a local listener.
func serve(t *testing.T, handler func(net.Conn)) (netip.Addr, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				handler(c)
			}()
		}
	}()
	return hostPort(t, ln.Addr().String())
}

func hasFinding(fs []report.Finding, id string) bool {
	for _, f := range fs {
		if f.CheckID == id {
			return true
		}
	}
	return false
}

func TestHTTPServerBannerAndCPE(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/7.4.33")
		_, _ = w.Write([]byte(`<html><title>Login</title><form><input type="password" name="p"></form></html>`))
	}))
	defer srv.Close()
	ip, port := hostPort(t, strings.TrimPrefix(srv.URL, "http://"))
	res := TCP(context.Background(), ip, port, opts(), &HostInfo{})
	s := res.Service
	if s.Name != "http" || s.Product != "Apache httpd" || s.Version != "2.4.6" {
		t.Fatalf("service: %+v", s)
	}
	if s.Extra["http_title"] != "Login" {
		t.Fatalf("title: %v", s.Extra)
	}
	want := map[string]string{"http_server": "2.4.6", "openssl": "1.0.2k", "php": "7.4.33"}
	got := map[string]string{}
	for _, c := range s.CPE {
		got[c.Product] = c.Version
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("cpe %s = %q, want %q (%v)", k, got[k], v, s.CPE)
		}
	}
	if !hasFinding(res.Findings, checks.HTTPCleartextLogin) || !hasFinding(res.Findings, checks.HTTPVersionDisclosure) {
		t.Fatalf("findings: %+v", res.Findings)
	}
}

func TestTLSSelfSignedCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.20.1")
	}))
	defer srv.Close()
	ip, port := hostPort(t, strings.TrimPrefix(srv.URL, "https://"))
	res := TCP(context.Background(), ip, port, opts(), &HostInfo{})
	s := res.Service
	if s.TLS == nil || s.Name != "https" || s.Product != "nginx" {
		t.Fatalf("service: %+v tls=%+v", s, s.TLS)
	}
	if len(s.CPE) == 0 || s.CPE[0].Vendor != "f5" || s.CPE[0].Version != "1.20.1" {
		t.Fatalf("cpe: %+v", s.CPE)
	}
	// httptest certificates are signed by a test CA, not self-signed, and use
	// a modern TLS stack: none of the protocol checks must fire.
	for _, id := range []string{checks.TLS10Enabled, checks.TLS11Enabled, checks.TLSRC4} {
		if hasFinding(res.Findings, id) {
			t.Errorf("unexpected %s", id)
		}
	}
}

func TestSSHWeakAlgorithms(t *testing.T) {
	ip, port := serve(t, func(c net.Conn) {
		_, _ = c.Write([]byte("SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7\r\n"))
		r := bufio.NewReader(c)
		_, _ = r.ReadString('\n')
		payload := []byte{20}
		payload = append(payload, make([]byte, 16)...)
		for _, l := range []string{
			"curve25519-sha256,diffie-hellman-group1-sha1", "ssh-rsa",
			"aes128-ctr,aes128-cbc", "aes128-ctr,aes128-cbc",
			"hmac-sha2-256,hmac-md5", "hmac-sha2-256,hmac-md5",
			"none", "none", "", "",
		} {
			n := make([]byte, 4)
			binary.BigEndian.PutUint32(n, uint32(len(l)))
			payload = append(append(payload, n...), l...)
		}
		payload = append(payload, 0, 0, 0, 0, 0)
		pad := 8 - (len(payload)+5)%8
		if pad < 4 {
			pad += 8
		}
		pkt := make([]byte, 5)
		binary.BigEndian.PutUint32(pkt, uint32(len(payload)+pad+1))
		pkt[4] = byte(pad)
		pkt = append(append(pkt, payload...), make([]byte, pad)...)
		_, _ = c.Write(pkt)
		time.Sleep(100 * time.Millisecond)
	})
	info := &HostInfo{}
	res := TCP(context.Background(), ip, port, opts(), info)
	if res.Service.Name != "ssh" || res.Service.Product != "OpenSSH" || res.Service.Version != "7.4p1" {
		t.Fatalf("service %+v", res.Service)
	}
	if c := res.Service.CPE[0]; c.Vendor != "openbsd" || c.Version != "7.4" || c.Update != "p1" {
		t.Fatalf("cpe %+v", c)
	}
	for _, id := range []string{checks.SSHWeakKex, checks.SSHCBCCiphers, checks.SSHWeakMAC} {
		if !hasFinding(res.Findings, id) {
			t.Errorf("missing %s: %+v", id, res.Findings)
		}
	}
	if g := GuessOS(info, nil, 0); g.Name != "Debian Linux" {
		t.Errorf("os guess %+v", g)
	}
}

func TestRedisWithoutAuth(t *testing.T) {
	ip, port := serve(t, func(c net.Conn) {
		r := bufio.NewReader(c)
		_, _ = r.ReadString('\n')
		body := "# Server\r\nredis_version:6.0.9\r\nos:Linux 5.4.0 x86_64\r\n"
		_, _ = c.Write([]byte("$" + strconv.Itoa(len(body)) + "\r\n" + body + "\r\n"))
	})
	a := &analyzer{ctx: context.Background(), ip: ip, port: port, o: opts(), info: &HostInfo{}}
	a.res.Service = report.Service{Port: port, Protocol: "tcp"}
	if !a.redis() {
		t.Fatal("redis not recognised")
	}
	if a.res.Service.Version != "6.0.9" || !hasFinding(a.res.Findings, checks.RedisNoAuth) {
		t.Fatalf("%+v", a.res)
	}
}

func TestFTPAnonymousAndCleartext(t *testing.T) {
	ip, port := serve(t, func(c net.Conn) {
		_, _ = c.Write([]byte("220 (vsFTPd 3.0.2)\r\n"))
		r := bufio.NewReader(c)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "FEAT"):
				_, _ = c.Write([]byte("211-Features:\r\n EPRT\r\n PASV\r\n211 End\r\n"))
			case strings.HasPrefix(line, "USER"):
				_, _ = c.Write([]byte("331 Please specify the password.\r\n"))
			case strings.HasPrefix(line, "PASS"):
				_, _ = c.Write([]byte("230 Login successful.\r\n"))
			case strings.HasPrefix(line, "QUIT"):
				_, _ = c.Write([]byte("221 Goodbye.\r\n"))
				return
			}
		}
	})
	res := TCP(context.Background(), ip, port, opts(), &HostInfo{})
	if res.Service.Name != "ftp" || res.Service.Product != "vsftpd" {
		t.Fatalf("%+v", res.Service)
	}
	if !hasFinding(res.Findings, checks.FTPAnonymous) || !hasFinding(res.Findings, checks.FTPCleartext) {
		t.Fatalf("%+v", res.Findings)
	}
	// Safe mode never tries to log in.
	o := opts()
	o.Safe = true
	res = TCP(context.Background(), ip, port, o, &HostInfo{})
	if hasFinding(res.Findings, checks.FTPAnonymous) {
		t.Fatal("anonymous login attempted in safe mode")
	}
}

func TestSNMPEncodingRoundTrip(t *testing.T) {
	req := snmpGetSysDescr("public")
	if req[0] != 0x30 || !strings.Contains(string(req), "public") {
		t.Fatalf("bad request % x", req)
	}
	// Build a fake GetResponse carrying a sysDescr.
	descr := "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE4, RELEASE SOFTWARE"
	oid := []byte{0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00}
	vb := ber(0x30, append(oid, ber(0x04, []byte(descr))...))
	resp := ber(0x30, append([]byte{0x02, 0x01, 0x01}, ber(0xa2, ber(0x30, vb))...))
	got, ok := parseSNMPString(resp)
	if !ok || got != descr {
		t.Fatalf("got %q", got)
	}
	g := GuessOS(&HostInfo{SysDescr: descr}, nil, 0)
	if g.Family != "Network" || !strings.Contains(g.Name, "15.0(2)SE4") {
		t.Fatalf("%+v", g)
	}
}

func TestWindowsNames(t *testing.T) {
	if n := windowsName(10, 0, 20348); !strings.Contains(n, "Server 2022") {
		t.Fatal(n)
	}
	if n := windowsName(6, 1, 7601); !strings.Contains(n, "Windows 7") {
		t.Fatal(n)
	}
}

func TestRServiceHandshake(t *testing.T) {
	// rsh daemon refusing the (non-privileged) client
	ip, port := serve(t, func(c net.Conn) {
		buf := make([]byte, 128)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte("\x01rcmd: Permission denied.\n"))
	})
	a := &analyzer{ctx: context.Background(), ip: ip, port: port, o: opts(), info: &HostInfo{}}
	a.res.Service = report.Service{Port: port, Protocol: "tcp"}
	if !a.rservice() || !hasFinding(a.res.Findings, checks.RemoteShell) {
		t.Fatalf("rsh not recognised: %+v", a.res)
	}

	// syslog over TCP: reads and never answers
	ip, port = serve(t, func(c net.Conn) {
		buf := make([]byte, 128)
		_, _ = c.Read(buf)
		time.Sleep(time.Second)
	})
	o := opts()
	o.ReadTimeout = 300 * time.Millisecond
	a = &analyzer{ctx: context.Background(), ip: ip, port: port, o: o, info: &HostInfo{}}
	a.res.Service = report.Service{Port: port, Protocol: "tcp"}
	if a.rservice() || len(a.res.Findings) != 0 {
		t.Fatalf("syslog reported as an r-service: %+v", a.res)
	}
}

// ---------------------------------------------------------------------
// Regression tests for ISS-01, ISS-02, ISS-03, ISS-04, ISS-05, ISS-13, ISS-14
// ---------------------------------------------------------------------

func TestSNMPCommunitiesNoRace(t *testing.T) {
	shared := make([]string, 2, 8)
	shared[0] = "comm1"
	shared[1] = "comm2"
	o := opts()
	o.ReadTimeout = 20 * time.Millisecond
	o.Dialer = &netutil.Dialer{Limiter: netutil.NewLimiter(0), Timeout: 20 * time.Millisecond}
	o.SNMPCommunities = shared

	ip := netip.MustParseAddr("127.0.0.1")
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			UDP(ctx, ip, []int{161}, o, &HostInfo{})
		}()
	}
	wg.Wait()
}

func TestMySQLSixByteErrorNoPanic(t *testing.T) {
	// 6-byte MySQL error packet: payload len = 2, seq = 0, header = 0xff, errcode = 0x01
	pkt := []byte{0x02, 0x00, 0x00, 0x00, 0xff, 0x01}
	ip, port := serve(t, func(c net.Conn) {
		_, _ = c.Write(pkt)
	})
	res := TCP(context.Background(), ip, port, opts(), &HostInfo{})
	if res.Service.Name != "mysql" || res.Service.Product != "MySQL" {
		t.Fatalf("unexpected service: %+v", res.Service)
	}
}

func TestParseSNMPStringBEROverflow(t *testing.T) {
	oid := []byte{0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00}
	cases := []struct {
		name string
		tail []byte
	}{
		// 8-byte length with MSB set -> overflows int to negative!
		{"overflow-8bytes", []byte{0x04, 0x88, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
		// Indefinite length 0x80 -> n == 0, invalid in DER/SNMP
		{"indefinite-0x80", []byte{0x04, 0x80, 'a', 'b', 'c'}},
		// Truncated length bytes
		{"truncated-len", []byte{0x04, 0x82, 0x01}},
		// Length exceeds remaining buffer
		{"length-exceeds-buf", []byte{0x04, 0x82, 0x01, 0x00, 'a'}},
		// 4-byte length with high bit set (huge positive on 64-bit, negative on 32-bit)
		{"huge-4bytes", []byte{0x04, 0x84, 0x80, 0x00, 0x00, 0x01, 'x'}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pkt := append(append([]byte(nil), oid...), tc.tail...)
			if s, ok := parseSNMPString(pkt); ok {
				t.Fatalf("expected ok=false for %s, got ok=true (%q)", tc.name, s)
			}
		})
	}
}

func writeSMBFrame(c net.Conn, payload []byte) {
	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame, uint32(len(payload)))
	copy(frame[4:], payload)
	_, _ = c.Write(frame)
}

func TestSMBv1OnlyDetected(t *testing.T) {
	// Server closes connection on SMB2 negotiate, accepts SMBv1 NT LM 0.12.
	ip, port := serve(t, func(c net.Conn) {
		hdr := make([]byte, 4)
		if _, err := c.Read(hdr); err != nil {
			return
		}
		l := int(binary.BigEndian.Uint32(hdr) & 0x00ffffff)
		req := make([]byte, l)
		for n := 0; n < l; {
			k, err := c.Read(req[n:])
			if err != nil {
				return
			}
			n += k
		}
		if len(req) >= 4 && req[0] == 0xfe {
			// Reject SMB2 by closing connection.
			return
		}
		if len(req) >= 5 && req[0] == 0xff && req[4] == 0x72 {
			// SMBv1 Negotiate response accepting dialect index 0.
			resp := make([]byte, 37)
			copy(resp, []byte{0xff, 'S', 'M', 'B', 0x72})
			// NT status = 0 at [5:9]
			resp[32] = 17 // WordCount
			binary.LittleEndian.PutUint16(resp[33:], 0)
			writeSMBFrame(c, resp)
		}
	})
	a := &analyzer{ctx: context.Background(), ip: ip, port: port, o: opts(), info: &HostInfo{}}
	a.res.Service = report.Service{Port: port, Protocol: "tcp"}
	a.smb()
	if !hasFinding(a.res.Findings, checks.SMBv1Enabled) {
		t.Fatalf("expected SMBv1Enabled on SMBv1-only server, got findings: %+v", a.res.Findings)
	}
}

func TestSMB2SigningDisabledAndNTLM(t *testing.T) {
	utf16Bytes := func(s string) []byte {
		out := make([]byte, 0, len(s)*2)
		for _, r := range s {
			out = append(out, byte(r), byte(r>>8))
		}
		return out
	}
	avPair := func(id uint16, val string) []byte {
		v := utf16Bytes(val)
		b := make([]byte, 4+len(v))
		binary.LittleEndian.PutUint16(b[0:], id)
		binary.LittleEndian.PutUint16(b[2:], uint16(len(v)))
		copy(b[4:], v)
		return b
	}
	buildNTLMChallenge := func() []byte {
		var ti []byte
		ti = append(ti, avPair(1, "FILESRV01")...)
		ti = append(ti, avPair(2, "CORP")...)
		ti = append(ti, avPair(3, "filesrv01.corp.local")...)
		ti = append(ti, avPair(4, "corp.local")...)
		ti = append(ti, 0, 0, 0, 0) // MsvAvEOL

		msg := make([]byte, 56+len(ti))
		copy(msg, "NTLMSSP\x00")
		binary.LittleEndian.PutUint32(msg[8:], 2)           // CHALLENGE_MESSAGE
		binary.LittleEndian.PutUint32(msg[20:], 0x02808205) // NTLMSSP_NEGOTIATE_VERSION
		binary.LittleEndian.PutUint16(msg[40:], uint16(len(ti)))
		binary.LittleEndian.PutUint32(msg[44:], 56)
		msg[48] = 10 // major
		msg[49] = 0  // minor
		binary.LittleEndian.PutUint16(msg[50:], 20348)
		copy(msg[56:], ti)
		return msg
	}

	ip, port := serve(t, func(c net.Conn) {
		for {
			hdr := make([]byte, 4)
			if _, err := c.Read(hdr); err != nil {
				return
			}
			l := int(binary.BigEndian.Uint32(hdr) & 0x00ffffff)
			req := make([]byte, l)
			for n := 0; n < l; {
				k, err := c.Read(req[n:])
				if err != nil {
					return
				}
				n += k
			}
			if len(req) < 64 || req[0] != 0xfe {
				return
			}
			cmd := binary.LittleEndian.Uint16(req[12:14])
			switch cmd {
			case 0: // NEGOTIATE
				resp := make([]byte, 64+65)
				copy(resp, []byte{0xfe, 'S', 'M', 'B'})
				binary.LittleEndian.PutUint16(resp[4:], 64)
				binary.LittleEndian.PutUint16(resp[64:], 65)
				binary.LittleEndian.PutUint16(resp[66:], 0x0000) // signing DISABLED
				binary.LittleEndian.PutUint16(resp[68:], 0x0311) // SMB 3.1.1
				writeSMBFrame(c, resp)
			case 1: // SESSION_SETUP
				chal := buildNTLMChallenge()
				resp := make([]byte, 64+8+len(chal))
				copy(resp, []byte{0xfe, 'S', 'M', 'B'})
				copy(resp[64+8:], chal)
				writeSMBFrame(c, resp)
				return
			}
		}
	})
	info := &HostInfo{}
	a := &analyzer{ctx: context.Background(), ip: ip, port: port, o: opts(), info: info}
	a.res.Service = report.Service{Port: port, Protocol: "tcp"}
	a.smb()
	if a.res.Service.Version != "SMB 3.1.1" {
		t.Fatalf("expected SMB 3.1.1, got %q", a.res.Service.Version)
	}
	var foundSigning bool
	for _, f := range a.res.Findings {
		if f.CheckID == checks.SMBSigningNotRequired {
			foundSigning = true
			if !strings.Contains(f.Evidence, "signing disabled") {
				t.Fatalf("expected 'signing disabled' in evidence, got %q", f.Evidence)
			}
		}
	}
	if !foundSigning {
		t.Fatalf("missing SMBSigningNotRequired finding")
	}
	if info.NetBIOSName != "FILESRV01" || info.DNSName != "filesrv01.corp.local" || info.Domain != "corp.local" {
		t.Fatalf("unexpected host info: %+v", info)
	}
	if !strings.Contains(info.WindowsOS, "Server 2022") {
		t.Fatalf("unexpected WindowsOS: %q", info.WindowsOS)
	}
}

func makeSelfSignedCert(t *testing.T, bits int, notBefore, notAfter time.Time, sigAlg x509.SignatureAlgorithm) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(1),
		Subject:            pkix.Name{CommonName: "test.local"},
		NotBefore:          notBefore,
		NotAfter:           notAfter,
		KeyUsage:           x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:           []string{"test.local"},
		SignatureAlgorithm: sigAlg,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestTLS10LegacyRSACipher(t *testing.T) {
	cert := makeSelfSignedCert(t, 2048, time.Now().Add(-time.Hour), time.Now().Add(365*24*time.Hour), x509.SHA256WithRSA)
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS10,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tc := conn.(*tls.Conn)
				if err := tc.Handshake(); err != nil {
					return
				}
				_, _ = tc.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
			}(c)
		}
	}()
	ip, port := hostPort(t, ln.Addr().String())
	res := TCP(context.Background(), ip, port, opts(), &HostInfo{})
	if res.Service.TLS == nil {
		t.Fatalf("expected TLS info on TLS 1.0 RSA-only server, got nil")
	}
	if !hasFinding(res.Findings, checks.TLS10Enabled) {
		t.Fatalf("expected TLS10Enabled finding on TLS 1.0 RSA-only server, got: %+v", res.Findings)
	}
}

func TestSMB311NegotiateAndFallback(t *testing.T) {
	// Case 1: Server verifies dialect 0x0311 + SMB2_PREAUTH_INTEGRITY_CAPABILITIES
	// context at 8-byte aligned offset 112 and replies with secMode=0x01.
	var saw311, sawPreauth bool
	var mu sync.Mutex
	ip, port := serve(t, func(c net.Conn) {
		hdr := make([]byte, 4)
		if _, err := c.Read(hdr); err != nil {
			return
		}
		l := int(binary.BigEndian.Uint32(hdr) & 0x00ffffff)
		req := make([]byte, l)
		for n := 0; n < l; {
			k, err := c.Read(req[n:])
			if err != nil {
				return
			}
			n += k
		}
		if len(req) < 64+36 || req[0] != 0xfe {
			return
		}
		body := req[64:]
		dCount := int(binary.LittleEndian.Uint16(body[2:4]))
		ctxOff := int(binary.LittleEndian.Uint32(body[28:32]))
		ctxCount := int(binary.LittleEndian.Uint16(body[32:34]))
		mu.Lock()
		for i := 0; i < dCount && 36+2*i+2 <= len(body); i++ {
			if binary.LittleEndian.Uint16(body[36+2*i:]) == 0x0311 {
				saw311 = true
			}
		}
		if ctxCount >= 1 && ctxOff == 112 && ctxOff%8 == 0 && ctxOff+8 <= len(req) {
			if binary.LittleEndian.Uint16(req[ctxOff:]) == 0x0001 {
				sawPreauth = true
			}
		}
		mu.Unlock()

		resp := make([]byte, 64+65)
		copy(resp, []byte{0xfe, 'S', 'M', 'B'})
		binary.LittleEndian.PutUint16(resp[4:], 64)
		binary.LittleEndian.PutUint16(resp[64:], 65)
		binary.LittleEndian.PutUint16(resp[66:], 0x0001) // signing enabled, not required
		binary.LittleEndian.PutUint16(resp[68:], 0x0311)
		writeSMBFrame(c, resp)
	})
	o := opts()
	o.Safe = true // skip smb1 for this sub-test
	a := &analyzer{ctx: context.Background(), ip: ip, port: port, o: o, info: &HostInfo{}}
	a.res.Service = report.Service{Port: port, Protocol: "tcp"}
	a.smb()
	mu.Lock()
	if !saw311 || !sawPreauth {
		t.Fatalf("expected 0x0311 + preauth integrity context, saw311=%v sawPreauth=%v", saw311, sawPreauth)
	}
	mu.Unlock()
	if a.res.Service.Version != "SMB 3.1.1" {
		t.Fatalf("expected SMB 3.1.1, got %q", a.res.Service.Version)
	}
	if !hasFinding(a.res.Findings, checks.SMBSigningNotRequired) {
		t.Fatalf("expected SMBSigningNotRequired")
	}
	for _, f := range a.res.Findings {
		if f.CheckID == checks.SMBSigningNotRequired && !strings.Contains(f.Evidence, "signing enabled but not required") {
			t.Fatalf("unexpected evidence: %q", f.Evidence)
		}
	}

	// Case 2: Server rejects 3.1.1 negotiate (with contexts) and accepts legacy 2.0.2..3.0.2.
	ip2, port2 := serve(t, func(c net.Conn) {
		hdr := make([]byte, 4)
		if _, err := c.Read(hdr); err != nil {
			return
		}
		l := int(binary.BigEndian.Uint32(hdr) & 0x00ffffff)
		req := make([]byte, l)
		for n := 0; n < l; {
			k, err := c.Read(req[n:])
			if err != nil {
				return
			}
			n += k
		}
		if len(req) < 64+36 || req[0] != 0xfe {
			return
		}
		ctxCount := binary.LittleEndian.Uint16(req[64+32 : 64+34])
		if ctxCount > 0 {
			// Reject negotiate contexts with STATUS_INVALID_PARAMETER.
			errResp := make([]byte, 64+9)
			copy(errResp, []byte{0xfe, 'S', 'M', 'B'})
			binary.LittleEndian.PutUint32(errResp[8:12], 0xc000000d)
			writeSMBFrame(c, errResp)
			return
		}
		resp := make([]byte, 64+65)
		copy(resp, []byte{0xfe, 'S', 'M', 'B'})
		binary.LittleEndian.PutUint16(resp[4:], 64)
		binary.LittleEndian.PutUint16(resp[64:], 65)
		binary.LittleEndian.PutUint16(resp[66:], 0x0003) // signing enabled + required
		binary.LittleEndian.PutUint16(resp[68:], 0x0302) // SMB 3.0.2
		writeSMBFrame(c, resp)
	})
	a2 := &analyzer{ctx: context.Background(), ip: ip2, port: port2, o: o, info: &HostInfo{}}
	a2.res.Service = report.Service{Port: port2, Protocol: "tcp"}
	a2.smb()
	if a2.res.Service.Version != "SMB 3.0.2" {
		t.Fatalf("expected legacy fallback to SMB 3.0.2, got %q", a2.res.Service.Version)
	}
	if hasFinding(a2.res.Findings, checks.SMBSigningNotRequired) {
		t.Fatalf("unexpected SMBSigningNotRequired when signing required")
	}
}

func TestTLS11AndSNI(t *testing.T) {
	cert := makeSelfSignedCert(t, 2048, time.Now().Add(-time.Hour), time.Now().Add(365*24*time.Hour), x509.SHA256WithRSA)
	var (
		mu   sync.Mutex
		snis []string
	)
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS11,
		MaxVersion:   tls.VersionTLS11,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA},
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			mu.Lock()
			snis = append(snis, chi.ServerName)
			mu.Unlock()
			return &cert, nil
		},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tc := conn.(*tls.Conn)
				if err := tc.Handshake(); err != nil {
					return
				}
				_, _ = tc.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
			}(c)
		}
	}()
	ip, port := hostPort(t, ln.Addr().String())

	// Non-IP Hostname must be sent as TLS SNI.
	o := opts()
	o.Hostname = "app.example.com"
	res := TCP(context.Background(), ip, port, o, &HostInfo{})
	if !hasFinding(res.Findings, checks.TLS11Enabled) {
		t.Fatalf("expected TLS11Enabled, got %+v", res.Findings)
	}
	mu.Lock()
	gotSNIs := append([]string(nil), snis...)
	snis = nil
	mu.Unlock()
	if len(gotSNIs) == 0 || gotSNIs[0] != "app.example.com" {
		t.Fatalf("expected SNI app.example.com, got %v", gotSNIs)
	}

	// IP literal Hostname must NOT be sent as SNI.
	o.Hostname = "127.0.0.1"
	TCP(context.Background(), ip, port, o, &HostInfo{})
	mu.Lock()
	gotIPSNIs := append([]string(nil), snis...)
	mu.Unlock()
	for _, s := range gotIPSNIs {
		if s != "" {
			t.Fatalf("expected empty SNI for IP literal hostname, got %q", s)
		}
	}
}

func makeCASignedCert(t *testing.T, bits int, notBefore, notAfter time.Time, sigAlg x509.SignatureAlgorithm) tls.Certificate {
	t.Helper()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(2),
		Subject:            pkix.Name{CommonName: "leaf.example.com"},
		NotBefore:          notBefore,
		NotAfter:           notAfter,
		KeyUsage:           x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:           []string{"leaf.example.com"},
		SignatureAlgorithm: sigAlg,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}
}

func TestTLSCertificateChecks(t *testing.T) {
	serveTLS := func(t *testing.T, cert tls.Certificate) Result {
		t.Helper()
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					tc := conn.(*tls.Conn)
					if err := tc.Handshake(); err != nil {
						return
					}
					_, _ = tc.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
				}(c)
			}
		}()
		ip, port := hostPort(t, ln.Addr().String())
		o := opts()
		o.ReadTimeout = 500 * time.Millisecond
		return TCP(context.Background(), ip, port, o, &HostInfo{})
	}

	t.Run("expired-and-self-signed", func(t *testing.T) {
		cert := makeSelfSignedCert(t, 2048, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour), x509.SHA256WithRSA)
		res := serveTLS(t, cert)
		if !hasFinding(res.Findings, checks.TLSCertExpired) || !hasFinding(res.Findings, checks.TLSCertSelfSigned) {
			t.Fatalf("findings: %+v", res.Findings)
		}
	})

	t.Run("expiring-soon", func(t *testing.T) {
		cert := makeCASignedCert(t, 2048, time.Now().Add(-time.Hour), time.Now().Add(5*24*time.Hour), x509.SHA256WithRSA)
		res := serveTLS(t, cert)
		if !hasFinding(res.Findings, checks.TLSCertExpiring) {
			t.Fatalf("expected TLSCertExpiring, got %+v", res.Findings)
		}
		if hasFinding(res.Findings, checks.TLSCertSelfSigned) {
			t.Fatalf("unexpected TLSCertSelfSigned on CA-signed cert")
		}
	})

	t.Run("weak-rsa-and-sha1", func(t *testing.T) {
		cert := makeCASignedCert(t, 1024, time.Now().Add(-time.Hour), time.Now().Add(180*24*time.Hour), x509.SHA1WithRSA)
		res := serveTLS(t, cert)
		if !hasFinding(res.Findings, checks.TLSWeakKey) {
			t.Fatalf("expected TLSWeakKey for 1024-bit RSA, got %+v", res.Findings)
		}
		if !hasFinding(res.Findings, checks.TLSSHA1Signature) {
			t.Fatalf("expected TLSSHA1Signature, got %+v", res.Findings)
		}
	})
}

func TestTLSContextCancellation(t *testing.T) {
	// Server accepts connections and stalls without speaking until test cleanup.
	accepted := make(chan struct{})
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	var once sync.Once
	ip, port := serve(t, func(c net.Conn) {
		once.Do(func() { close(accepted) })
		<-done
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	o := opts()
	o.ReadTimeout = 5 * time.Second
	a := &analyzer{ctx: ctx, ip: ip, port: port, o: o, info: &HostInfo{}}

	resultCh := make(chan bool, 1)
	go func() {
		resultCh <- a.tryTLS()
	}()

	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for tryTLS to connect to stalling server")
	}

	cancelAt := time.Now()
	cancel()

	select {
	case ok := <-resultCh:
		if ok {
			t.Fatal("expected tryTLS to fail on canceled context")
		}
		if elapsed := time.Since(cancelAt); elapsed > 500*time.Millisecond {
			t.Fatalf("tryTLS did not abort promptly on context cancellation: took %v", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("tryTLS did not return after context cancellation")
	}
}

func serveUDP(t *testing.T, handler func(req []byte) []byte) (netip.Addr, int) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if resp := handler(append([]byte(nil), buf[:n]...)); len(resp) > 0 {
				_, _ = pc.WriteTo(resp, addr)
			}
		}
	}()
	return hostPort(t, pc.LocalAddr().String())
}

func encodeDNSName(name string) []byte {
	var out []byte
	for _, label := range strings.Split(name, ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}

func TestMDNSProbe(t *testing.T) {
	// Build a valid mDNS response with 2 PTR records (second using a compression pointer).
	resp := make([]byte, 12)
	resp[2] = 0x84                         // QR=1, AA=1
	binary.BigEndian.PutUint16(resp[6:], 2) // ANCOUNT=2
	qnameOff := len(resp)
	resp = append(resp, encodeDNSName("_services._dns-sd._udp.local")...)
	rdata1 := encodeDNSName("_http._tcp.local")
	resp = append(resp, 0, 12, 0, 1, 0, 0, 0, 120, byte(len(rdata1)>>8), byte(len(rdata1)))
	resp = append(resp, rdata1...)
	// Second answer uses compression pointer to qnameOff.
	resp = append(resp, 0xc0|byte(qnameOff>>8), byte(qnameOff))
	rdata2 := encodeDNSName("_ssh._tcp.local")
	resp = append(resp, 0, 12, 0, 1, 0, 0, 0, 120, byte(len(rdata2)>>8), byte(len(rdata2)))
	resp = append(resp, rdata2...)

	a := &analyzer{ctx: context.Background(), port: 5353, o: opts(), info: &HostInfo{},
		res: Result{Service: report.Service{Port: 5353, Protocol: "udp"}}}
	if !a.mdns(resp) {
		t.Fatal("expected mdns to parse valid response")
	}
	if a.res.Service.Product != "mDNS" || !strings.Contains(a.res.Service.Banner, "_http._tcp.local") || !strings.Contains(a.res.Service.Banner, "_ssh._tcp.local") {
		t.Fatalf("unexpected mDNS service: %+v", a.res.Service)
	}

	// Reject non-QR / 0-answer junk.
	junk := []byte("not an mdns packet at all")
	a2 := &analyzer{ctx: context.Background(), port: 5353, o: opts(), info: &HostInfo{}}
	if a2.mdns(junk) {
		t.Fatal("junk packet must not match mdns")
	}

	// Compression pointer loop must terminate safely without panic.
	loop := make([]byte, 14)
	loop[2] = 0x84
	binary.BigEndian.PutUint16(loop[6:], 1)
	loop[12], loop[13] = 0xc0, 0x0c // points to itself
	if names := parseMDNSPTRs(loop); len(names) != 0 {
		t.Fatalf("expected empty names on pointer loop, got %v", names)
	}
}

func TestDNSVersionBindTXIDAndOpenResolver(t *testing.T) {
	buildTXTResp := func(txid uint16, txt string) []byte {
		q := dnsQuery(txid, "version.bind", 16, 3, false)
		q[2] = 0x85 // QR=1, AA=1, RD=1
		q[3] = 0x80 // RA=1
		binary.BigEndian.PutUint16(q[6:], 1) // ANCOUNT=1
		// Answer: pointer to name at offset 12, TYPE=TXT(16), CLASS=CH(3), TTL=0, RDLEN=1+len(txt)
		rdata := append([]byte{byte(len(txt))}, []byte(txt)...)
		ans := []byte{0xc0, 0x0c, 0, 16, 0, 3, 0, 0, 0, 0, byte(len(rdata) >> 8), byte(len(rdata))}
		return append(append(q, ans...), rdata...)
	}

	// Local UDP DNS server answering www.example.com recursively with matching TXID.
	ip, port := serveUDP(t, func(req []byte) []byte {
		if len(req) < 12 {
			return nil
		}
		txid := binary.BigEndian.Uint16(req[0:2])
		resp := append([]byte(nil), req...)
		resp[2] = 0x81 // QR=1, RD=1
		resp[3] = 0x80 // RA=1, RCODE=0
		binary.BigEndian.PutUint16(resp[0:], txid)
		binary.BigEndian.PutUint16(resp[6:], 1) // ANCOUNT=1
		resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34)
		return resp
	})

	// Valid BIND response with matching TXID 0x7262.
	a := &analyzer{ctx: context.Background(), ip: ip, port: port, o: opts(), info: &HostInfo{},
		res: Result{Service: report.Service{Port: port, Protocol: "udp", Name: "domain"}}}
	if !a.dns(buildTXTResp(0x7262, "9.18.24-1-Debian"), time.Second) {
		t.Fatal("expected valid DNS response to be accepted")
	}
	if a.res.Service.Product != "ISC BIND" || a.res.Service.Version != "9.18.24" {
		t.Fatalf("unexpected DNS service: %+v", a.res.Service)
	}
	if a.res.Service.Banner != "version.bind: 9.18.24-1-Debian" {
		t.Fatalf("unexpected DNS banner: %q", a.res.Service.Banner)
	}
	if !hasFinding(a.res.Findings, checks.DNSOpenResolver) {
		t.Fatalf("expected DNSOpenResolver finding, got %+v", a.res.Findings)
	}

	// Wrong TXID on version.bind must be rejected.
	aWrong := &analyzer{ctx: context.Background(), ip: ip, port: port, o: opts(), info: &HostInfo{},
		res: Result{Service: report.Service{Port: port, Protocol: "udp", Name: "domain"}}}
	if aWrong.dns(buildTXTResp(0x1111, "9.18.24"), time.Second) {
		t.Fatal("expected mismatched TXID DNS response to be rejected")
	}

	// Wrong TXID on open resolver response must NOT emit DNSOpenResolver.
	ipBadTX, portBadTX := serveUDP(t, func(req []byte) []byte {
		resp := append([]byte(nil), req...)
		binary.BigEndian.PutUint16(resp[0:], 0x9999) // wrong TXID
		resp[2] = 0x81
		resp[3] = 0x80
		binary.BigEndian.PutUint16(resp[6:], 1)
		return resp
	})
	aBadOpen := &analyzer{ctx: context.Background(), ip: ipBadTX, port: portBadTX, o: opts(), info: &HostInfo{},
		res: Result{Service: report.Service{Port: portBadTX, Protocol: "udp", Name: "domain"}}}
	if !aBadOpen.dns(buildTXTResp(0x7262, "dnsmasq-2.89"), time.Second) {
		t.Fatal("expected dnsmasq response to succeed")
	}
	if aBadOpen.res.Service.Product != "dnsmasq" || aBadOpen.res.Service.Version != "2.89" {
		t.Fatalf("unexpected dnsmasq service: %+v", aBadOpen.res.Service)
	}
	if hasFinding(aBadOpen.res.Findings, checks.DNSOpenResolver) {
		t.Fatal("mismatched TXID must not trigger DNSOpenResolver")
	}
}

func TestSNMPv1FallbackAndProducts(t *testing.T) {
	descr := "Cisco IOS Software, C2960 Software, Version 15.2(4)E8, RELEASE SOFTWARE"
	oid := []byte{0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00}
	vb := ber(0x30, append(oid, ber(0x04, []byte(descr))...))
	v1Resp := ber(0x30, append([]byte{0x02, 0x01, 0x00}, ber(0xa2, ber(0x30, vb))...))

	var sawV2c, sawV1 bool
	var mu sync.Mutex
	ip, port := serveUDP(t, func(req []byte) []byte {
		// In our BER encoding: 30 <len> 02 01 <version> ...
		if len(req) < 5 || req[0] != 0x30 {
			return nil
		}
		verIdx := 4
		if req[1]&0x80 != 0 {
			verIdx = 2 + int(req[1]&0x7f) + 2
		}
		if verIdx >= len(req) {
			return nil
		}
		mu.Lock()
		defer mu.Unlock()
		if req[verIdx] == 1 {
			sawV2c = true
			return nil // drop SNMPv2c to force SNMPv1 fallback
		}
		if req[verIdx] == 0 {
			sawV1 = true
			return v1Resp
		}
		return nil
	})
	o := opts()
	o.ReadTimeout = 150 * time.Millisecond
	o.Dialer = &netutil.Dialer{Limiter: netutil.NewLimiter(0), Timeout: 150 * time.Millisecond}
	info := &HostInfo{}
	res, ok := probeSNMP(context.Background(), ip, port, 150*time.Millisecond, o, info)
	if !ok {
		t.Fatal("expected SNMPv1 fallback to succeed")
	}
	mu.Lock()
	if !sawV2c || !sawV1 {
		t.Fatalf("expected both v2c attempt and v1 fallback, sawV2c=%v sawV1=%v", sawV2c, sawV1)
	}
	mu.Unlock()
	if info.SysDescr != descr {
		t.Fatalf("unexpected SysDescr: %q", info.SysDescr)
	}
	if len(res.Service.CPE) == 0 || res.Service.CPE[0].Product != "ios" || res.Service.CPE[0].Version != "15.2(4)e8" {
		t.Fatalf("unexpected SNMP CPE: %+v", res.Service.CPE)
	}
	if !hasFinding(res.Findings, checks.SNMPDefaultCommunity) {
		t.Fatalf("expected SNMPDefaultCommunity, got %+v", res.Findings)
	}
}

func loadCustomPack(t *testing.T, yamlContent string) *rules.Pack {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "custom.yaml"), []byte(yamlContent), 0o644); err != nil {
		t.Fatal(err)
	}
	pack, err := rules.LoadDirs(rules.DefaultDir(), dir)
	if err != nil {
		t.Fatalf("rules.Load failed: %v", err)
	}
	return pack
}

func TestUDPDeclarativeProbesAndFalsePositiveRejection(t *testing.T) {
	// Spin up 4 ephemeral UDP listeners: memcached, ssdp, bacnet, and custom UDP probe.
	var modeJunk bool
	var mu sync.Mutex
	isJunk := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return modeJunk
	}

	ip, pMem := serveUDP(t, func(req []byte) []byte {
		if isJunk() {
			return []byte("random junk bytes\x00\xff")
		}
		return append([]byte{0, 1, 0, 0, 0, 1, 0, 0}, []byte("VERSION 1.6.22\r\n")...)
	})
	_, pSSDP := serveUDP(t, func(req []byte) []byte {
		if isJunk() {
			return []byte("not ssdp at all")
		}
		return []byte("HTTP/1.1 200 OK\r\nSERVER: Linux/5.10 UPnP/1.0 MiniUPnPd/2.1\r\nST: ssdp:all\r\n\r\n")
	})
	_, pBAC := serveUDP(t, func(req []byte) []byte {
		if isJunk() {
			return []byte{0x42, 0x42, 0x42}
		}
		return []byte{0x81, 0x0b, 0x00, 0x10, 0x01, 0x00, 0x10, 0x00}
	})
	_, pCust := serveUDP(t, func(req []byte) []byte {
		if isJunk() {
			return []byte("nope")
		}
		return []byte("CUSTOMUDP 4.2.0\n")
	})

	pack := loadCustomPack(t, fmt.Sprintf(`
checks:
  - id: RBS-9901
    title: Custom UDP service exposed
    family: Network services
    severity: medium
    cvss: 5.0
    description: Custom UDP service
    solution: Close it
probes:
  - id: memcached-udp-exposed
    protocol: udp
    ports: [%d]
    send_hex: "000100000001000076657273696f6e0d0a"
    match:
      body_contains: ["VERSION "]
      body_regex: 'VERSION ([^\r\n]+)'
    service:
      name: memcached
      product: memcached
    finding:
      check_id: RBS-1405
      evidence: "The memcached UDP listener answered the 'version' command."
  - id: ssdp-udp-exposed
    protocol: udp
    ports: [%d]
    send: "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"
    match:
      body_regex: '(?i)^(HTTP/1\.|NOTIFY )'
    service:
      name: ssdp
    finding:
      check_id: RBS-1404
      evidence: "SSDP answer received."
  - id: bacnet-udp-exposed
    protocol: udp
    ports: [%d]
    safe_skip: true
    send_hex: "810a000c0120ffff00ff1008"
    match:
      prefix_hex: "81"
    service:
      name: bacnet
      product: "BACnet/IP"
    os_hint: "ot"
    finding:
      check_id: RBS-1601
      evidence: "A BACnet Who-Is request got an I-Am answer."
  - id: custom-udp-probe
    protocol: udp
    ports: [%d]
    send: "HELLO\n"
    match:
      body_prefix: "CUSTOMUDP "
      body_regex: 'CUSTOMUDP ([0-9.]+)'
    service:
      name: custom-udp
      product: CustomUDP
      cpe:
        part: a
        vendor: acme
        product: customudp
    finding:
      check_id: RBS-9901
      evidence: "Custom UDP {{version}} answered."
`, pMem, pSSDP, pBAC, pCust))

	o := opts()
	o.Rules = pack
	o.ReadTimeout = 300 * time.Millisecond
	ports := []int{pMem, pSSDP, pBAC, pCust}

	// Positive run: all 4 valid UDP services detected.
	info := &HostInfo{}
	results := UDP(context.Background(), ip, ports, o, info)
	byPort := map[int]Result{}
	for _, r := range results {
		byPort[r.Service.Port] = r
	}
	if r, ok := byPort[pMem]; !ok || r.Service.Version != "1.6.22" || !hasFinding(r.Findings, checks.MemcachedUDP) {
		t.Fatalf("memcached UDP failed: %+v", r)
	}
	if r, ok := byPort[pSSDP]; !ok || r.Service.Product != "Linux/5.10 UPnP/1.0 MiniUPnPd/2.1" || !hasFinding(r.Findings, checks.SSDPExposed) {
		t.Fatalf("SSDP UDP failed: %+v", r)
	} else if !strings.Contains(r.Findings[0].Evidence, "MiniUPnPd/2.1") {
		t.Fatalf("SSDP evidence missing SERVER header: %q", r.Findings[0].Evidence)
	}
	if r, ok := byPort[pBAC]; !ok || r.Service.Product != "BACnet/IP" || !hasFinding(r.Findings, checks.OTProtocolExposed) {
		t.Fatalf("BACnet UDP failed: %+v", r)
	}
	if !contains(info.Hints, "ot") {
		t.Fatalf("expected 'ot' hint from BACnet probe, got %v", info.Hints)
	}
	if r, ok := byPort[pCust]; !ok || r.Service.Version != "4.2.0" || !hasFinding(r.Findings, "RBS-9901") {
		t.Fatalf("custom UDP probe failed: %+v", r)
	} else if r.Findings[0].Evidence != "Custom UDP 4.2.0 answered." {
		t.Fatalf("unexpected custom UDP evidence: %q", r.Findings[0].Evidence)
	}

	// Safe mode skips safe_skip BACnet probe.
	oSafe := o
	oSafe.Safe = true
	safeResults := UDP(context.Background(), ip, []int{pBAC}, oSafe, &HostInfo{})
	if len(safeResults) != 0 {
		t.Fatalf("expected BACnet safe_skip probe skipped in safe mode, got %+v", safeResults)
	}

	// Negative run (ISS-14): junk bytes on all ports MUST produce 0 results and 0 findings.
	mu.Lock()
	modeJunk = true
	mu.Unlock()
	junkResults := UDP(context.Background(), ip, ports, o, &HostInfo{})
	if len(junkResults) != 0 {
		t.Fatalf("expected 0 results on junk UDP replies, got %+v", junkResults)
	}
}

func TestCustomYAMLProbesHTTPHTTPSAndTCP(t *testing.T) {
	// 1. Custom HTTP server answering /custom-health and Server header with version
	//    (RBS-1501 disabled in YAML to prove disabled check does not panic or emit).
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "CustomHTTP/3.2.1")
		if r.URL.Path == "/custom-health" {
			_, _ = w.Write([]byte(`{"engine":"acme-gw","ver":"3.2.1"}`))
			return
		}
		_, _ = w.Write([]byte("hello"))
	}))
	defer httpSrv.Close()
	httpIP, httpPort := hostPort(t, strings.TrimPrefix(httpSrv.URL, "http://"))

	// 2. Custom HTTPS server answering /pods (Kubelet-style HTTPS probe).
	httpsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/pods" {
			_, _ = w.Write([]byte(`{"kind":"PodList","items":[]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer httpsSrv.Close()
	httpsIP, httpsPort := hostPort(t, strings.TrimPrefix(httpsSrv.URL, "https://"))

	// 3. Custom TCP server answering binary send_hex with prefix_hex + version.
	tcpIP, tcpPort := serve(t, func(c net.Conn) {
		buf := make([]byte, 16)
		n, err := c.Read(buf)
		if err != nil || n < 2 || buf[0] != 0xaa || buf[1] != 0x55 {
			return
		}
		_, _ = c.Write([]byte{0xbb, 0x66, 'V', 'E', 'R', ':', '9', '.', '1', '\n'})
	})

	pack := loadCustomPack(t, fmt.Sprintf(`
checks:
  - id: RBS-1501
    disabled: true
  - id: RBS-9902
    title: Custom Gateway Exposed
    family: Custom
    severity: critical
    cvss: 9.5
    description: Custom gateway has no auth
    solution: Add auth
banner_rules:
  - regex: 'CustomHTTP/([0-9.]+)'
    product: CustomHTTP
    vendor: acme
    cpe_product: customhttp
    service: http
os:
  snmp_sysdescr:
    - contains_any: ["acmeos"]
      name: "AcmeOS Appliance"
      family: "Embedded"
      device_type: "appliance"
      confidence: 92
  hint_rules:
    - hints: ["acme-hint"]
      name: "Acme Linux"
      family: "Linux"
      device_type: "appliance"
      confidence: 88
ports:
  add_tls_ports: [%d]
probes:
  - id: custom-http-gw
    protocol: http
    ports: [%d]
    method: GET
    path: /custom-health
    match:
      status: [200]
      body_contains: ["acme-gw"]
      body_regex: '"ver":"([^"]+)"'
    service:
      name: acme-gw
      product: "Acme Gateway"
      cpe:
        part: a
        vendor: acme
        product: gateway
    os_hint: "acme-hint"
    finding:
      check_id: RBS-9902
      evidence: "Acme Gateway {{version}} exposed."
  - id: custom-kubelet-https
    protocol: https
    ports: [%d]
    method: GET
    path: /pods
    match:
      status: [200]
      body_contains: ["PodList"]
    service:
      name: kubelet
      product: "Kubernetes Kubelet"
    finding:
      check_id: RBS-1307
      evidence: "HTTPS GET /pods returned PodList without authentication."
  - id: custom-tcp-bin
    protocol: tcp
    ports: [%d]
    send_hex: "aa55"
    match:
      prefix_hex: "bb66"
      body_regex: 'VER:([0-9.]+)'
    service:
      name: custom-bin
      product: CustomBin
    finding:
      check_id: RBS-9902
      evidence: "Binary service {{version}} answered."
`, httpsPort, httpPort, httpsPort, tcpPort))

	o := opts()
	o.Rules = pack
	o.ReadTimeout = 500 * time.Millisecond

	// HTTP custom probe + disabled RBS-1501 check + custom OS hint rule.
	httpInfo := &HostInfo{}
	httpRes := TCP(context.Background(), httpIP, httpPort, o, httpInfo)
	if hasFinding(httpRes.Findings, checks.HTTPVersionDisclosure) {
		t.Fatal("disabled check RBS-1501 must not be emitted")
	}
	if httpRes.Service.Name != "acme-gw" || httpRes.Service.Product != "Acme Gateway" || httpRes.Service.Version != "3.2.1" {
		t.Fatalf("custom HTTP probe service mismatch: %+v", httpRes.Service)
	}
	if !hasFinding(httpRes.Findings, "RBS-9902") {
		t.Fatalf("missing custom RBS-9902 finding: %+v", httpRes.Findings)
	}
	if g := GuessOSWithRules(pack, httpInfo, nil, 0); g.Name != "Acme Linux" || g.Confidence != 88 {
		t.Fatalf("custom OS hint rule failed: %+v", g)
	}
	if g := GuessOSWithRules(pack, &HostInfo{SysDescr: "AcmeOS v5"}, nil, 0); g.Name != "AcmeOS Appliance" {
		t.Fatalf("custom SNMP sysDescr rule failed: %+v", g)
	}

	// HTTPS custom probe (Kubelet-style).
	httpsRes := TCP(context.Background(), httpsIP, httpsPort, o, &HostInfo{})
	if httpsRes.Service.Name != "kubelet" || httpsRes.Service.Product != "Kubernetes Kubelet" {
		t.Fatalf("custom HTTPS probe service mismatch: %+v", httpsRes.Service)
	}
	if !hasFinding(httpsRes.Findings, checks.KubeletNoAuth) {
		t.Fatalf("missing KubeletNoAuth: %+v", httpsRes.Findings)
	}

	// TCP binary custom probe.
	tcpRes := TCP(context.Background(), tcpIP, tcpPort, o, &HostInfo{})
	if tcpRes.Service.Name != "custom-bin" || tcpRes.Service.Version != "9.1" || !hasFinding(tcpRes.Findings, "RBS-9902") {
		t.Fatalf("custom TCP probe failed: %+v", tcpRes)
	}
}

func TestElasticsearchRedisAuthAndRenderEvidence(t *testing.T) {
	// Elasticsearch on "/" via defaults/probes.yaml (reusing rootResp).
	esSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"name":"node-1","cluster_name":"prod-es","version":{"number":"8.11.1"},"tagline":"You Know, for Search"}`))
	}))
	defer esSrv.Close()
	ip, port := hostPort(t, strings.TrimPrefix(esSrv.URL, "http://"))
	res := TCP(context.Background(), ip, port, opts(), &HostInfo{})
	if res.Service.Name != "elasticsearch" || res.Service.Product != "Elasticsearch" || res.Service.Version != "8.11.1" {
		t.Fatalf("elasticsearch service: %+v", res.Service)
	}
	if !hasFinding(res.Findings, checks.ElasticNoAuth) {
		t.Fatalf("missing ElasticNoAuth: %+v", res.Findings)
	}

	// Redis auth-protected (-NOAUTH) and protected mode (-DENIED): service detected, NO RedisNoAuth.
	for _, reply := range []string{"-NOAUTH Authentication required.\r\n", "-DENIED Redis is running in protected mode\r\n"} {
		rip, rport := serve(t, func(c net.Conn) {
			buf := make([]byte, 64)
			_, _ = c.Read(buf)
			_, _ = c.Write([]byte(reply))
		})
		a := &analyzer{ctx: context.Background(), ip: rip, port: rport, o: opts(), info: &HostInfo{}}
		a.res.Service = report.Service{Port: rport, Protocol: "tcp"}
		if !a.redis() {
			t.Fatalf("redis not detected for %q", reply)
		}
		if a.res.Service.Name != "redis" || hasFinding(a.res.Findings, checks.RedisNoAuth) {
			t.Fatalf("unexpected redis result for %q: %+v", reply, a.res)
		}
	}

	// renderEvidence trims cleanly when version is empty.
	if got := renderEvidence("GET /version answered Docker {{version}} without authentication.", "24.0.7"); got != "GET /version answered Docker 24.0.7 without authentication." {
		t.Fatalf("renderEvidence with version = %q", got)
	}
	if got := renderEvidence("GET /version answered Docker {{version}} without authentication.", ""); got != "GET /version answered Docker without authentication." {
		t.Fatalf("renderEvidence empty version = %q", got)
	}
}

func TestOTAllowTLSAndVerifyNonOT(t *testing.T) {
	// 1. OT port with allow_tls: true serving TLS must emit BOTH OTProtocolExposed and TLS findings.
	cert := makeSelfSignedCert(t, 2048, time.Now().Add(-time.Hour), time.Now().Add(365*24*time.Hour), x509.SHA256WithRSA)
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tlsLn.Close() })
	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()
	tlsIP, tlsPort := hostPort(t, tlsLn.Addr().String())

	// 2. OT port with verify_non_ot: true serving plain HTTP -> NOT OT!
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("Usermin login"))
	}))
	defer httpSrv.Close()
	httpIP, httpPort := hostPort(t, strings.TrimPrefix(httpSrv.URL, "http://"))

	// 3. OT port with verify_non_ot: true serving HTTPS -> NOT OT!
	httpsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("Usermin HTTPS"))
	}))
	defer httpsSrv.Close()
	httpsIP, httpsPort := hostPort(t, strings.TrimPrefix(httpsSrv.URL, "https://"))

	// 4. OT port with verify_non_ot: true serving raw non-HTTP/non-TLS -> IS OT!
	rawIP, rawPort := serve(t, func(c net.Conn) {
		_, _ = c.Write([]byte{0x05, 0x64, 0x05, 0xc0, 0x01, 0x00})
	})

	pack := loadCustomPack(t, fmt.Sprintf(`
ports:
  ot_ports:
    %d:
      name: "Niagara Fox TLS"
      allow_tls: true
    %d:
      name: "DNP3"
      verify_non_ot: true
    %d:
      name: "DNP3"
      verify_non_ot: true
    %d:
      name: "DNP3"
      verify_non_ot: true
`, tlsPort, httpPort, httpsPort, rawPort))

	o := opts()
	o.Rules = pack
	o.ReadTimeout = 500 * time.Millisecond

	resTLS := TCP(context.Background(), tlsIP, tlsPort, o, &HostInfo{})
	if !hasFinding(resTLS.Findings, checks.OTProtocolExposed) || !hasFinding(resTLS.Findings, checks.TLSCertSelfSigned) {
		t.Fatalf("expected both OTProtocolExposed and TLSCertSelfSigned on allow_tls OT port, got: %+v", resTLS.Findings)
	}

	resHTTP := TCP(context.Background(), httpIP, httpPort, o, &HostInfo{})
	if hasFinding(resHTTP.Findings, checks.OTProtocolExposed) || resHTTP.Service.Name != "http" {
		t.Fatalf("HTTP on verify_non_ot port must not flag OT: svc=%+v findings=%+v", resHTTP.Service, resHTTP.Findings)
	}

	resHTTPS := TCP(context.Background(), httpsIP, httpsPort, o, &HostInfo{})
	if hasFinding(resHTTPS.Findings, checks.OTProtocolExposed) || resHTTPS.Service.Name != "https" {
		t.Fatalf("HTTPS on verify_non_ot port must not flag OT: svc=%+v findings=%+v", resHTTPS.Service, resHTTPS.Findings)
	}

	resRaw := TCP(context.Background(), rawIP, rawPort, o, &HostInfo{})
	if !hasFinding(resRaw.Findings, checks.OTProtocolExposed) {
		t.Fatalf("raw non-HTTP/TLS on verify_non_ot port must flag OT: %+v", resRaw.Findings)
	}
}

func TestFTPMultilineGreetingAndEmptyFEAT(t *testing.T) {
	// Multiline 220- greeting delivered in two chunks, followed by FEAT listing AUTH TLS.
	ip, port := serve(t, func(c net.Conn) {
		_, _ = c.Write([]byte("220-Welcome to Secure FTP\r\n"))
		time.Sleep(20 * time.Millisecond)
		_, _ = c.Write([]byte("220-Authorized users only\r\n220 Ready\r\n"))
		r := bufio.NewReader(c)
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		if strings.HasPrefix(line, "FEAT") {
			_, _ = c.Write([]byte("211-Features:\r\n AUTH TLS\r\n PBSZ\r\n211 End\r\n"))
		}
	})
	o := opts()
	o.Active = false
	res := TCP(context.Background(), ip, port, o, &HostInfo{})
	if res.Service.Name != "ftp" {
		t.Fatalf("expected ftp, got %+v", res.Service)
	}
	if hasFinding(res.Findings, checks.FTPCleartext) {
		t.Fatalf("unexpected FTPCleartext when multiline greeting followed by AUTH TLS: %+v", res.Findings)
	}

	// Empty FEAT reply (server closes right after greeting) must NOT emit FTPCleartext.
	ip2, port2 := serve(t, func(c net.Conn) {
		_, _ = c.Write([]byte("220 FTP Ready\r\n"))
	})
	res2 := TCP(context.Background(), ip2, port2, o, &HostInfo{})
	if hasFinding(res2.Findings, checks.FTPCleartext) {
		t.Fatalf("empty FEAT reply must not emit FTPCleartext: %+v", res2.Findings)
	}
}

func TestHTTPHostHeader(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.10")
	v6 := netip.MustParseAddr("2001:db8::1")
	cases := []struct {
		ip       netip.Addr
		hostname string
		port     int
		tls      bool
		want     string
	}{
		{v4, "", 80, false, "192.0.2.10"},
		{v4, "", 8080, false, "192.0.2.10:8080"},
		{v4, "", 443, true, "192.0.2.10"},
		{v4, "", 8443, true, "192.0.2.10:8443"},
		{v6, "", 80, false, "[2001:db8::1]"},
		{v6, "", 8080, false, "[2001:db8::1]:8080"},
		{v4, "app.example.com", 80, false, "app.example.com"},
		{v4, "app.example.com", 8080, false, "app.example.com:8080"},
		{v4, "app.example.com", 443, true, "app.example.com"},
		{v4, "app.example.com", 8443, true, "app.example.com:8443"},
	}
	for _, tc := range cases {
		if got := httpHostHeader(tc.ip, tc.hostname, tc.port, tc.tls); got != tc.want {
			t.Errorf("httpHostHeader(%s, %q, %d, %v) = %q, want %q", tc.ip, tc.hostname, tc.port, tc.tls, got, tc.want)
		}
	}

	// End-to-end check: Host header actually sent to server includes Hostname:port.
	var gotHost string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotHost = r.Host
		mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	ip, port := hostPort(t, strings.TrimPrefix(srv.URL, "http://"))
	o := opts()
	o.Hostname = "web.internal.local"
	TCP(context.Background(), ip, port, o, &HostInfo{})
	mu.Lock()
	wantHost := fmt.Sprintf("web.internal.local:%d", port)
	if gotHost != wantHost {
		t.Fatalf("received Host header %q, want %q", gotHost, wantHost)
	}
	mu.Unlock()
}

func TestIntrusiveYAMLProbeSkippedBeforeWire(t *testing.T) {
	var httpHits, tcpHits, udpHits atomic.Int64

	httpIP, httpPort := serve(t, func(c net.Conn) {
		httpHits.Add(1)
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 512)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nINTRUSIVE-HTTP-HIT"))
	})
	tcpIP, tcpPort := serve(t, func(c net.Conn) {
		tcpHits.Add(1)
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 512)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte("INTRUSIVE-TCP-HIT\r\n"))
	})
	udpIP, udpPort := serveUDP(t, func(req []byte) []byte {
		udpHits.Add(1)
		if strings.Contains(string(req), "INTRUSIVE-UDP") {
			return []byte("INTRUSIVE-UDP-HIT")
		}
		return nil
	})

	dir := t.TempDir()
	yamlText := fmt.Sprintf(`
checks:
  - id: RBS-9950
    title: "Custom intrusive probe check"
    family: "Test"
    severity: high
    cvss: 7.5
    intrusive: true
    description: "Intrusive probe test."
    solution: "Disable."
probes:
  - id: custom-intrusive-http
    protocol: http
    ports: [%d]
    method: GET
    path: /intrusive-action
    safe_skip: false
    match:
      status: [200]
      body_contains: ["INTRUSIVE-HTTP-HIT"]
    finding:
      check_id: RBS-9950
      evidence: "HTTP intrusive hit"
  - id: custom-intrusive-tcp
    protocol: tcp
    ports: [%d]
    send: "INTRUSIVE-TCP\r\n"
    safe_skip: false
    match:
      body_contains: ["INTRUSIVE-TCP-HIT"]
    finding:
      check_id: RBS-9950
      evidence: "TCP intrusive hit"
  - id: custom-intrusive-udp
    protocol: udp
    ports: [%d]
    send: "INTRUSIVE-UDP"
    safe_skip: false
    match:
      body_contains: ["INTRUSIVE-UDP-HIT"]
    finding:
      check_id: RBS-9950
      evidence: "UDP intrusive hit"
`, httpPort, tcpPort, udpPort)
	if err := os.WriteFile(filepath.Join(dir, "intrusive.yaml"), []byte(yamlText), 0o600); err != nil {
		t.Fatal(err)
	}
	pack, err := rules.LoadDirs(rules.DefaultDir(), dir)
	if err != nil {
		t.Fatalf("rules.Load: %v", err)
	}

	runAll := func(active, safe bool) (httpFindings, tcpFindings, udpFindings []report.Finding) {
		o := opts()
		o.Active = active
		o.Safe = safe
		o.Rules = pack

		ah := &analyzer{ctx: context.Background(), ip: httpIP, port: httpPort, o: o, info: &HostInfo{},
			res: Result{Service: report.Service{Port: httpPort, Protocol: "tcp"}}}
		ah.runHTTPProbes(false, nil, nil)

		at := &analyzer{ctx: context.Background(), ip: tcpIP, port: tcpPort, o: o, info: &HostInfo{},
			res: Result{Service: report.Service{Port: tcpPort, Protocol: "tcp"}}}
		at.runTCPProbes()

		udpRes := UDP(context.Background(), udpIP, []int{udpPort}, o, &HostInfo{})
		var uf []report.Finding
		for _, r := range udpRes {
			uf = append(uf, r.Findings...)
		}
		return ah.res.Findings, at.res.Findings, uf
	}

	// Case 1: Active=false, Safe=false -> 0 connections/packets on wire.
	hf, tf, uf := runAll(false, false)
	if httpHits.Load() != 0 || tcpHits.Load() != 0 || udpHits.Load() != 0 {
		t.Fatalf("Active=false still sent intrusive probes on wire: http=%d tcp=%d udp=%d",
			httpHits.Load(), tcpHits.Load(), udpHits.Load())
	}
	if len(hf) != 0 || len(tf) != 0 || len(uf) != 0 {
		t.Fatalf("Active=false emitted findings: http=%v tcp=%v udp=%v", hf, tf, uf)
	}

	// Case 2: Active=true, Safe=true -> 0 connections/packets on wire.
	hf, tf, uf = runAll(true, true)
	if httpHits.Load() != 0 || tcpHits.Load() != 0 || udpHits.Load() != 0 {
		t.Fatalf("Safe=true still sent intrusive probes on wire: http=%d tcp=%d udp=%d",
			httpHits.Load(), tcpHits.Load(), udpHits.Load())
	}
	if len(hf) != 0 || len(tf) != 0 || len(uf) != 0 {
		t.Fatalf("Safe=true emitted findings: http=%v tcp=%v udp=%v", hf, tf, uf)
	}

	// Case 3: Active=true, Safe=false -> all three probes fire and emit RBS-9950.
	hf, tf, uf = runAll(true, false)
	if httpHits.Load() == 0 || tcpHits.Load() == 0 || udpHits.Load() == 0 {
		t.Fatalf("Active=true,Safe=false did not send intrusive probes: http=%d tcp=%d udp=%d",
			httpHits.Load(), tcpHits.Load(), udpHits.Load())
	}
	if !hasFinding(hf, "RBS-9950") || !hasFinding(tf, "RBS-9950") || !hasFinding(uf, "RBS-9950") {
		t.Fatalf("Active=true,Safe=false missing RBS-9950: http=%+v tcp=%+v udp=%+v", hf, tf, uf)
	}
}

func TestHTTPFirstPortSkipsServerFirstWait(t *testing.T) {
	loadHTTPPortPack := func(t *testing.T, port int) *rules.Pack {
		t.Helper()
		dir := t.TempDir()
		content := fmt.Sprintf("ports:\n  add_http_ports: [%d]\n", port)
		if err := os.WriteFile(filepath.Join(dir, "http-port.yaml"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		pack, err := rules.LoadDirs(rules.DefaultDir(), dir)
		if err != nil {
			t.Fatalf("rules.LoadDirs: %v", err)
		}
		return pack
	}

	t.Run("http-fast-path", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "nginx/1.24.0")
			_, _ = w.Write([]byte(`<html><title>Fast</title></html>`))
		}))
		defer srv.Close()
		ip, port := hostPort(t, strings.TrimPrefix(srv.URL, "http://"))

		o := opts()
		o.ReadTimeout = 3 * time.Second // serverFirst would block 2.5s if called first
		o.Rules = loadHTTPPortPack(t, port)

		start := time.Now()
		res := TCP(context.Background(), ip, port, o, &HostInfo{})
		elapsed := time.Since(start)

		if elapsed >= 500*time.Millisecond {
			t.Fatalf("HTTP-first port took %v, want < 500ms (serverFirst wait was not skipped)", elapsed)
		}
		if res.Service.Name != "http" || res.Service.Product != "nginx" || res.Service.Version != "1.24.0" {
			t.Fatalf("unexpected service: %+v", res.Service)
		}
		if res.Service.Extra["http_title"] != "Fast" {
			t.Fatalf("unexpected extra: %+v", res.Service.Extra)
		}
	})

	t.Run("server-first-fallback-ssh", func(t *testing.T) {
		ip, port := serve(t, func(c net.Conn) {
			_, _ = c.Write([]byte("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n"))
			r := bufio.NewReader(c)
			_, _ = r.ReadString('\n')
		})
		o := opts()
		o.Rules = loadHTTPPortPack(t, port)

		res := TCP(context.Background(), ip, port, o, &HostInfo{})
		if res.Service.Name != "ssh" || res.Service.Product != "OpenSSH" || res.Service.Version != "8.9p1" {
			t.Fatalf("SSH fallback on http_port failed: %+v", res.Service)
		}
	})

	t.Run("tls-only-fallback", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "nginx/1.22.0")
		}))
		defer srv.Close()
		ip, port := hostPort(t, strings.TrimPrefix(srv.URL, "https://"))

		o := opts()
		o.ReadTimeout = 300 * time.Millisecond
		o.Rules = loadHTTPPortPack(t, port)

		res := TCP(context.Background(), ip, port, o, &HostInfo{})
		if res.Service.TLS == nil || res.Service.Name != "https" || res.Service.Product != "nginx" {
			t.Fatalf("TLS fallback on http_port failed: svc=%+v tls=%+v", res.Service, res.Service.TLS)
		}
	})
}
