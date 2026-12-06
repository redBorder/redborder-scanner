package fingerprint

import (
	"bufio"
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"redborder-scanner/internal/checks"
	"redborder-scanner/internal/netutil"
	"redborder-scanner/internal/report"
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
