package fingerprint

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"redborder-scanner/internal/checks"
	"redborder-scanner/internal/report"
)

func buildSSHKexInit(kex, hostKeys, ciphers, macs string) []byte {
	payload := []byte{20} // SSH_MSG_KEXINIT
	payload = append(payload, make([]byte, 16)...)
	for _, l := range []string{
		kex, hostKeys,
		ciphers, ciphers,
		macs, macs,
		"none", "none",
		"", "",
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
	return append(append(pkt, payload...), make([]byte, pad)...)
}

func makeEd25519SelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ed25519.test.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"ed25519.test.local"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func makeECDSASelfSignedCert(t *testing.T, curve elliptic.Curve) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "ecdsa.test.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"ecdsa.test.local"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func upgradeServerTLS(c net.Conn, cfg *tls.Config) {
	tc := tls.Server(c, cfg)
	if err := tc.Handshake(); err != nil {
		return
	}
	defer tc.Close()
	buf := make([]byte, 64)
	_ = tc.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	_, _ = tc.Read(buf)
}

// ---------------------------------------------------------------------
// 1. STARTTLS Inspection (ISS-23)
// ---------------------------------------------------------------------

func TestStartTLSSMTP(t *testing.T) {
	cert := makeSelfSignedCert(t, 2048, time.Now().Add(-time.Hour), time.Now().Add(365*24*time.Hour), x509.SHA256WithRSA)
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS12,
	}

	ip, port := serve(t, func(c net.Conn) {
		_, _ = c.Write([]byte("220-mail.example.local ESMTP Postfix\r\n"))
		time.Sleep(10 * time.Millisecond)
		_, _ = c.Write([]byte("220 Ready\r\n"))
		r := bufio.NewReader(c)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			up := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(up, "EHLO"):
				_, _ = c.Write([]byte("250-mail.example.local\r\n250-SIZE 10240000\r\n250 STARTTLS\r\n"))
			case up == "STARTTLS":
				_, _ = c.Write([]byte("220 2.0.0 Ready to start TLS\r\n"))
				upgradeServerTLS(c, tlsCfg)
				return
			default:
				return
			}
		}
	})

	res := TCP(context.Background(), ip, port, opts(), &HostInfo{})
	if res.Service.Name != "smtp" {
		t.Fatalf("expected smtp, got %+v", res.Service)
	}
	if res.Service.TLS == nil || res.Service.Extra["starttls"] != "true" {
		t.Fatalf("expected STARTTLS inspection, tls=%+v extra=%v", res.Service.TLS, res.Service.Extra)
	}
	if !hasFinding(res.Findings, checks.TLSCertSelfSigned) {
		t.Fatalf("expected TLSCertSelfSigned from SMTP STARTTLS cert, got %+v", res.Findings)
	}
	if !hasFinding(res.Findings, checks.TLS10Enabled) {
		t.Fatalf("expected TLS10Enabled from SMTP STARTTLS server supporting TLS 1.0, got %+v", res.Findings)
	}
}

func TestStartTLSFTP(t *testing.T) {
	cert := makeSelfSignedCert(t, 2048, time.Now().Add(-time.Hour), time.Now().Add(365*24*time.Hour), x509.SHA256WithRSA)
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}}

	ip, port := serve(t, func(c net.Conn) {
		_, _ = c.Write([]byte("220 (vsFTPd 3.0.5)\r\n"))
		r := bufio.NewReader(c)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			up := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case up == "FEAT":
				_, _ = c.Write([]byte("211-Features:\r\n AUTH TLS\r\n PBSZ\r\n PROT\r\n211 End\r\n"))
			case strings.HasPrefix(up, "USER "):
				_, _ = c.Write([]byte("331 Please specify the password.\r\n"))
			case strings.HasPrefix(up, "PASS "):
				_, _ = c.Write([]byte("230 Login successful.\r\n"))
			case up == "AUTH TLS":
				_, _ = c.Write([]byte("234 Proceed with negotiation.\r\n"))
				upgradeServerTLS(c, tlsCfg)
				return
			case up == "QUIT":
				_, _ = c.Write([]byte("221 Goodbye.\r\n"))
				return
			default:
				_, _ = c.Write([]byte("500 Unknown command.\r\n"))
			}
		}
	})

	res := TCP(context.Background(), ip, port, opts(), &HostInfo{})
	if res.Service.Name != "ftp" {
		t.Fatalf("expected ftp, got %+v", res.Service)
	}
	if res.Service.TLS == nil || res.Service.Extra["starttls"] != "true" {
		t.Fatalf("expected FTP STARTTLS inspection, tls=%+v extra=%v", res.Service.TLS, res.Service.Extra)
	}
	if !hasFinding(res.Findings, checks.FTPAnonymous) {
		t.Fatalf("expected FTPAnonymous not broken by AUTH TLS, got %+v", res.Findings)
	}
	if hasFinding(res.Findings, checks.FTPCleartext) {
		t.Fatalf("unexpected FTPCleartext when AUTH TLS is supported")
	}
	if !hasFinding(res.Findings, checks.TLSCertSelfSigned) {
		t.Fatalf("expected TLSCertSelfSigned from FTP AUTH TLS cert, got %+v", res.Findings)
	}

	// Also verify fallback to a fresh connection when AUTH TLS is rejected after login (503).
	ip2, port2 := serve(t, func(c net.Conn) {
		_, _ = c.Write([]byte("220 (vsFTPd 3.0.5)\r\n"))
		r := bufio.NewReader(c)
		loggedIn := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			up := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case up == "FEAT":
				_, _ = c.Write([]byte("211-Features:\r\n AUTH TLS\r\n211 End\r\n"))
			case strings.HasPrefix(up, "USER "):
				_, _ = c.Write([]byte("230 Login successful.\r\n"))
				loggedIn = true
			case up == "AUTH TLS":
				if loggedIn {
					_, _ = c.Write([]byte("503 Already logged in.\r\n"))
					continue
				}
				_, _ = c.Write([]byte("234 Proceed with negotiation.\r\n"))
				upgradeServerTLS(c, tlsCfg)
				return
			case up == "QUIT":
				_, _ = c.Write([]byte("221 Goodbye.\r\n"))
				return
			}
		}
	})
	res2 := TCP(context.Background(), ip2, port2, opts(), &HostInfo{})
	if res2.Service.TLS == nil || res2.Service.Extra["starttls"] != "true" || !hasFinding(res2.Findings, checks.FTPAnonymous) {
		t.Fatalf("FTP fresh-conn AUTH TLS fallback failed: svc=%+v findings=%+v", res2.Service, res2.Findings)
	}
}

func TestStartTLSIMAP(t *testing.T) {
	cert := makeSelfSignedCert(t, 2048, time.Now().Add(-time.Hour), time.Now().Add(365*24*time.Hour), x509.SHA256WithRSA)
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}}

	ip, port := serve(t, func(c net.Conn) {
		_, _ = c.Write([]byte("* OK [CAPABILITY IMAP4rev1 STARTTLS] Dovecot ready.\r\n"))
		r := bufio.NewReader(c)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			fields := strings.Fields(strings.TrimSpace(line))
			if len(fields) < 2 {
				return
			}
			tag, cmd := fields[0], strings.ToUpper(fields[1])
			switch cmd {
			case "CAPABILITY":
				_, _ = c.Write([]byte("* CAPABILITY IMAP4rev1 LITERAL+ STARTTLS LOGINDISABLED\r\n" + tag + " OK Pre-login capabilities listed.\r\n"))
			case "STARTTLS":
				_, _ = c.Write([]byte(tag + " OK Begin TLS negotiation now.\r\n"))
				upgradeServerTLS(c, tlsCfg)
				return
			default:
				return
			}
		}
	})

	res := TCP(context.Background(), ip, port, opts(), &HostInfo{})
	if res.Service.Name != "imap" {
		t.Fatalf("expected imap, got %+v", res.Service)
	}
	if res.Service.TLS == nil || res.Service.Extra["starttls"] != "true" {
		t.Fatalf("expected IMAP STARTTLS inspection, tls=%+v extra=%v", res.Service.TLS, res.Service.Extra)
	}
	if !hasFinding(res.Findings, checks.TLSCertSelfSigned) {
		t.Fatalf("expected TLSCertSelfSigned from IMAP STARTTLS cert, got %+v", res.Findings)
	}
}

func TestStartTLSPOP3(t *testing.T) {
	cert := makeSelfSignedCert(t, 2048, time.Now().Add(-time.Hour), time.Now().Add(365*24*time.Hour), x509.SHA256WithRSA)
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}}

	ip, port := serve(t, func(c net.Conn) {
		_, _ = c.Write([]byte("+OK Dovecot ready.\r\n"))
		r := bufio.NewReader(c)
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		if strings.ToUpper(strings.TrimSpace(line)) == "STLS" {
			_, _ = c.Write([]byte("+OK Begin TLS negotiation now.\r\n"))
			upgradeServerTLS(c, tlsCfg)
		}
	})

	res := TCP(context.Background(), ip, port, opts(), &HostInfo{})
	if res.Service.Name != "pop3" {
		t.Fatalf("expected pop3, got %+v", res.Service)
	}
	if res.Service.TLS == nil || res.Service.Extra["starttls"] != "true" {
		t.Fatalf("expected POP3 STARTTLS inspection, tls=%+v extra=%v", res.Service.TLS, res.Service.Extra)
	}
	if !hasFinding(res.Findings, checks.TLSCertSelfSigned) {
		t.Fatalf("expected TLSCertSelfSigned from POP3 STLS cert, got %+v", res.Findings)
	}
}

func TestPostgreSQLStartTLSAndNoSSL(t *testing.T) {
	wantReq := []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}

	t.Run("ssl-supported", func(t *testing.T) {
		cert := makeSelfSignedCert(t, 2048, time.Now().Add(-time.Hour), time.Now().Add(365*24*time.Hour), x509.SHA256WithRSA)
		tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}}
		ip, port := serve(t, func(c net.Conn) {
			buf := make([]byte, 8)
			if _, err := io.ReadFull(c, buf); err != nil {
				return
			}
			if string(buf) != string(wantReq) {
				return
			}
			_, _ = c.Write([]byte{'S'})
			upgradeServerTLS(c, tlsCfg)
		})
		a := &analyzer{ctx: context.Background(), ip: ip, port: port, o: opts(), info: &HostInfo{}}
		a.res.Service = report.Service{Port: port, Protocol: "tcp"}
		if !a.postgresql() {
			t.Fatal("expected postgresql() to return true for 'S'")
		}
		if a.res.Service.Name != "postgresql" || a.res.Service.Product != "PostgreSQL" {
			t.Fatalf("unexpected service: %+v", a.res.Service)
		}
		if a.res.Service.TLS == nil || a.res.Service.Extra["starttls"] != "true" {
			t.Fatalf("expected TLS inspection on PostgreSQL, tls=%+v extra=%v", a.res.Service.TLS, a.res.Service.Extra)
		}
		if !hasFinding(a.res.Findings, checks.TLSCertSelfSigned) {
			t.Fatalf("expected TLSCertSelfSigned from PostgreSQL cert, got %+v", a.res.Findings)
		}
	})

	t.Run("ssl-disabled", func(t *testing.T) {
		ip, port := serve(t, func(c net.Conn) {
			buf := make([]byte, 8)
			if _, err := io.ReadFull(c, buf); err != nil {
				return
			}
			if string(buf) == string(wantReq) {
				_, _ = c.Write([]byte{'N'})
			}
		})
		a := &analyzer{ctx: context.Background(), ip: ip, port: port, o: opts(), info: &HostInfo{}}
		a.res.Service = report.Service{Port: port, Protocol: "tcp"}
		if !a.postgresql() {
			t.Fatal("expected postgresql() to return true for 'N'")
		}
		if a.res.Service.Name != "postgresql" || a.res.Service.Product != "PostgreSQL" {
			t.Fatalf("unexpected service: %+v", a.res.Service)
		}
		if a.res.Service.Extra["ssl"] != "disabled" || a.res.Service.TLS != nil {
			t.Fatalf("unexpected ssl state: tls=%+v extra=%v", a.res.Service.TLS, a.res.Service.Extra)
		}
	})

	t.Run("non-postgresql", func(t *testing.T) {
		ip, port := serve(t, func(c net.Conn) {
			buf := make([]byte, 8)
			_, _ = io.ReadFull(c, buf)
			_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		})
		a := &analyzer{ctx: context.Background(), ip: ip, port: port, o: opts(), info: &HostInfo{}}
		a.res.Service = report.Service{Port: port, Protocol: "tcp"}
		if a.postgresql() {
			t.Fatal("expected postgresql() to return false for non-PostgreSQL response")
		}
	})
}

// ---------------------------------------------------------------------
// 2. Deeper TLS Checks (ISS-24)
// ---------------------------------------------------------------------

func TestTLSDeepChecks(t *testing.T) {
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

	t.Run("ed25519-key", func(t *testing.T) {
		cert := makeEd25519SelfSignedCert(t)
		res := serveTLS(t, cert)
		if res.Service.TLS == nil {
			t.Fatal("expected TLS info")
		}
		if res.Service.TLS.KeyType != "Ed25519" || res.Service.TLS.KeyBits != 256 {
			t.Fatalf("expected Ed25519/256, got %s/%d", res.Service.TLS.KeyType, res.Service.TLS.KeyBits)
		}
		if hasFinding(res.Findings, checks.TLSWeakKey) {
			t.Fatalf("unexpected TLSWeakKey for Ed25519: %+v", res.Findings)
		}
	})

	t.Run("weak-ecdsa-p224", func(t *testing.T) {
		cert := makeECDSASelfSignedCert(t, elliptic.P224())
		parsed, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		a := &analyzer{ctx: context.Background(), port: 443, o: opts(), info: &HostInfo{},
			res: Result{Service: report.Service{Port: 443, Protocol: "tcp"}}}
		info := &report.TLSInfo{}
		a.certificate(parsed, info)
		if info.KeyType != "ECDSA" || info.KeyBits != 224 {
			t.Fatalf("expected ECDSA/224, got %s/%d", info.KeyType, info.KeyBits)
		}
		if !hasFinding(a.res.Findings, checks.TLSWeakKey) {
			t.Fatalf("expected TLSWeakKey for P-224 ECDSA, got %+v", a.res.Findings)
		}
	})

	t.Run("md5-signature", func(t *testing.T) {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		synth := &x509.Certificate{
			Subject:            pkix.Name{CommonName: "md5.example.com"},
			Issuer:             pkix.Name{CommonName: "Legacy CA"},
			RawSubject:         []byte("subj"),
			RawIssuer:          []byte("iss"),
			NotBefore:          time.Now().Add(-time.Hour),
			NotAfter:           time.Now().Add(365 * 24 * time.Hour),
			SignatureAlgorithm: x509.MD5WithRSA,
			PublicKey:          pub,
		}
		a := &analyzer{ctx: context.Background(), port: 443, o: opts(), info: &HostInfo{},
			res: Result{Service: report.Service{Port: 443, Protocol: "tcp"}}}
		info := &report.TLSInfo{}
		a.certificate(synth, info)
		if !hasFinding(a.res.Findings, checks.TLSMD5Signature) {
			t.Fatalf("expected TLSMD5Signature (RBS-1110), got %+v", a.res.Findings)
		}
	})

	t.Run("not-yet-valid", func(t *testing.T) {
		cert := makeSelfSignedCert(t, 2048, time.Now().Add(48*time.Hour), time.Now().Add(365*24*time.Hour), x509.SHA256WithRSA)
		res := serveTLS(t, cert)
		if !hasFinding(res.Findings, checks.TLSCertNotYetValid) {
			t.Fatalf("expected TLSCertNotYetValid (RBS-1111), got %+v", res.Findings)
		}
	})
}

// ---------------------------------------------------------------------
// 3. Deeper SSH Checks & RFC 4253 Handling (ISS-24)
// ---------------------------------------------------------------------

func TestSSHSplitAndPreBanner(t *testing.T) {
	t.Run("split-banner", func(t *testing.T) {
		ip, port := serve(t, func(c net.Conn) {
			_, _ = c.Write([]byte("SSH-2.0-Open"))
			time.Sleep(30 * time.Millisecond)
			_, _ = c.Write([]byte("SSH_8.9p1 Ubuntu-3\r\n"))
			r := bufio.NewReader(c)
			_, _ = r.ReadString('\n')
			_, _ = c.Write(buildSSHKexInit(
				"curve25519-sha256,kex-strict-s-v00@openssh.com",
				"ssh-ed25519",
				"aes256-gcm@openssh.com",
				"hmac-sha2-256",
			))
			time.Sleep(50 * time.Millisecond)
		})
		res := TCP(context.Background(), ip, port, opts(), &HostInfo{})
		if res.Service.Name != "ssh" || res.Service.Product != "OpenSSH" || res.Service.Version != "8.9p1" {
			t.Fatalf("split banner failed: %+v", res.Service)
		}
		if res.Service.Extra["ssh_kex"] == "" {
			t.Fatalf("expected KEXINIT parsed after split banner, extra=%v", res.Service.Extra)
		}
	})

	t.Run("pre-banner-lines", func(t *testing.T) {
		ip, port := serve(t, func(c net.Conn) {
			_, _ = c.Write([]byte("Authorized access only\r\nSSH-2.0-OpenSSH_9.2p1\r\n"))
			r := bufio.NewReader(c)
			_, _ = r.ReadString('\n')
			_, _ = c.Write(buildSSHKexInit(
				"curve25519-sha256,kex-strict-s-v00@openssh.com",
				"ssh-ed25519",
				"aes256-gcm@openssh.com",
				"hmac-sha2-256",
			))
			time.Sleep(50 * time.Millisecond)
		})
		res := TCP(context.Background(), ip, port, opts(), &HostInfo{})
		if res.Service.Name != "ssh" || res.Service.Product != "OpenSSH" || res.Service.Version != "9.2p1" {
			t.Fatalf("pre-banner SSH failed: %+v", res.Service)
		}
		if res.Service.Extra["ssh_kex"] == "" {
			t.Fatalf("expected KEXINIT parsed after pre-banner, extra=%v", res.Service.Extra)
		}
	})
}

func TestSSHWeakCiphersAndTerrapin(t *testing.T) {
	runSSH := func(t *testing.T, kex, ciphers, macs string) Result {
		t.Helper()
		ip, port := serve(t, func(c net.Conn) {
			_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.0\r\n"))
			r := bufio.NewReader(c)
			_, _ = r.ReadString('\n')
			_, _ = c.Write(buildSSHKexInit(kex, "ssh-ed25519", ciphers, macs))
			time.Sleep(50 * time.Millisecond)
		})
		return TCP(context.Background(), ip, port, opts(), &HostInfo{})
	}

	t.Run("weak-non-cbc-ciphers", func(t *testing.T) {
		res := runSSH(t,
			"curve25519-sha256,kex-strict-s-v00@openssh.com",
			"aes128-ctr,arcfour128,none",
			"hmac-sha2-256",
		)
		if !hasFinding(res.Findings, checks.SSHWeakCiphers) {
			t.Fatalf("expected SSHWeakCiphers (RBS-1205), got %+v", res.Findings)
		}
		if hasFinding(res.Findings, checks.SSHCBCCiphers) {
			t.Fatalf("unexpected SSHCBCCiphers for non-CBC ciphers: %+v", res.Findings)
		}
	})

	t.Run("terrapin-chacha-vulnerable", func(t *testing.T) {
		res := runSSH(t,
			"curve25519-sha256",
			"chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
			"hmac-sha2-256",
		)
		if !hasFinding(res.Findings, checks.SSHTerrapin) {
			t.Fatalf("expected SSHTerrapin (RBS-1206) for ChaCha20 without kex-strict, got %+v", res.Findings)
		}
	})

	t.Run("terrapin-cbc-etm-vulnerable", func(t *testing.T) {
		res := runSSH(t,
			"curve25519-sha256",
			"aes128-cbc,aes256-ctr",
			"hmac-sha2-256-etm@openssh.com",
		)
		if !hasFinding(res.Findings, checks.SSHTerrapin) {
			t.Fatalf("expected SSHTerrapin (RBS-1206) for CBC+EtM without kex-strict, got %+v", res.Findings)
		}
	})

	t.Run("terrapin-safe-with-strict-kex", func(t *testing.T) {
		res := runSSH(t,
			"curve25519-sha256,kex-strict-s-v00@openssh.com",
			"chacha20-poly1305@openssh.com,aes128-cbc",
			"hmac-sha2-256-etm@openssh.com",
		)
		if hasFinding(res.Findings, checks.SSHTerrapin) {
			t.Fatalf("unexpected SSHTerrapin when kex-strict-s-v00@openssh.com is offered: %+v", res.Findings)
		}
	})
}

// ---------------------------------------------------------------------
// 4. HTTP Redirect-Aware Cleartext Login Check (ISS-24)
// ---------------------------------------------------------------------

func TestHTTPRedirectCleartextLogin(t *testing.T) {
	t.Run("redirect-to-http-login", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" {
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			if r.URL.Path == "/login" {
				_, _ = w.Write([]byte(`<html><form><input type="password" name="pw"></form></html>`))
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()
		ip, port := hostPort(t, strings.TrimPrefix(srv.URL, "http://"))
		res := TCP(context.Background(), ip, port, opts(), &HostInfo{})
		var found bool
		for _, f := range res.Findings {
			if f.CheckID == checks.HTTPCleartextLogin {
				found = true
				if !strings.Contains(f.Evidence, "/login") {
					t.Fatalf("expected /login in evidence, got %q", f.Evidence)
				}
			}
		}
		if !found {
			t.Fatalf("expected HTTPCleartextLogin (RBS-1502) after redirect to /login, got %+v", res.Findings)
		}
	})

	t.Run("redirect-to-https-no-finding", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "https://example.local/login")
			w.WriteHeader(http.StatusMovedPermanently)
			// Even if fallback body contains a password input, HTTPS redirect must not flag.
			_, _ = w.Write([]byte(`<form><input type="password"></form>`))
		}))
		defer srv.Close()
		ip, port := hostPort(t, strings.TrimPrefix(srv.URL, "http://"))
		res := TCP(context.Background(), ip, port, opts(), &HostInfo{})
		if hasFinding(res.Findings, checks.HTTPCleartextLogin) {
			t.Fatalf("unexpected HTTPCleartextLogin when / redirects to https://: %+v", res.Findings)
		}
	})

	t.Run("cross-host-redirect-not-followed", func(t *testing.T) {
		var externalHits atomic.Int32
		extSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			externalHits.Add(1)
			_, _ = w.Write([]byte(`<form><input type="password"></form>`))
		}))
		defer extSrv.Close()

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, extSrv.URL+"/login", http.StatusFound)
		}))
		defer srv.Close()

		ip, port := hostPort(t, strings.TrimPrefix(srv.URL, "http://"))
		res := TCP(context.Background(), ip, port, opts(), &HostInfo{})
		if externalHits.Load() != 0 {
			t.Fatalf("cross-host/port redirect was followed (%d hits)", externalHits.Load())
		}
		if hasFinding(res.Findings, checks.HTTPCleartextLogin) {
			t.Fatalf("unexpected HTTPCleartextLogin on cross-host redirect: %+v", res.Findings)
		}
	})
}

// ---------------------------------------------------------------------
// 5. Native MongoDB Probe & BSON Safety (ISS-25)
// ---------------------------------------------------------------------

func encodeTestBSON(fields []struct {
	key string
	val any
}) []byte {
	var body []byte
	for _, f := range fields {
		switch v := f.val.(type) {
		case float64:
			body = append(body, 0x01)
			body = append(body, f.key...)
			body = append(body, 0)
			var b [8]byte
			binary.LittleEndian.PutUint64(b[:], math.Float64bits(v))
			body = append(body, b[:]...)
		case string:
			body = append(body, 0x02)
			body = append(body, f.key...)
			body = append(body, 0)
			var l [4]byte
			binary.LittleEndian.PutUint32(l[:], uint32(len(v)+1))
			body = append(body, l[:]...)
			body = append(body, v...)
			body = append(body, 0)
		case bool:
			body = append(body, 0x08)
			body = append(body, f.key...)
			body = append(body, 0)
			if v {
				body = append(body, 1)
			} else {
				body = append(body, 0)
			}
		case int32:
			body = append(body, 0x10)
			body = append(body, f.key...)
			body = append(body, 0)
			var b [4]byte
			binary.LittleEndian.PutUint32(b[:], uint32(v))
			body = append(body, b[:]...)
		}
	}
	total := 4 + len(body) + 1
	out := make([]byte, 4, total)
	binary.LittleEndian.PutUint32(out, uint32(total))
	out = append(out, body...)
	out = append(out, 0)
	return out
}

func writeTestMongoReply(c net.Conn, reqID int32, doc []byte) {
	msgLen := 16 + 4 + 1 + len(doc)
	pkt := make([]byte, 21+len(doc))
	binary.LittleEndian.PutUint32(pkt[0:4], uint32(msgLen))
	binary.LittleEndian.PutUint32(pkt[4:8], uint32(reqID+100))
	binary.LittleEndian.PutUint32(pkt[8:12], uint32(reqID))
	binary.LittleEndian.PutUint32(pkt[12:16], 2013) // OP_MSG
	binary.LittleEndian.PutUint32(pkt[16:20], 0)    // flagBits
	pkt[20] = 0                                      // section kind 0
	copy(pkt[21:], doc)
	_, _ = c.Write(pkt)
}

func serveMockMongo(t *testing.T, version string, allowListDB bool) (net.Addr, func(c net.Conn)) {
	t.Helper()
	handler := func(c net.Conn) {
		for {
			hdr := make([]byte, 16)
			if _, err := io.ReadFull(c, hdr); err != nil {
				return
			}
			msgLen := int(int32(binary.LittleEndian.Uint32(hdr[0:4])))
			reqID := int32(binary.LittleEndian.Uint32(hdr[4:8]))
			if msgLen < 21 || msgLen > 1<<20 {
				return
			}
			rest := make([]byte, msgLen-16)
			if _, err := io.ReadFull(c, rest); err != nil {
				return
			}
			doc := parseBSONTopLevel(rest[5:])
			switch {
			case doc["hello"] != nil:
				writeTestMongoReply(c, reqID, encodeTestBSON([]struct {
					key string
					val any
				}{
					{"isWritablePrimary", true},
					{"maxWireVersion", int32(17)},
					{"ok", float64(1)},
				}))
			case doc["buildInfo"] != nil:
				writeTestMongoReply(c, reqID, encodeTestBSON([]struct {
					key string
					val any
				}{
					{"version", version},
					{"ok", float64(1)},
				}))
			case doc["listDatabases"] != nil:
				if allowListDB {
					writeTestMongoReply(c, reqID, encodeTestBSON([]struct {
						key string
						val any
					}{
						{"ok", float64(1)},
					}))
				} else {
					writeTestMongoReply(c, reqID, encodeTestBSON([]struct {
						key string
						val any
					}{
						{"ok", float64(0)},
						{"errmsg", "command listDatabases requires authentication"},
						{"code", int32(13)},
					}))
				}
			default:
				return
			}
		}
	}
	return nil, handler
}

func TestMongoDBProbes(t *testing.T) {
	t.Run("unauthenticated", func(t *testing.T) {
		_, h := serveMockMongo(t, "6.0.12", true)
		ip, port := serve(t, h)
		a := &analyzer{ctx: context.Background(), ip: ip, port: port, o: opts(), info: &HostInfo{}}
		a.res.Service = report.Service{Port: port, Protocol: "tcp"}
		if !a.mongodb() {
			t.Fatal("expected mongodb() to return true")
		}
		if a.res.Service.Name != "mongodb" || a.res.Service.Product != "MongoDB" || a.res.Service.Version != "6.0.12" {
			t.Fatalf("unexpected mongodb service: %+v", a.res.Service)
		}
		if len(a.res.Service.CPE) == 0 || a.res.Service.CPE[0] != makeCPE("a", "mongodb", "mongodb", "6.0.12") {
			t.Fatalf("unexpected mongodb CPE: %+v", a.res.Service.CPE)
		}
		if !hasFinding(a.res.Findings, checks.MongoDBNoAuth) {
			t.Fatalf("expected MongoDBNoAuth (RBS-1305), got %+v", a.res.Findings)
		}
	})

	t.Run("authenticated", func(t *testing.T) {
		_, h := serveMockMongo(t, "7.0.4", false)
		ip, port := serve(t, h)
		a := &analyzer{ctx: context.Background(), ip: ip, port: port, o: opts(), info: &HostInfo{}}
		a.res.Service = report.Service{Port: port, Protocol: "tcp"}
		if !a.mongodb() {
			t.Fatal("expected mongodb() to return true for authenticated instance")
		}
		if a.res.Service.Name != "mongodb" || a.res.Service.Version != "7.0.4" {
			t.Fatalf("unexpected mongodb service: %+v", a.res.Service)
		}
		if hasFinding(a.res.Findings, checks.MongoDBNoAuth) {
			t.Fatalf("unexpected MongoDBNoAuth when listDatabases returned ok=0: %+v", a.res.Findings)
		}
	})

	t.Run("nested-bson-types", func(t *testing.T) {
		// Verify embedded doc (0x03), array (0x04), and UTC datetime (0x09) are skipped cleanly before "version".
		sub := encodeBSONDoc(bsonString("running", "OpenSSL 3.0"))
		var body []byte
		body = append(body, 0x03)
		body = append(body, "openssl\x00"...)
		body = append(body, sub...)
		body = append(body, 0x04)
		body = append(body, "versionArray\x00"...)
		body = append(body, encodeBSONDoc(bsonInt32("0", 7), bsonInt32("1", 0))...)
		body = append(body, 0x09)
		body = append(body, "localTime\x00"...)
		body = append(body, 0, 0, 0, 0, 0, 0, 0, 0)
		body = append(body, bsonString("version", "7.0.8")...)
		body = append(body, bsonInt32("ok", 1)...)
		doc := encodeBSONDoc(body)
		parsed := parseBSONTopLevel(doc)
		if parsed["version"] != "7.0.8" || !bsonOK(parsed) {
			t.Fatalf("failed to parse fields after nested BSON types: %+v", parsed)
		}
	})

	t.Run("malformed-bson-no-panic", func(t *testing.T) {
		cases := [][]byte{
			nil,
			{},
			{0x01, 0x02},
			{0xff, 0xff, 0xff, 0xff, 0x00},             // negative docLen
			{0x7f, 0xff, 0xff, 0x7f, 0x00},             // huge docLen
			{0x05, 0x00, 0x00, 0x00, 0x01},             // missing trailing NUL
			{0x08, 0x00, 0x00, 0x00, 0x02, 'a', 'b', 0}, // string missing key NUL
			{0x0d, 0x00, 0x00, 0x00, 0x02, 'a', 0, 0xff, 0xff, 0xff, 0x7f, 0x00, 0x00}, // huge string len
			{0x0c, 0x00, 0x00, 0x00, 0x02, 'a', 0, 0x00, 0x00, 0x00, 0x00, 0x00},       // zero string len
			{0x0c, 0x00, 0x00, 0x00, 0x03, 'a', 0, 0x01, 0x00, 0x00, 0x00, 0x00},       // tiny subdoc len
			{0x09, 0x00, 0x00, 0x00, 0x10, 'a', 0, 0x01, 0x00},                         // truncated int32
			{0x09, 0x00, 0x00, 0x00, 0x01, 'a', 0, 0x01, 0x00},                         // truncated double
			{0x0a, 0x00, 0x00, 0x00, 0x05, 'a', 0, 0xff, 0xff, 0x00},                   // truncated binary
			{0x09, 0x00, 0x00, 0x00, 0x0b, 'a', 0, 'x', 0x00},                          // truncated regex
			{0x08, 0x00, 0x00, 0x00, 0x55, 'a', 0, 0x00},                               // unknown BSON type
		}
		for i, c := range cases {
			t.Run(fmt.Sprintf("case-%d", i), func(t *testing.T) {
				_ = parseBSONTopLevel(c)
			})
		}
	})
}

func TestTLSProtocolsParallelAndDeterministic(t *testing.T) {
	cert := makeSelfSignedCert(t, 2048, time.Now().Add(-time.Hour), time.Now().Add(365*24*time.Hour), x509.SHA256WithRSA)
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS10,
		MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
			tls.TLS_RSA_WITH_RC4_128_SHA,
		},
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			// Reverse-order delays so later probes finish before earlier probes:
			// sequential total >= 920ms; parallel max ~260ms.
			delay := 200 * time.Millisecond
			switch {
			case len(chi.SupportedVersions) == 1 && chi.SupportedVersions[0] == tls.VersionTLS10:
				delay = 260 * time.Millisecond
			case len(chi.SupportedVersions) == 1 && chi.SupportedVersions[0] == tls.VersionTLS11:
				delay = 240 * time.Millisecond
			case slices.Contains(chi.CipherSuites, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA):
				delay = 220 * time.Millisecond
			case slices.Contains(chi.CipherSuites, tls.TLS_RSA_WITH_RC4_128_SHA):
				delay = 200 * time.Millisecond
			}
			time.Sleep(delay)
			return &cert, nil
		},
	}

	ip, port := serve(t, func(c net.Conn) {
		tc := tls.Server(c, tlsCfg)
		if err := tc.Handshake(); err != nil {
			return
		}
		_ = tc.Close()
	})

	a := &analyzer{
		ctx:  context.Background(),
		ip:   ip,
		port: port,
		o:    opts(),
		info: &HostInfo{},
		res:  Result{Service: report.Service{Port: port, Protocol: "tcp"}},
	}

	start := time.Now()
	a.tlsProtocolsWith(a.dial)
	elapsed := time.Since(start)

	if elapsed >= 500*time.Millisecond {
		t.Fatalf("tlsProtocolsWith took %v, want < 500ms (probes did not run in parallel)", elapsed)
	}

	wantOrder := []string{
		checks.TLS10Enabled,
		checks.TLS11Enabled,
		checks.TLSSweet32,
		checks.TLSRC4,
	}
	if len(a.res.Findings) != len(wantOrder) {
		t.Fatalf("expected %d findings %v, got %d: %+v", len(wantOrder), wantOrder, len(a.res.Findings), a.res.Findings)
	}
	for i, want := range wantOrder {
		if a.res.Findings[i].CheckID != want {
			t.Fatalf("finding[%d] = %s, want %s (full order: %+v)", i, a.res.Findings[i].CheckID, want, a.res.Findings)
		}
	}
}
