package fingerprint

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"redborder-scanner/internal/checks"
	"redborder-scanner/internal/report"
)

var tlsVersionNames = map[uint16]string{
	tls.VersionTLS10: "TLS 1.0", tls.VersionTLS11: "TLS 1.1", tls.VersionTLS12: "TLS 1.2", tls.VersionTLS13: "TLS 1.3",
}

func (a *analyzer) tlsConfig(minV, maxV uint16, suites []uint16) *tls.Config {
	cfg := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // we inspect the certificate ourselves
		MinVersion:         minV,
		MaxVersion:         maxV,
		CipherSuites:       suites,
	}
	if a.o.Hostname != "" {
		if _, err := netip.ParseAddr(a.o.Hostname); err != nil {
			cfg.ServerName = a.o.Hostname
		}
	}
	return cfg
}

// handshake opens a TLS session with the given limits; nil on failure.
func (a *analyzer) handshake(minV, maxV uint16, suites []uint16) *tls.Conn {
	return a.handshakeWith(a.dial, minV, maxV, suites)
}

// handshakeWith dials using dialFn and performs a TLS handshake with the given limits.
func (a *analyzer) handshakeWith(dialFn func() (net.Conn, error), minV, maxV uint16, suites []uint16) *tls.Conn {
	if a.ctx.Err() != nil || dialFn == nil {
		return nil
	}
	raw, err := dialFn()
	if err != nil {
		return nil
	}
	tc := tls.Client(raw, a.tlsConfig(minV, maxV, suites))
	_ = tc.SetDeadline(time.Now().Add(a.o.ReadTimeout))
	if err := tc.HandshakeContext(a.ctx); err != nil {
		raw.Close()
		return nil
	}
	return tc
}

// inspectTLSConn records TLS connection metadata and inspects the leaf certificate.
func (a *analyzer) inspectTLSConn(tc *tls.Conn) {
	st := tc.ConnectionState()
	info := &report.TLSInfo{
		Version: tlsVersionNames[st.Version],
		Cipher:  tls.CipherSuiteName(st.CipherSuite),
	}
	a.res.Service.TLS = info
	if len(st.PeerCertificates) > 0 {
		a.certificate(st.PeerCertificates[0], info)
	}
}

// tryTLS identifies a TLS service, inspects its certificate and protocol
// support and then looks for HTTP inside.
func (a *analyzer) tryTLS() bool {
	tc := a.handshake(tls.VersionTLS10, tls.VersionTLS13, nil)
	if tc == nil {
		// Fall back to explicit legacy cipher suites (e.g. RSA key-exchange on
		// TLS 1.0/1.1/1.2) which modern Go disables when CipherSuites is nil.
		tc = a.handshake(tls.VersionTLS10, tls.VersionTLS12, suitesTLS1011)
	}
	if tc == nil {
		return false
	}
	a.inspectTLSConn(tc)
	gotHTTP := a.httpOverTLS(tc)
	tc.Close()
	probeMatched := false
	if !gotHTTP {
		probeMatched = a.runHTTPProbes(true, nil, nil)
	}
	if !gotHTTP && !probeMatched {
		if n := a.res.Service.Name; n != "https" && !strings.HasPrefix(n, "ssl/") {
			if n == "" {
				n = "unknown"
			}
			a.res.Service.Name = "ssl/" + n
		}
	}
	a.tlsProtocols()
	return true
}

func (a *analyzer) certificate(cert *x509.Certificate, info *report.TLSInfo) {
	info.Subject = cert.Subject.String()
	info.Issuer = cert.Issuer.String()
	info.SANs = append(info.SANs, cert.DNSNames...)
	for _, ip := range cert.IPAddresses {
		info.SANs = append(info.SANs, ip.String())
	}
	info.NotBefore = cert.NotBefore.UTC().Format(time.RFC3339)
	info.NotAfter = cert.NotAfter.UTC().Format(time.RFC3339)
	info.SignatureAlgo = cert.SignatureAlgorithm.String()
	switch k := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		info.KeyType, info.KeyBits = "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		info.KeyType, info.KeyBits = "ECDSA", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		info.KeyType, info.KeyBits = "Ed25519", 256
	default:
		info.KeyType = fmt.Sprintf("%T", k)
	}
	info.SelfSigned = bytes.Equal(cert.RawIssuer, cert.RawSubject) &&
		(cert.CheckSignatureFrom(cert) == nil || cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil)

	tlsCfg := a.pack().Crypto.TLS
	expiringDays := tlsCfg.ExpiringDays
	if expiringDays <= 0 {
		expiringDays = 30
	}
	minRSABits := tlsCfg.MinRSABits
	if minRSABits <= 0 {
		minRSABits = 2048
	}
	minECDSABits := tlsCfg.MinECDSABits
	if minECDSABits <= 0 {
		minECDSABits = 256
	}

	now := time.Now()
	if now.Before(cert.NotBefore) {
		a.finding(checks.TLSCertNotYetValid, fmt.Sprintf("Certificate %q is not valid before %s.", info.Subject, info.NotBefore))
	}
	switch {
	case now.After(cert.NotAfter):
		a.finding(checks.TLSCertExpired, fmt.Sprintf("Certificate %q expired on %s.", info.Subject, info.NotAfter))
	case cert.NotAfter.Sub(now) < time.Duration(expiringDays)*24*time.Hour:
		a.finding(checks.TLSCertExpiring, fmt.Sprintf("Certificate %q expires on %s.", info.Subject, info.NotAfter))
	}
	if info.SelfSigned {
		a.finding(checks.TLSCertSelfSigned, fmt.Sprintf("Subject and issuer are both %q.", info.Subject))
	}
	if info.KeyType == "RSA" && info.KeyBits < minRSABits {
		a.finding(checks.TLSWeakKey, fmt.Sprintf("RSA key of %d bits.", info.KeyBits))
	}
	if info.KeyType == "ECDSA" && info.KeyBits > 0 && info.KeyBits < minECDSABits {
		a.finding(checks.TLSWeakKey, fmt.Sprintf("ECDSA key of %d bits.", info.KeyBits))
	}
	sigUpper := strings.ToUpper(info.SignatureAlgo)
	if strings.Contains(sigUpper, "MD5") {
		a.finding(checks.TLSMD5Signature, "Signature algorithm "+info.SignatureAlgo+".")
	}
	if strings.Contains(sigUpper, "SHA1") && !info.SelfSigned {
		a.finding(checks.TLSSHA1Signature, "Signature algorithm "+info.SignatureAlgo+".")
	}
	for _, n := range cert.DNSNames {
		if a.info.DNSName == "" && !strings.HasPrefix(n, "*") {
			a.info.DNSName = n
		}
	}
}

// Cipher suites offered to test legacy protocol versions and weak ciphers.
var (
	suitesTLS1011 = buildLegacyTLS1011Suites()
	suites3DES    = []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA}
	suitesRC4     = []uint16{tls.TLS_RSA_WITH_RC4_128_SHA, tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA, tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA}
)

func buildLegacyTLS1011Suites() []uint16 {
	seen := map[uint16]bool{}
	var out []uint16
	add := func(id uint16) {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, list := range [][]*tls.CipherSuite{tls.CipherSuites(), tls.InsecureCipherSuites()} {
		for _, cs := range list {
			for _, v := range cs.SupportedVersions {
				if v == tls.VersionTLS10 || v == tls.VersionTLS11 {
					add(cs.ID)
					break
				}
			}
		}
	}
	for _, id := range []uint16{
		tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
		tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
		tls.TLS_RSA_WITH_AES_128_CBC_SHA,
		tls.TLS_RSA_WITH_AES_256_CBC_SHA,
		tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
		tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
		tls.TLS_RSA_WITH_RC4_128_SHA,
		tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA,
		tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA,
	} {
		add(id)
	}
	return out
}

// tlsProtocols tests deprecated protocol versions and weak ciphers in parallel.
func (a *analyzer) tlsProtocols() {
	a.tlsProtocolsWith(a.dial)
}

func (a *analyzer) tlsProtocolsWith(dialFn func() (net.Conn, error)) {
	if a.ctx.Err() != nil || dialFn == nil {
		return
	}
	type probeHit struct {
		id string
		ev string
	}
	var hits [4]probeHit
	var wg sync.WaitGroup

	probes := [4]struct {
		minV, maxV uint16
		suites     []uint16
		checkID    string
		fixedEv    string
	}{
		{tls.VersionTLS10, tls.VersionTLS10, suitesTLS1011, checks.TLS10Enabled, "A TLS 1.0 handshake succeeded."},
		{tls.VersionTLS11, tls.VersionTLS11, suitesTLS1011, checks.TLS11Enabled, "A TLS 1.1 handshake succeeded."},
		{tls.VersionTLS10, tls.VersionTLS12, suites3DES, checks.TLSSweet32, ""},
		{tls.VersionTLS10, tls.VersionTLS12, suitesRC4, checks.TLSRC4, ""},
	}

	for i, p := range probes {
		wg.Add(1)
		go func(idx int, minV, maxV uint16, suites []uint16, checkID, fixedEv string) {
			defer wg.Done()
			if a.ctx.Err() != nil {
				return
			}
			tc := a.handshakeWith(dialFn, minV, maxV, suites)
			if tc == nil {
				return
			}
			ev := fixedEv
			if ev == "" {
				ev = "Negotiated " + tls.CipherSuiteName(tc.ConnectionState().CipherSuite) + "."
			}
			tc.Close()
			hits[idx] = probeHit{id: checkID, ev: ev}
		}(i, p.minV, p.maxV, p.suites, p.checkID, p.fixedEv)
	}
	wg.Wait()

	for _, h := range hits {
		if h.id != "" {
			a.finding(h.id, h.ev)
		}
	}
}
