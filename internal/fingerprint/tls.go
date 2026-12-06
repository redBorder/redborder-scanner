package fingerprint

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	"redborder-scanner/internal/checks"
	"redborder-scanner/internal/report"
)

var tlsVersionNames = map[uint16]string{
	tls.VersionTLS10: "TLS 1.0", tls.VersionTLS11: "TLS 1.1", tls.VersionTLS12: "TLS 1.2", tls.VersionTLS13: "TLS 1.3",
}

// handshake opens a TLS session with the given limits; nil on failure.
func (a *analyzer) handshake(minV, maxV uint16, suites []uint16) *tls.Conn {
	raw, err := a.dial()
	if err != nil {
		return nil
	}
	cfg := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // we inspect the certificate ourselves
		MinVersion:         minV,
		MaxVersion:         maxV,
		CipherSuites:       suites,
	}
	tc := tls.Client(raw, cfg)
	_ = tc.SetDeadline(time.Now().Add(a.o.ReadTimeout))
	if err := tc.Handshake(); err != nil {
		raw.Close()
		return nil
	}
	return tc
}

// tryTLS identifies a TLS service, inspects its certificate and protocol
// support and then looks for HTTP inside.
func (a *analyzer) tryTLS() bool {
	tc := a.handshake(tls.VersionTLS10, tls.VersionTLS13, nil)
	if tc == nil {
		return false
	}
	st := tc.ConnectionState()
	info := &report.TLSInfo{
		Version: tlsVersionNames[st.Version],
		Cipher:  tls.CipherSuiteName(st.CipherSuite),
	}
	a.res.Service.TLS = info
	if len(st.PeerCertificates) > 0 {
		a.certificate(st.PeerCertificates[0], info)
	}
	a.httpOverTLS(tc)
	tc.Close()
	if n := a.res.Service.Name; n != "https" && n != "elasticsearch" && !strings.HasPrefix(n, "ssl/") {
		if n == "" {
			n = "unknown"
		}
		a.res.Service.Name = "ssl/" + n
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
	default:
		info.KeyType = fmt.Sprintf("%T", k)
	}
	info.SelfSigned = bytes.Equal(cert.RawIssuer, cert.RawSubject) && cert.CheckSignatureFrom(cert) == nil

	now := time.Now()
	switch {
	case now.After(cert.NotAfter):
		a.finding(checks.TLSCertExpired, fmt.Sprintf("Certificate %q expired on %s.", info.Subject, info.NotAfter))
	case cert.NotAfter.Sub(now) < 30*24*time.Hour:
		a.finding(checks.TLSCertExpiring, fmt.Sprintf("Certificate %q expires on %s.", info.Subject, info.NotAfter))
	}
	if info.SelfSigned {
		a.finding(checks.TLSCertSelfSigned, fmt.Sprintf("Subject and issuer are both %q.", info.Subject))
	}
	if info.KeyType == "RSA" && info.KeyBits < 2048 {
		a.finding(checks.TLSWeakKey, fmt.Sprintf("RSA key of %d bits.", info.KeyBits))
	}
	if strings.Contains(strings.ToUpper(info.SignatureAlgo), "SHA1") && !info.SelfSigned {
		a.finding(checks.TLSSHA1Signature, "Signature algorithm "+info.SignatureAlgo+".")
	}
	for _, n := range cert.DNSNames {
		if a.info.DNSName == "" && !strings.HasPrefix(n, "*") {
			a.info.DNSName = n
		}
	}
}

// Cipher suites that are only offered to test the server.
var (
	suites3DES = []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA}
	suitesRC4  = []uint16{tls.TLS_RSA_WITH_RC4_128_SHA, tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA, tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA}
)

// tlsProtocols tests deprecated protocol versions and weak ciphers, one
// handshake each.
func (a *analyzer) tlsProtocols() {
	if tc := a.handshake(tls.VersionTLS10, tls.VersionTLS10, nil); tc != nil {
		tc.Close()
		a.finding(checks.TLS10Enabled, "A TLS 1.0 handshake succeeded.")
	}
	if tc := a.handshake(tls.VersionTLS11, tls.VersionTLS11, nil); tc != nil {
		tc.Close()
		a.finding(checks.TLS11Enabled, "A TLS 1.1 handshake succeeded.")
	}
	if tc := a.handshake(tls.VersionTLS10, tls.VersionTLS12, suites3DES); tc != nil {
		name := tls.CipherSuiteName(tc.ConnectionState().CipherSuite)
		tc.Close()
		a.finding(checks.TLSSweet32, "Negotiated "+name+".")
	}
	if tc := a.handshake(tls.VersionTLS10, tls.VersionTLS12, suitesRC4); tc != nil {
		name := tls.CipherSuiteName(tc.ConnectionState().CipherSuite)
		tc.Close()
		a.finding(checks.TLSRC4, "Negotiated "+name+".")
	}
}
