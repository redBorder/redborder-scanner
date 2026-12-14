package fingerprint

import (
	"bytes"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"time"
)

// upgradeStartTLS upgrades an already-negotiated plaintext connection to TLS,
// inspects the peer certificate, marks Extra["starttls"]="true", and probes
// legacy TLS protocol/cipher support when dialUpgrade is provided.
func (a *analyzer) upgradeStartTLS(c net.Conn, dialUpgrade func() (net.Conn, error)) bool {
	if a.ctx.Err() != nil {
		return false
	}
	tc := tls.Client(c, a.tlsConfig(tls.VersionTLS10, tls.VersionTLS13, nil))
	_ = tc.SetDeadline(time.Now().Add(a.o.ReadTimeout))
	if err := tc.HandshakeContext(a.ctx); err != nil {
		if dialUpgrade == nil {
			return false
		}
		tc = a.handshakeWith(dialUpgrade, tls.VersionTLS10, tls.VersionTLS12, suitesTLS1011)
		if tc == nil {
			return false
		}
	}
	a.inspectTLSConn(tc)
	_ = tc.Close()
	if a.res.Service.Extra == nil {
		a.res.Service.Extra = map[string]string{}
	}
	a.res.Service.Extra["starttls"] = "true"
	if dialUpgrade != nil {
		a.tlsProtocolsWith(dialUpgrade)
	}
	return true
}

func (a *analyzer) starttlsSMTP(c net.Conn) bool {
	ehlo := ftpCmd(c, "EHLO rb-scanner.local")
	if !strings.Contains(strings.ToUpper(ehlo), "STARTTLS") {
		return false
	}
	reply := ftpCmd(c, "STARTTLS")
	if !strings.HasPrefix(strings.TrimSpace(reply), "220") {
		return false
	}
	return a.upgradeStartTLS(c, a.dialSMTPStartTLS)
}

func (a *analyzer) dialSMTPStartTLS() (net.Conn, error) {
	c, err := a.dial()
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(a.o.ReadTimeout))
	if g := readFTPGreeting(c); !strings.HasPrefix(strings.TrimSpace(g), "220") {
		c.Close()
		return nil, errors.New("smtp: bad greeting")
	}
	if ehlo := ftpCmd(c, "EHLO rb-scanner.local"); !strings.Contains(strings.ToUpper(ehlo), "STARTTLS") {
		c.Close()
		return nil, errors.New("smtp: no STARTTLS")
	}
	if reply := ftpCmd(c, "STARTTLS"); !strings.HasPrefix(strings.TrimSpace(reply), "220") {
		c.Close()
		return nil, errors.New("smtp: STARTTLS rejected")
	}
	return c, nil
}

func (a *analyzer) starttlsFTP(c net.Conn, tryFresh bool) bool {
	if reply := ftpCmd(c, "AUTH TLS"); strings.HasPrefix(strings.TrimSpace(reply), "234") {
		return a.upgradeStartTLS(c, a.dialFTPStartTLS)
	}
	if !tryFresh {
		return false
	}
	fc, err := a.dialFTPStartTLS()
	if err != nil {
		return false
	}
	defer fc.Close()
	return a.upgradeStartTLS(fc, a.dialFTPStartTLS)
}

func (a *analyzer) dialFTPStartTLS() (net.Conn, error) {
	c, err := a.dial()
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(a.o.ReadTimeout))
	if g := readFTPGreeting(c); !strings.HasPrefix(strings.TrimSpace(g), "220") {
		c.Close()
		return nil, errors.New("ftp: bad greeting")
	}
	if reply := ftpCmd(c, "AUTH TLS"); !strings.HasPrefix(strings.TrimSpace(reply), "234") {
		c.Close()
		return nil, errors.New("ftp: AUTH TLS rejected")
	}
	return c, nil
}

func (a *analyzer) starttlsIMAP(c net.Conn) bool {
	capResp := imapCmd(c, "a001", "CAPABILITY")
	if !strings.Contains(strings.ToUpper(capResp), "STARTTLS") {
		return false
	}
	reply := imapCmd(c, "a002", "STARTTLS")
	if !strings.Contains(strings.ToUpper(reply), "A002 OK") {
		return false
	}
	return a.upgradeStartTLS(c, a.dialIMAPStartTLS)
}

func (a *analyzer) dialIMAPStartTLS() (net.Conn, error) {
	c, err := a.dial()
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(a.o.ReadTimeout))
	if g := readLineRaw(c); !strings.HasPrefix(strings.TrimSpace(g), "* OK") {
		c.Close()
		return nil, errors.New("imap: bad greeting")
	}
	if reply := imapCmd(c, "a002", "STARTTLS"); !strings.Contains(strings.ToUpper(reply), "A002 OK") {
		c.Close()
		return nil, errors.New("imap: STARTTLS rejected")
	}
	return c, nil
}

func (a *analyzer) starttlsPOP3(c net.Conn) bool {
	if _, err := c.Write([]byte("STLS\r\n")); err != nil {
		return false
	}
	reply := readLineRaw(c)
	if !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(reply)), "+OK") {
		return false
	}
	return a.upgradeStartTLS(c, a.dialPOP3StartTLS)
}

func (a *analyzer) dialPOP3StartTLS() (net.Conn, error) {
	c, err := a.dial()
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(a.o.ReadTimeout))
	if g := readLineRaw(c); !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(g)), "+OK") {
		c.Close()
		return nil, errors.New("pop3: bad greeting")
	}
	if _, err := c.Write([]byte("STLS\r\n")); err != nil {
		c.Close()
		return nil, err
	}
	if reply := readLineRaw(c); !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(reply)), "+OK") {
		c.Close()
		return nil, errors.New("pop3: STLS rejected")
	}
	return c, nil
}

func readFTPGreeting(c net.Conn) string {
	buf := make([]byte, 4096)
	var out []byte
	for len(out) < 16384 {
		n, err := c.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
		}
		if err != nil || ftpReplyComplete(out) {
			break
		}
	}
	return string(out)
}

func readLineRaw(c net.Conn) string {
	buf := make([]byte, 4096)
	var out []byte
	for len(out) < 16384 {
		n, err := c.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
		}
		if err != nil || bytes.IndexByte(out, '\n') >= 0 {
			break
		}
	}
	return string(out)
}

func imapCmd(c net.Conn, tag, cmd string) string {
	if _, err := c.Write([]byte(tag + " " + cmd + "\r\n")); err != nil {
		return ""
	}
	buf := make([]byte, 4096)
	var out []byte
	for len(out) < 16384 {
		n, err := c.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
		}
		if err != nil || imapReplyComplete(out, tag) {
			break
		}
	}
	return string(out)
}

func imapReplyComplete(b []byte, tag string) bool {
	if bytes.IndexByte(b, '\n') < 0 {
		return false
	}
	prefix := strings.ToUpper(tag) + " "
	for _, line := range strings.Split(string(b), "\n") {
		l := strings.ToUpper(strings.TrimRight(line, "\r"))
		if strings.HasPrefix(l, prefix) {
			return true
		}
	}
	return false
}
