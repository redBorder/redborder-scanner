package fingerprint

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
	"unicode/utf16"

	"redborder-scanner/internal/checks"
	"redborder-scanner/internal/rules"
)

// smb negotiates SMB2 (dialect, signing), starts an NTLM authentication to
// read the server challenge (Windows version, NetBIOS and DNS names) and,
// outside safe mode, tests whether the old SMBv1 dialect is still accepted.
// No credentials are sent: the session setup stops after the challenge.
func (a *analyzer) smb() {
	if a.port == 139 {
		a.res.Service.Name = "netbios-ssn"
	} else {
		a.res.Service.Name = "microsoft-ds"
	}
	a.smb2()
	if !a.o.Safe && a.ctx.Err() == nil {
		a.smb1()
	}
}

func (a *analyzer) smb2() {
	c, resp := a.smb2Negotiate(smb2NegotiateBody())
	if c == nil {
		// Fall back to dialects 2.0.2..3.0.2 without negotiate contexts for
		// older servers that reject SMB 3.1.1 negotiate contexts.
		c, resp = a.smb2Negotiate(smb2NegotiateBodyLegacy())
	}
	if c == nil {
		return
	}
	defer c.Close()

	body := resp[64:]
	secMode := binary.LittleEndian.Uint16(body[2:])
	dialect := binary.LittleEndian.Uint16(body[4:])
	a.res.Service.Product = "SMB"
	a.res.Service.Version = smbDialectName(dialect)
	if a.res.Service.Extra == nil {
		a.res.Service.Extra = map[string]string{}
	}
	a.res.Service.Extra["smb_dialect"] = smbDialectName(dialect)
	signingRequired := secMode&0x02 != 0
	a.res.Service.Extra["smb_signing_required"] = fmt.Sprint(signingRequired)
	if !signingRequired {
		state := "signing enabled but not required"
		if secMode&0x01 == 0 {
			state = "signing disabled"
		}
		a.finding(checks.SMBSigningNotRequired, fmt.Sprintf("SMB2 negotiate response security mode 0x%x: %s.", secMode, state))
	}

	// NTLM challenge
	setup := smb2Header(1, 1, 0) + string(smb2SessionSetupBody(spnegoNegotiate()))
	if resp, err := smbRoundTrip(c, setup); err == nil {
		a.parseNTLMChallenge(resp)
	}
}

func (a *analyzer) smb2Negotiate(negBody []byte) (net.Conn, []byte) {
	c, err := a.dial()
	if err != nil {
		return nil, nil
	}
	_ = c.SetDeadline(time.Now().Add(a.o.ReadTimeout))
	if a.port == 139 && !netbiosSession(c) {
		c.Close()
		return nil, nil
	}
	resp, err := smbRoundTrip(c, smb2Header(0, 0, 0)+string(negBody))
	if err != nil || len(resp) < 64+65 || resp[0] != 0xfe || binary.LittleEndian.Uint32(resp[8:12]) != 0 {
		c.Close()
		return nil, nil
	}
	return c, resp
}

func netbiosSession(c net.Conn) bool {
	enc := func(name string) []byte {
		name = fmt.Sprintf("%-15s\x20", name)
		out := []byte{0x20}
		for i := 0; i < 16; i++ {
			ch := name[i]
			out = append(out, 'A'+(ch>>4), 'A'+(ch&0x0f))
		}
		return append(out, 0)
	}
	payload := append(enc("*SMBSERVER"), enc("RBSCANNER")...)
	pkt := append([]byte{0x81, 0, byte(len(payload) >> 8), byte(len(payload))}, payload...)
	if _, err := c.Write(pkt); err != nil {
		return false
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return false
	}
	return hdr[0] == 0x82
}

func smbDialectName(d uint16) string {
	switch d {
	case 0x0202:
		return "SMB 2.0.2"
	case 0x0210:
		return "SMB 2.1"
	case 0x0300:
		return "SMB 3.0"
	case 0x0302:
		return "SMB 3.0.2"
	case 0x0311:
		return "SMB 3.1.1"
	case 0x02ff:
		return "SMB 2.???"
	}
	return fmt.Sprintf("0x%04x", d)
}

func smb2Header(command, messageID uint16, sessionID uint64) string {
	h := make([]byte, 64)
	copy(h, []byte{0xfe, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(h[4:], 64)
	binary.LittleEndian.PutUint16(h[12:], command)
	binary.LittleEndian.PutUint16(h[14:], 31) // credits requested
	binary.LittleEndian.PutUint64(h[24:], uint64(messageID))
	binary.LittleEndian.PutUint32(h[32:], 0xfeff)
	binary.LittleEndian.PutUint64(h[40:], sessionID)
	return string(h)
}

// smb2NegotiateBody builds an SMB2 NEGOTIATE request offering dialects 2.0.2
// through 3.1.1 along with the mandatory SMB2_PREAUTH_INTEGRITY_CAPABILITIES
// negotiate context (MS-SMB2 2.2.3.1.1).
func smb2NegotiateBody() []byte {
	dialects := []uint16{0x0202, 0x0210, 0x0300, 0x0302, 0x0311}
	// Header (64) + fixed body (36) + 5 dialects (10) = 110; pad 2 bytes to 8-byte boundary (112).
	const (
		fixedLen    = 36
		dialectsLen = 10
		padLen      = 2
		ctxBodyOff  = fixedLen + dialectsLen + padLen // 48
		ctxMsgOff   = 64 + ctxBodyOff                 // 112 (8-byte aligned)
		ctxHdrLen   = 8
		ctxDataLen  = 2 + 2 + 2 + 32 // HashAlgorithmCount + SaltLength + SHA-512 + 32-byte salt
	)
	b := make([]byte, ctxBodyOff+ctxHdrLen+ctxDataLen)
	binary.LittleEndian.PutUint16(b[0:], 36)
	binary.LittleEndian.PutUint16(b[2:], uint16(len(dialects)))
	binary.LittleEndian.PutUint16(b[4:], 1) // signing enabled
	copy(b[12:28], "redBorderScanner")
	binary.LittleEndian.PutUint32(b[28:], ctxMsgOff) // NegotiateContextOffset
	binary.LittleEndian.PutUint16(b[32:], 1)         // NegotiateContextCount
	for i, d := range dialects {
		binary.LittleEndian.PutUint16(b[36+2*i:], d)
	}
	// SMB2_PREAUTH_INTEGRITY_CAPABILITIES (ContextType = 0x0001)
	ctx := b[ctxBodyOff:]
	binary.LittleEndian.PutUint16(ctx[0:], 0x0001)     // ContextType
	binary.LittleEndian.PutUint16(ctx[2:], ctxDataLen) // DataLength
	// Data: HashAlgorithmCount=1, SaltLength=32, HashAlgorithm=0x0001 (SHA-512), 32-byte Salt
	data := ctx[ctxHdrLen:]
	binary.LittleEndian.PutUint16(data[0:], 1)
	binary.LittleEndian.PutUint16(data[2:], 32)
	binary.LittleEndian.PutUint16(data[4:], 0x0001)
	_, _ = rand.Read(data[6 : 6+32])
	return b
}

func smb2NegotiateBodyLegacy() []byte {
	dialects := []uint16{0x0202, 0x0210, 0x0300, 0x0302}
	b := make([]byte, 36+2*len(dialects))
	binary.LittleEndian.PutUint16(b[0:], 36)
	binary.LittleEndian.PutUint16(b[2:], uint16(len(dialects)))
	binary.LittleEndian.PutUint16(b[4:], 1) // signing enabled
	copy(b[12:28], "redBorderScanner")
	for i, d := range dialects {
		binary.LittleEndian.PutUint16(b[36+2*i:], d)
	}
	return b
}

func smb2SessionSetupBody(token []byte) []byte {
	b := make([]byte, 24+len(token))
	binary.LittleEndian.PutUint16(b[0:], 25)
	b[3] = 1                                  // security mode: signing enabled
	binary.LittleEndian.PutUint32(b[4:], 1)   // capabilities: DFS
	binary.LittleEndian.PutUint16(b[12:], 88) // buffer offset (64 header + 24)
	binary.LittleEndian.PutUint16(b[14:], uint16(len(token)))
	copy(b[24:], token)
	return b
}

// smbRoundTrip frames msg with the direct-TCP header and reads one reply.
func smbRoundTrip(c net.Conn, msg string) ([]byte, error) {
	frame := make([]byte, 4+len(msg))
	binary.BigEndian.PutUint32(frame, uint32(len(msg)))
	copy(frame[4:], msg)
	if _, err := c.Write(frame); err != nil {
		return nil, err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return nil, err
	}
	l := int(binary.BigEndian.Uint32(hdr) & 0x00ffffff)
	if l <= 0 || l > 1<<20 {
		return nil, io.ErrUnexpectedEOF
	}
	out := make([]byte, l)
	_, err := io.ReadFull(c, out)
	return out, err
}

// ntlmNegotiate is an NTLMSSP NEGOTIATE_MESSAGE asking for the target info
// and the server version.
func ntlmNegotiate() []byte {
	b := make([]byte, 40)
	copy(b, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(b[8:], 1)
	binary.LittleEndian.PutUint32(b[12:], 0xe2088297)
	copy(b[32:], []byte{6, 1, 0xb1, 0x1d, 0, 0, 0, 0x0f})
	return b
}

// spnegoNegotiate wraps the NTLM negotiate in a SPNEGO NegTokenInit.
func spnegoNegotiate() []byte {
	der := func(tag byte, content []byte) []byte {
		l := len(content)
		if l < 128 {
			return append([]byte{tag, byte(l)}, content...)
		}
		return append([]byte{tag, 0x82, byte(l >> 8), byte(l)}, content...)
	}
	ntlmOID := []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
	mechTypes := der(0xa0, der(0x30, ntlmOID))
	mechToken := der(0xa2, der(0x04, ntlmNegotiate()))
	negTokenInit := der(0xa0, der(0x30, append(mechTypes, mechToken...)))
	spnegoOID := []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	return der(0x60, append(spnegoOID, negTokenInit...))
}

// parseNTLMChallenge reads the CHALLENGE_MESSAGE inside the session setup
// reply: target info AV pairs (names) and the OS version.
func (a *analyzer) parseNTLMChallenge(resp []byte) {
	i := strings.Index(string(resp), "NTLMSSP\x00")
	if i < 0 || len(resp) < i+56 {
		return
	}
	m := resp[i:]
	if binary.LittleEndian.Uint32(m[8:]) != 2 {
		return
	}
	flags := binary.LittleEndian.Uint32(m[20:])
	tiLen := int(binary.LittleEndian.Uint16(m[40:]))
	tiOff := int(binary.LittleEndian.Uint32(m[44:]))
	if tiOff > 0 && tiOff+tiLen <= len(m) {
		ti := m[tiOff : tiOff+tiLen]
		for len(ti) >= 4 {
			id := binary.LittleEndian.Uint16(ti)
			l := int(binary.LittleEndian.Uint16(ti[2:]))
			if id == 0 || 4+l > len(ti) {
				break
			}
			val := utf16le(ti[4 : 4+l])
			switch id {
			case 1:
				a.info.NetBIOSName = val
			case 2:
				if a.info.Domain == "" {
					a.info.Domain = val
				}
			case 3:
				a.info.DNSName = strings.ToLower(val)
			case 4:
				a.info.Domain = strings.ToLower(val)
			}
			ti = ti[4+l:]
		}
	}
	if flags&0x02000000 != 0 && len(m) >= 56 {
		major, minor := int(m[48]), int(m[49])
		build := int(binary.LittleEndian.Uint16(m[50:]))
		if build > 0 {
			a.info.WindowsOS = windowsNameWithRules(a.pack(), major, minor, build)
			a.res.Service.Extra["os"] = a.info.WindowsOS
		}
	}
	if a.info.NetBIOSName != "" {
		a.res.Service.Extra["netbios_name"] = a.info.NetBIOSName
	}
	if a.info.Domain != "" {
		a.res.Service.Extra["domain"] = a.info.Domain
	}
}

func utf16le(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// windowsName maps the NTLM version to a product name using rules.Default().
func windowsName(major, minor, build int) string {
	return windowsNameWithRules(rules.Default(), major, minor, build)
}

func windowsNameWithRules(pack *rules.Pack, major, minor, build int) string {
	if pack == nil {
		pack = rules.Default()
	}
	for _, wb := range pack.OS.WindowsBuilds {
		if wb.Major != major {
			continue
		}
		if wb.Minor != nil && *wb.Minor != minor {
			continue
		}
		if build < wb.MinBuild {
			continue
		}
		return fmt.Sprintf("%s (build %d)", wb.Name, build)
	}
	return fmt.Sprintf("Windows %d.%d (build %d)", major, minor, build)
}

// smb1 offers only the "NT LM 0.12" dialect on a new connection.
func (a *analyzer) smb1() {
	c, err := a.dial()
	if err != nil {
		return
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(a.o.ReadTimeout))
	if a.port == 139 && !netbiosSession(c) {
		return
	}
	h := make([]byte, 32)
	copy(h, []byte{0xff, 'S', 'M', 'B', 0x72})
	h[9] = 0x18
	binary.LittleEndian.PutUint16(h[10:], 0xc853)
	binary.LittleEndian.PutUint16(h[26:], 0xfeff)
	dialect := append([]byte{0x02}, []byte("NT LM 0.12\x00")...)
	body := append([]byte{0x00, byte(len(dialect)), 0x00}, dialect...)
	resp, err := smbRoundTrip(c, string(append(h, body...)))
	if err != nil || len(resp) < 37 || resp[0] != 0xff || resp[4] != 0x72 {
		return
	}
	if binary.LittleEndian.Uint32(resp[5:]) != 0 { // NT status
		return
	}
	if resp[32] >= 1 && binary.LittleEndian.Uint16(resp[33:]) == 0 {
		if a.res.Service.Product == "" {
			a.res.Service.Product = "SMB"
			a.res.Service.Version = "SMBv1"
		}
		a.finding(checks.SMBv1Enabled, "The server accepted the SMBv1 dialect 'NT LM 0.12'.")
	}
}
