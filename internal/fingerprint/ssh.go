package fingerprint

import (
	"encoding/binary"
	"io"
	"net"
	"strings"

	"redborder-scanner/internal/checks"
)

// Algorithms considered weak (RFC 9142 and common hardening guides).
var (
	weakKex = map[string]bool{
		"diffie-hellman-group1-sha1": true, "diffie-hellman-group14-sha1": true,
		"diffie-hellman-group-exchange-sha1": true, "rsa1024-sha1": true,
		"gss-group1-sha1-toWM5Slw5Ew8Mqkay+al2g==": true,
	}
)

// ssh reads the version banner and the server KEXINIT, which is sent in
// cleartext before any cryptography, to list the offered algorithms.
func (a *analyzer) ssh(c net.Conn, first []byte) {
	banner := strings.TrimSpace(strings.SplitN(string(first), "\n", 2)[0])
	a.res.Service.Name = "ssh"
	a.setBanner([]byte(banner))
	a.info.SSHBanner = banner
	if strings.HasPrefix(banner, "SSH-1.") {
		a.finding(checks.SSHv1, "Banner "+banner+" announces protocol 1 support.")
	}
	if strings.HasPrefix(banner, "SSH-1.5") {
		return
	}
	if _, err := c.Write([]byte("SSH-2.0-redBorder_Scanner\r\n")); err != nil {
		return
	}
	// The banner read may already contain the start of the KEXINIT packet.
	rest := []byte{}
	if i := strings.Index(string(first), "\n"); i >= 0 && i+1 < len(first) {
		rest = append(rest, first[i+1:]...)
	}
	pkt, err := readSSHPacket(c, rest)
	if err != nil || len(pkt) < 17 || pkt[0] != 20 { // SSH_MSG_KEXINIT
		return
	}
	lists := parseNameLists(pkt[17:], 6)
	if len(lists) < 6 {
		return
	}
	kex, hostKeys, ciphers, macs := lists[0], lists[1], append(lists[2], lists[3]...), append(lists[4], lists[5]...)
	if a.res.Service.Extra == nil {
		a.res.Service.Extra = map[string]string{}
	}
	a.res.Service.Extra["ssh_kex"] = strings.Join(kex, ",")
	a.res.Service.Extra["ssh_host_key"] = strings.Join(hostKeys, ",")
	a.res.Service.Extra["ssh_ciphers"] = strings.Join(uniq(ciphers), ",")
	a.res.Service.Extra["ssh_macs"] = strings.Join(uniq(macs), ",")

	var bad []string
	for _, k := range kex {
		if weakKex[k] {
			bad = append(bad, k)
		}
	}
	if len(bad) > 0 {
		a.finding(checks.SSHWeakKex, "Offered: "+strings.Join(bad, ", "))
	}
	bad = nil
	for _, cph := range uniq(ciphers) {
		if strings.Contains(cph, "-cbc") {
			bad = append(bad, cph)
		}
	}
	if len(bad) > 0 {
		a.finding(checks.SSHCBCCiphers, "Offered: "+strings.Join(bad, ", "))
	}
	bad = nil
	for _, m := range uniq(macs) {
		if strings.Contains(m, "md5") || strings.Contains(m, "-96") {
			bad = append(bad, m)
		}
	}
	if len(bad) > 0 {
		a.finding(checks.SSHWeakMAC, "Offered: "+strings.Join(bad, ", "))
	}
}

// readSSHPacket reads one unencrypted binary packet and returns its payload.
func readSSHPacket(c net.Conn, pending []byte) ([]byte, error) {
	buf := append([]byte{}, pending...)
	need := func(n int) error {
		for len(buf) < n {
			tmp := make([]byte, 4096)
			k, err := c.Read(tmp)
			buf = append(buf, tmp[:k]...)
			if err != nil {
				if len(buf) >= n {
					return nil
				}
				return err
			}
		}
		return nil
	}
	if err := need(5); err != nil {
		return nil, err
	}
	plen := int(binary.BigEndian.Uint32(buf[:4]))
	if plen < 2 || plen > 64*1024 {
		return nil, io.ErrUnexpectedEOF
	}
	if err := need(4 + plen); err != nil {
		return nil, err
	}
	pad := int(buf[4])
	if pad >= plen {
		return nil, io.ErrUnexpectedEOF
	}
	return buf[5 : 4+plen-pad], nil
}

func parseNameLists(b []byte, count int) [][]string {
	var out [][]string
	for i := 0; i < count; i++ {
		if len(b) < 4 {
			break
		}
		l := int(binary.BigEndian.Uint32(b[:4]))
		if 4+l > len(b) {
			break
		}
		s := string(b[4 : 4+l])
		var names []string
		if s != "" {
			names = strings.Split(s, ",")
		}
		out = append(out, names)
		b = b[4+l:]
	}
	return out
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
