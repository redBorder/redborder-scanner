package fingerprint

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"

	"redborder-scanner/internal/checks"
)

// ssh reads the version banner and the server KEXINIT, which is sent in
// cleartext before any cryptography, to list the offered algorithms.
func (a *analyzer) ssh(c net.Conn, first []byte) {
	banner, rest := readSSHBanner(c, first)
	if banner == "" {
		return
	}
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
	pkt, err := readSSHPacket(c, rest)
	if err != nil || len(pkt) < 17 || pkt[0] != 20 { // SSH_MSG_KEXINIT
		return
	}
	lists := parseNameLists(pkt[17:], 6)
	if len(lists) < 6 {
		return
	}
	kex, hostKeys, ciphers, macs := lists[0], lists[1], append(lists[2], lists[3]...), append(lists[4], lists[5]...)
	uniqCiphers, uniqMACs := uniq(ciphers), uniq(macs)
	if a.res.Service.Extra == nil {
		a.res.Service.Extra = map[string]string{}
	}
	a.res.Service.Extra["ssh_kex"] = strings.Join(kex, ",")
	a.res.Service.Extra["ssh_host_key"] = strings.Join(hostKeys, ",")
	a.res.Service.Extra["ssh_ciphers"] = strings.Join(uniqCiphers, ",")
	a.res.Service.Extra["ssh_macs"] = strings.Join(uniqMACs, ",")

	sshCfg := a.pack().Crypto.SSH

	var bad []string
	for _, k := range kex {
		if contains(sshCfg.WeakKex, k) {
			bad = append(bad, k)
		}
	}
	if len(bad) > 0 {
		a.finding(checks.SSHWeakKex, "Offered: "+strings.Join(bad, ", "))
	}

	var cbcBad []string
	for _, cph := range uniqCiphers {
		if containsAnySubstring(cph, sshCfg.CBCSubstrings) {
			cbcBad = append(cbcBad, cph)
		}
	}
	if len(cbcBad) > 0 {
		a.finding(checks.SSHCBCCiphers, "Offered: "+strings.Join(cbcBad, ", "))
	}

	var weakCiphers []string
	for _, cph := range uniqCiphers {
		if isWeakSSHCipher(cph, sshCfg.WeakCiphers) {
			weakCiphers = append(weakCiphers, cph)
		}
	}
	if len(weakCiphers) > 0 {
		a.finding(checks.SSHWeakCiphers, "Offered: "+strings.Join(weakCiphers, ", "))
	}

	bad = nil
	for _, m := range uniqMACs {
		if containsAnySubstring(m, sshCfg.WeakMACSubstrings) {
			bad = append(bad, m)
		}
	}
	if len(bad) > 0 {
		a.finding(checks.SSHWeakMAC, "Offered: "+strings.Join(bad, ", "))
	}

	// Terrapin (CVE-2023-48795): vulnerable when strict kex is absent and
	// either ChaCha20-Poly1305 or CBC + EtM MAC is offered.
	strictKex := sshCfg.TerrapinStrictKex
	if strictKex == "" {
		strictKex = "kex-strict-s-v00@openssh.com"
	}
	chacha := sshCfg.TerrapinChaCha
	if chacha == "" {
		chacha = "chacha20-poly1305@openssh.com"
	}
	if !contains(kex, strictKex) {
		var reasons []string
		if contains(uniqCiphers, chacha) {
			reasons = append(reasons, chacha)
		}
		var cbcTerrapin, etmMACs []string
		for _, cph := range uniqCiphers {
			if strings.Contains(cph, "-cbc") {
				cbcTerrapin = append(cbcTerrapin, cph)
			}
		}
		for _, m := range uniqMACs {
			if strings.HasSuffix(m, "-etm@openssh.com") {
				etmMACs = append(etmMACs, m)
			}
		}
		if len(cbcTerrapin) > 0 && len(etmMACs) > 0 {
			reasons = append(reasons, fmt.Sprintf("CBC (%s) with EtM (%s)", strings.Join(cbcTerrapin, ", "), strings.Join(etmMACs, ", ")))
		}
		if len(reasons) > 0 {
			a.finding(checks.SSHTerrapin, fmt.Sprintf("Offered %s without %s.", strings.Join(reasons, " and "), strictKex))
		}
	}
}

// readSSHBanner extracts the RFC 4253 §4.2 "SSH-..." identification line,
// reading additional bytes up to 2048 bytes when split across TCP segments
// and skipping any pre-banner comment lines that do not start with "SSH-".
func readSSHBanner(c net.Conn, first []byte) (string, []byte) {
	const maxBannerBytes = 2048
	buf := append([]byte(nil), first...)
	totalRead := len(buf)
	for {
		if nl := bytes.IndexByte(buf, '\n'); nl >= 0 {
			line := strings.TrimRight(string(buf[:nl]), "\r")
			buf = buf[nl+1:]
			if strings.HasPrefix(line, "SSH-") {
				return strings.TrimSpace(line), buf
			}
			continue
		}
		if totalRead >= maxBannerBytes {
			if strings.HasPrefix(string(buf), "SSH-") {
				return strings.TrimSpace(string(buf)), nil
			}
			return "", nil
		}
		tmp := make([]byte, maxBannerBytes-totalRead)
		n, err := c.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			totalRead += n
		}
		if err != nil {
			if strings.HasPrefix(string(buf), "SSH-") {
				return strings.TrimSpace(string(buf)), nil
			}
			return "", nil
		}
	}
}

func isWeakSSHCipher(cph string, weak []string) bool {
	for _, w := range weak {
		if w == "" {
			continue
		}
		if w == "none" {
			if cph == "none" {
				return true
			}
			continue
		}
		if strings.Contains(cph, w) {
			return true
		}
	}
	return false
}

func containsAnySubstring(s string, subs []string) bool {
	for _, sub := range subs {
		if sub != "" && strings.Contains(s, sub) {
			return true
		}
	}
	return false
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
