package fingerprint

import (
	"bytes"
	"crypto/tls"
	"net/http"
	"strings"
	"time"

	"redborder-scanner/internal/checks"
	"redborder-scanner/internal/portscan"
	"redborder-scanner/internal/rules"
)

// renderEvidence substitutes {{version}} in a probe evidence template,
// cleaning up extra whitespace when version is empty.
func renderEvidence(tmpl, version string) string {
	if !strings.Contains(tmpl, "{{version}}") {
		return tmpl
	}
	v := strings.TrimSpace(version)
	if v == "" {
		s := strings.ReplaceAll(tmpl, "{{version}}", "")
		s = strings.Join(strings.Fields(s), " ")
		s = strings.ReplaceAll(s, " .", ".")
		s = strings.ReplaceAll(s, " )", ")")
		s = strings.ReplaceAll(s, "( ", "(")
		return strings.TrimSpace(s)
	}
	return strings.ReplaceAll(tmpl, "{{version}}", v)
}

func containsInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func probeSkip(pr rules.ProbeRule, o Options) bool {
	return probeSkipWithPack(pr, o, o.pack())
}

func probeSkipWithPack(pr rules.ProbeRule, o Options, pack *rules.Pack) bool {
	if pr.SafeSkip && o.Safe {
		return true
	}
	if pr.Finding != nil && pr.Finding.CheckID != "" && (o.Safe || !o.Active) {
		if c, ok := checks.Lookup(pack, pr.Finding.CheckID); ok && c.Intrusive {
			return true
		}
	}
	return false
}

func findProbe(pack *rules.Pack, id string) (rules.ProbeRule, bool) {
	if pack == nil {
		pack = rules.Default()
	}
	for _, pr := range pack.Probes {
		if pr.ID == id {
			return pr, true
		}
	}
	return rules.ProbeRule{}, false
}

// matchProbe evaluates a declarative ProbeMatch against an HTTP status code
// (0 for raw TCP/UDP) and response payload. Returns matched and extracted
// version (capture group 1 of body_regex when present).
func matchProbe(m rules.ProbeMatch, statusCode int, body []byte) (bool, string) {
	hasCriteria := len(m.Status) > 0 || len(m.PrefixBytes) > 0 ||
		m.BodyPrefix != "" || len(m.BodyContains) > 0 || m.BodyRegexCompiled != nil
	if !hasCriteria {
		return len(body) > 0, ""
	}
	if len(m.Status) > 0 && !containsInt(m.Status, statusCode) {
		return false, ""
	}
	if len(m.PrefixBytes) > 0 && !bytes.HasPrefix(body, m.PrefixBytes) {
		return false, ""
	}
	bodyStr := string(body)
	if m.BodyPrefix != "" && !strings.HasPrefix(bodyStr, m.BodyPrefix) {
		return false, ""
	}
	for _, sub := range m.BodyContains {
		if !strings.Contains(bodyStr, sub) {
			return false, ""
		}
	}
	var version string
	if m.BodyRegexCompiled != nil {
		sub := m.BodyRegexCompiled.FindStringSubmatch(bodyStr)
		if sub == nil {
			return false, ""
		}
		if len(sub) > 1 {
			version = strings.TrimSpace(sub[1])
		}
	}
	return true, version
}

// applyProbe updates analyzer service metadata, OS hints, and emits any
// configured finding for a matched declarative probe.
func (a *analyzer) applyProbe(pr rules.ProbeRule, version string, body []byte) {
	if pr.Service.Name != "" {
		a.res.Service.Name = pr.Service.Name
	}
	if pr.Service.Product != "" {
		a.res.Service.Product = pr.Service.Product
	}
	if version != "" {
		a.res.Service.Version = version
	}
	if pr.Service.CPE != nil && version != "" {
		part := pr.Service.CPE.Part
		if part == "" {
			part = "a"
		}
		a.res.Service.CPE = appendCPE(a.res.Service.CPE,
			makeCPE(part, pr.Service.CPE.Vendor, pr.Service.CPE.Product, version))
	}
	if a.info != nil {
		if pr.OSHint != "" {
			a.info.Hints = append(a.info.Hints, strings.ToLower(pr.OSHint))
		}
		if pr.OSHintRegexCompiled != nil {
			if m := pr.OSHintRegexCompiled.FindStringSubmatch(string(body)); len(m) > 1 {
				if h := strings.TrimSpace(m[1]); h != "" {
					a.info.Hints = append(a.info.Hints, strings.ToLower(h))
				}
			}
		}
	}
	if pr.Finding != nil && pr.Finding.CheckID != "" {
		a.finding(pr.Finding.CheckID, renderEvidence(pr.Finding.Evidence, version))
	}
}

// runHTTPProbes runs matching declarative HTTP/HTTPS probes from the active
// rules pack. When rootResp is non-nil, GET "/" probes reuse rootResp/rootBody
// directly without opening an extra connection.
func (a *analyzer) runHTTPProbes(overTLS bool, rootResp *http.Response, rootBody []byte) bool {
	matched := false
	for _, pr := range a.pack().Probes {
		switch pr.Protocol {
		case "http":
			if overTLS {
				continue
			}
		case "https":
			if !overTLS {
				continue
			}
		case "http_any":
		default:
			continue
		}
		if probeSkipWithPack(pr, a.o, a.pack()) {
			continue
		}
		if len(pr.Ports) > 0 {
			if !containsInt(pr.Ports, a.port) {
				continue
			}
		} else if rootResp == nil {
			// Skip wildcard-port HTTP probes when we have no root HTTP response.
			continue
		}

		method := pr.Method
		if method == "" {
			method = "GET"
		}
		path := pr.Path
		if path == "" {
			path = "/"
		}

		var (
			resp *http.Response
			body []byte
		)
		if path == "/" && strings.EqualFold(method, "GET") && rootResp != nil {
			resp, body = rootResp, rootBody
		} else {
			if a.ctx.Err() != nil {
				return matched
			}
			var err error
			if overTLS {
				tc := a.handshake(tls.VersionTLS10, tls.VersionTLS13, nil)
				if tc == nil {
					tc = a.handshake(tls.VersionTLS10, tls.VersionTLS12, suitesTLS1011)
				}
				if tc == nil {
					continue
				}
				resp, body, err = httpRequest(tc, method, a.httpHost(true), path, a.o.ReadTimeout)
				tc.Close()
			} else {
				c, dialErr := a.dial()
				if dialErr != nil {
					continue
				}
				resp, body, err = httpRequest(c, method, a.httpHost(false), path, a.o.ReadTimeout)
				c.Close()
			}
			if err != nil || resp == nil {
				continue
			}
		}

		if ok, version := matchProbe(pr.Match, resp.StatusCode, body); ok {
			a.applyProbe(pr, version, body)
			matched = true
		}
	}
	return matched
}

// runTCPProbes runs port-matching declarative TCP probes from the active pack.
func (a *analyzer) runTCPProbes() bool {
	for _, pr := range a.pack().Probes {
		if pr.Protocol != "tcp" {
			continue
		}
		if probeSkipWithPack(pr, a.o, a.pack()) {
			continue
		}
		if len(pr.Ports) == 0 || !containsInt(pr.Ports, a.port) {
			continue
		}
		// redis-noauth on 6379 is handled by a.redis() so auth-protected Redis
		// responses (-NOAUTH / -DENIED) are also recognised.
		if pr.ID == "redis-noauth" && a.port == 6379 {
			continue
		}
		if a.ctx.Err() != nil {
			return false
		}
		c, err := a.dial()
		if err != nil {
			return false
		}
		_ = c.SetDeadline(time.Now().Add(a.o.ReadTimeout))
		if len(pr.SendBytes) > 0 {
			if _, err := c.Write(pr.SendBytes); err != nil {
				c.Close()
				continue
			}
		}
		buf := make([]byte, 8192)
		n, _ := c.Read(buf)
		c.Close()
		if n == 0 {
			continue
		}
		data := buf[:n]
		if ok, version := matchProbe(pr.Match, 0, data); ok {
			a.applyProbe(pr, version, data)
			return true
		}
	}
	return false
}

// udpYAMLProbes builds portscan.UDPProbe entries from pack.Probes where
// protocol == "udp", returning both the probe list and a lookup table keyed
// by UDPProbe.Name.
func udpYAMLProbes(pack *rules.Pack, want map[int]bool, o Options) ([]portscan.UDPProbe, map[string]rules.ProbeRule) {
	if pack == nil {
		pack = rules.Default()
	}
	var probes []portscan.UDPProbe
	byKey := map[string]rules.ProbeRule{}
	for _, pr := range pack.Probes {
		if pr.Protocol != "udp" || probeSkipWithPack(pr, o, pack) || len(pr.SendBytes) == 0 {
			continue
		}
		key := "probe:" + pr.ID
		payload := pr.SendBytes
		for _, port := range pr.Ports {
			if !want[port] {
				continue
			}
			byKey[key] = pr
			probes = append(probes, portscan.UDPProbe{
				Port:    port,
				Name:    key,
				Payload: func() []byte { return payload },
			})
		}
	}
	return probes, byKey
}
