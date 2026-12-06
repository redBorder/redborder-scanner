package fingerprint

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"redborder-scanner/internal/checks"
)

var (
	titleRe    = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	passwordRe = regexp.MustCompile(`(?i)<input[^>]+type\s*=\s*["']?password`)
)

// httpGet sends a minimal GET over conn and parses the answer.
func httpGet(conn net.Conn, host, path string, timeout time.Duration) (*http.Response, []byte, error) {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (compatible; redBorder-scanner)\r\nAccept: */*\r\nConnection: close\r\n\r\n", path, host)
	if _, err := conn.Write([]byte(req)); err != nil {
		return nil, nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	return resp, body, nil
}

// tryHTTP probes plain HTTP (overTLS=false) or HTTP inside an established
// TLS session (tlsConn != nil, handled by tryTLS).
func (a *analyzer) tryHTTP(_ bool) bool {
	c, err := a.dial()
	if err != nil {
		return false
	}
	defer c.Close()
	resp, body, err := httpGet(c, a.ip.String(), "/", a.o.ReadTimeout)
	if err != nil {
		return false
	}
	if resp.StatusCode == http.StatusBadRequest && looksLikeTLSOnly(body) {
		return false // plain HTTP sent to a TLS port: let tryTLS handle it
	}
	a.analyzeHTTP(resp, body, false)
	return true
}

func looksLikeTLSOnly(body []byte) bool {
	b := strings.ToLower(string(body))
	return strings.Contains(b, "https server") || strings.Contains(b, "https port") ||
		strings.Contains(b, "ssl") || strings.Contains(b, "tls")
}

func (a *analyzer) analyzeHTTP(resp *http.Response, body []byte, overTLS bool) {
	svc := &a.res.Service
	if overTLS {
		svc.Name = "https"
	} else {
		svc.Name = "http"
	}
	if svc.Extra == nil {
		svc.Extra = map[string]string{}
	}
	svc.Extra["http_status"] = resp.Status
	server := resp.Header.Get("Server")
	powered := resp.Header.Get("X-Powered-By")
	if m := titleRe.FindSubmatch(body); m != nil {
		svc.Extra["http_title"] = strings.TrimSpace(printable(m[1]))
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		svc.Extra["http_location"] = loc
	}
	banner := strings.TrimSpace(server + " " + powered)
	if server != "" {
		svc.Banner = "Server: " + server
		a.info.HTTPServers = append(a.info.HTTPServers, server)
	}
	if banner != "" {
		prods, vers, cpes, _ := matchProducts(banner)
		if len(prods) > 0 && svc.Product == "" {
			svc.Product, svc.Version = prods[0], vers[0]
		}
		svc.CPE = appendCPE(svc.CPE, cpes...)
		if server != "" && regexp.MustCompile(`[0-9]+\.[0-9]+`).MatchString(server) {
			a.finding(checks.HTTPVersionDisclosure, "Server: "+server)
		}
	}
	if svc.Product == "" && server != "" {
		svc.Product = server
	}
	if !overTLS && passwordRe.Match(body) {
		a.finding(checks.HTTPCleartextLogin, "The page / served over HTTP contains a password input field.")
	}
	// Elasticsearch answers its banner on /
	var es struct {
		ClusterName string `json:"cluster_name"`
		Version     struct {
			Number string `json:"number"`
		} `json:"version"`
		Tagline string `json:"tagline"`
	}
	if strings.Contains(string(body), "cluster_name") && json.Unmarshal(body, &es) == nil && es.Version.Number != "" {
		svc.Name, svc.Product, svc.Version = "elasticsearch", "Elasticsearch", es.Version.Number
		svc.CPE = appendCPE(svc.CPE, makeCPE("a", "elastic", "elasticsearch", es.Version.Number))
		if resp.StatusCode == 200 {
			a.finding(checks.ElasticNoAuth, fmt.Sprintf("GET / returned cluster %q version %s without credentials.", es.ClusterName, es.Version.Number))
		}
	}
	if strings.Contains(strings.ToLower(server), "microsoft-iis") {
		a.info.Hints = append(a.info.Hints, "windows")
	}
}

// docker checks the Docker Engine API (plain TCP 2375).
func (a *analyzer) docker() bool {
	c, err := a.dial()
	if err != nil {
		return false
	}
	defer c.Close()
	resp, body, err := httpGet(c, a.ip.String(), "/version", a.o.ReadTimeout)
	if err != nil {
		return false
	}
	var v struct {
		Version    string `json:"Version"`
		APIVersion string `json:"ApiVersion"`
		Os         string `json:"Os"`
	}
	if resp.StatusCode != 200 || json.Unmarshal(body, &v) != nil || v.APIVersion == "" {
		return false
	}
	a.res.Service.Name, a.res.Service.Product, a.res.Service.Version = "docker", "Docker Engine API", v.Version
	a.res.Service.CPE = appendCPE(a.res.Service.CPE, makeCPE("a", "docker", "docker", v.Version))
	a.finding(checks.DockerAPINoAuth, fmt.Sprintf("GET /version answered Docker %s (API %s) without authentication.", v.Version, v.APIVersion))
	return true
}

// httpOverTLS runs the HTTP probe inside an already established TLS session.
func (a *analyzer) httpOverTLS(tc *tls.Conn) {
	resp, body, err := httpGet(tc, a.ip.String(), "/", a.o.ReadTimeout)
	if err != nil {
		return
	}
	a.analyzeHTTP(resp, body, true)
}
