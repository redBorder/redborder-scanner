package fingerprint

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"redborder-scanner/internal/checks"
)

var (
	titleRe       = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	passwordRe    = regexp.MustCompile(`(?i)<input[^>]+type\s*=\s*["']?password`)
	httpVersionRe = regexp.MustCompile(`[0-9]+\.[0-9]+`)
)

// httpHostHeader formats the HTTP Host header from hostname (when known) or
// ip, bracketing IPv6 literals and appending :port when non-default.
func httpHostHeader(ip netip.Addr, hostname string, port int, overTLS bool) string {
	host := strings.TrimSpace(hostname)
	if host == "" {
		if ip.Is6() {
			host = "[" + ip.String() + "]"
		} else {
			host = ip.String()
		}
	} else if addr, err := netip.ParseAddr(host); err == nil && addr.Is6() {
		host = "[" + addr.String() + "]"
	}
	if (!overTLS && port != 80) || (overTLS && port != 443) {
		return fmt.Sprintf("%s:%d", host, port)
	}
	return host
}

func (a *analyzer) httpHost(overTLS bool) string {
	return httpHostHeader(a.ip, a.o.Hostname, a.port, overTLS)
}

// httpRequest sends a minimal HTTP/1.1 request over conn and parses the answer.
func httpRequest(conn net.Conn, method, host, path string, timeout time.Duration) (*http.Response, []byte, error) {
	if method == "" {
		method = "GET"
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	req := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (compatible; redBorder-scanner)\r\nAccept: */*\r\nConnection: close\r\n\r\n", method, path, host)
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

// httpGet sends a minimal GET over conn and parses the answer.
func httpGet(conn net.Conn, host, path string, timeout time.Duration) (*http.Response, []byte, error) {
	return httpRequest(conn, "GET", host, path, timeout)
}

// tryHTTP probes plain HTTP.
func (a *analyzer) tryHTTP() bool {
	c, err := a.dial()
	if err != nil {
		return false
	}
	resp, body, err := httpGet(c, a.httpHost(false), "/", a.o.ReadTimeout)
	c.Close()
	if err != nil {
		return a.runHTTPProbes(false, nil, nil)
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
		prods, vers, cpes, _ := matchProducts(a.pack(), banner)
		if len(prods) > 0 && svc.Product == "" {
			svc.Product, svc.Version = prods[0], vers[0]
		}
		svc.CPE = appendCPE(svc.CPE, cpes...)
		if server != "" && httpVersionRe.MatchString(server) {
			a.finding(checks.HTTPVersionDisclosure, "Server: "+server)
		}
	}
	if svc.Product == "" && server != "" {
		svc.Product = server
	}
	if !overTLS {
		a.checkHTTPCleartextLogin(resp, body)
	}
	if strings.Contains(strings.ToLower(server), "microsoft-iis") {
		a.info.Hints = append(a.info.Hints, "windows")
	}
	a.runHTTPProbes(overTLS, resp, body)
}

func isHTTPRedirect(code int) bool {
	switch code {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

func (a *analyzer) sameHTTPHost(target *url.URL) bool {
	if !strings.EqualFold(target.Scheme, "http") {
		return false
	}
	targetPort := target.Port()
	if targetPort == "" {
		targetPort = "80"
	}
	if targetPort != strconv.Itoa(a.port) {
		return false
	}
	targetHost := target.Hostname()
	if strings.EqualFold(targetHost, a.ip.String()) {
		return true
	}
	if hn := strings.TrimSpace(a.o.Hostname); hn != "" && strings.EqualFold(targetHost, hn) {
		return true
	}
	return false
}

// checkHTTPCleartextLogin checks plain-HTTP pages for password forms, following
// up to 3 same-host HTTP redirects and stopping immediately on HTTPS or
// cross-host redirects.
func (a *analyzer) checkHTTPCleartextLogin(resp *http.Response, body []byte) {
	curPath := "/"
	curResp := resp
	curBody := body

	for hops := 0; hops < 3; hops++ {
		if !isHTTPRedirect(curResp.StatusCode) {
			break
		}
		loc := strings.TrimSpace(curResp.Header.Get("Location"))
		if loc == "" {
			return
		}
		baseURL := &url.URL{Scheme: "http", Host: a.httpHost(false), Path: curPath}
		locURL, err := url.Parse(loc)
		if err != nil {
			return
		}
		target := baseURL.ResolveReference(locURL)
		if strings.EqualFold(target.Scheme, "https") {
			return
		}
		if !a.sameHTTPHost(target) {
			return
		}
		nextPath := target.RequestURI()
		if nextPath == "" {
			nextPath = "/"
		}
		if a.ctx.Err() != nil {
			return
		}
		c, err := a.dial()
		if err != nil {
			return
		}
		nextResp, nextBody, err := httpGet(c, a.httpHost(false), nextPath, a.o.ReadTimeout)
		c.Close()
		if err != nil {
			return
		}
		curPath = nextPath
		curResp = nextResp
		curBody = nextBody
	}

	if !isHTTPRedirect(curResp.StatusCode) && passwordRe.Match(curBody) {
		a.finding(checks.HTTPCleartextLogin, fmt.Sprintf("The page %s served over HTTP contains a password input field.", curPath))
	}
}

// httpOverTLS runs the HTTP probe inside an already established TLS session.
func (a *analyzer) httpOverTLS(tc *tls.Conn) bool {
	resp, body, err := httpGet(tc, a.httpHost(true), "/", a.o.ReadTimeout)
	if err != nil {
		return false
	}
	a.analyzeHTTP(resp, body, true)
	return true
}
