package rules_test

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"redborder-scanner/internal/rules"
)

func TestDefaultPack(t *testing.T) {
	p := rules.Default()
	if p == nil {
		t.Fatal("Default() returned nil")
	}
	if rules.Default() != p {
		t.Fatal("Default() did not return cached instance")
	}

	// Checks: 32 migrated + 7 new = 39 total.
	if got := len(p.Checks); got != 39 {
		t.Fatalf("expected 39 default checks, got %d", got)
	}
	list := p.CheckList()
	if len(list) != len(p.Checks) {
		t.Fatalf("CheckList length %d != Checks map length %d", len(list), len(p.Checks))
	}
	for i := 1; i < len(list); i++ {
		if list[i].ID <= list[i-1].ID {
			t.Fatalf("CheckList not strictly sorted at %d: %s <= %s", i, list[i].ID, list[i-1].ID)
		}
	}
	wantNew := map[string]struct {
		sev      rules.Severity
		cvss     float64
		hasCVE   string
		family   string
		hasTitle string
	}{
		"RBS-1110": {sev: rules.SevMedium, cvss: 5.9, family: "SSL/TLS", hasTitle: "MD5"},
		"RBS-1111": {sev: rules.SevLow, cvss: 3.7, family: "SSL/TLS", hasTitle: "not yet valid"},
		"RBS-1205": {sev: rules.SevMedium, cvss: 5.3, family: "SSH", hasTitle: "weak or broken ciphers"},
		"RBS-1206": {sev: rules.SevMedium, cvss: 5.9, hasCVE: "CVE-2023-48795", family: "SSH", hasTitle: "Terrapin"},
		"RBS-1305": {sev: rules.SevCritical, cvss: 9.8, family: "Unauthenticated services", hasTitle: "MongoDB"},
		"RBS-1307": {sev: rules.SevCritical, cvss: 9.8, family: "Unauthenticated services", hasTitle: "Kubelet"},
		"RBS-1308": {sev: rules.SevCritical, cvss: 9.8, family: "Unauthenticated services", hasTitle: "etcd"},
	}
	for id, w := range wantNew {
		c, ok := p.Check(id)
		if !ok {
			t.Errorf("missing new check %s", id)
			continue
		}
		if c.Severity != w.sev || c.CVSS != w.cvss || c.Family != w.family || c.Intrusive {
			t.Errorf("check %s mismatch: %+v", id, c)
		}
		if !strings.Contains(c.Title, w.hasTitle) {
			t.Errorf("check %s title %q missing %q", id, c.Title, w.hasTitle)
		}
		if w.hasCVE != "" && (len(c.CVEs) == 0 || c.CVEs[0] != w.hasCVE) {
			t.Errorf("check %s expected CVE %s, got %v", id, w.hasCVE, c.CVEs)
		}
	}

	// Ports: deduplicated Common, exact UDP/DiscoveryTCP, TLS, OT flags.
	seen := map[int]bool{}
	for _, port := range p.Ports.Common {
		if seen[port] {
			t.Fatalf("duplicate port %d in default Common", port)
		}
		seen[port] = true
	}
	if len(p.Ports.Common) < 150 {
		t.Fatalf("unexpectedly short Common port list: %d", len(p.Ports.Common))
	}
	wantUDP := []int{53, 123, 161, 1900, 5353, 11211, 47808}
	if !reflect.DeepEqual(p.Ports.UDP, wantUDP) {
		t.Fatalf("UDP ports = %v, want %v", p.Ports.UDP, wantUDP)
	}
	if len(p.Ports.DiscoveryTCP) != 18 || p.Ports.DiscoveryTCP[0] != 80 || p.Ports.DiscoveryTCP[1] != 443 {
		t.Fatalf("unexpected DiscoveryTCP: %v", p.Ports.DiscoveryTCP)
	}
	if len(p.Ports.TLSPorts) != 22 || !p.IsTLSPort(443) || !p.IsTLSPort(4911) || !p.IsTLSPort(10250) {
		t.Fatalf("unexpected TLSPorts count=%d", len(p.Ports.TLSPorts))
	}
	if len(p.Ports.HTTPPorts) != 22 || !p.IsHTTPPort(80) || !p.IsHTTPPort(8080) || !p.IsHTTPPort(9200) || p.IsHTTPPort(22) || p.IsHTTPPort(443) {
		t.Fatalf("unexpected HTTPPorts count=%d", len(p.Ports.HTTPPorts))
	}
	if p.WellKnownName(22) != "ssh" || p.WellKnownName(47808) != "bacnet" || p.WellKnownName(5007) != "melsec" {
		t.Fatalf("unexpected well-known names")
	}
	if len(p.Ports.OTPorts) != 14 {
		t.Fatalf("expected 14 OT ports, got %d", len(p.Ports.OTPorts))
	}
	if ot4911, ok := p.OTPortInfo(4911); !ok || !ot4911.AllowTLS || ot4911.VerifyNonOT {
		t.Fatalf("port 4911 OT config mismatch: %+v (ok=%v)", ot4911, ok)
	}
	if ot20000, ok := p.OTPortInfo(20000); !ok || ot20000.AllowTLS || !ot20000.VerifyNonOT {
		t.Fatalf("port 20000 OT config mismatch: %+v (ok=%v)", ot20000, ok)
	}

	// Banners, OS hints, SNMP products.
	if len(p.BannerRules) != 36 {
		t.Fatalf("expected 36 banner rules, got %d", len(p.BannerRules))
	}
	if p.BannerRules[0].Product != "OpenSSH for Windows" || p.BannerRules[1].Product != "OpenSSH" {
		t.Fatalf("banner rules order wrong: [0]=%s [1]=%s", p.BannerRules[0].Product, p.BannerRules[1].Product)
	}
	for i, br := range p.BannerRules {
		if br.Compiled == nil {
			t.Fatalf("banner rule %d (%s) not compiled", i, br.Product)
		}
	}
	if len(p.OSHints) != 14 {
		t.Fatalf("expected 14 os_hints, got %d", len(p.OSHints))
	}
	if len(p.SNMPProducts) != 2 || p.SNMPProducts[0].Compiled == nil || p.SNMPProducts[1].Compiled == nil {
		t.Fatalf("unexpected SNMPProducts: %+v", p.SNMPProducts)
	}

	// OS rules.
	if len(p.OS.WindowsBuilds) != 15 {
		t.Fatalf("expected 15 windows_builds, got %d", len(p.OS.WindowsBuilds))
	}
	if p.OS.WindowsBuilds[0].Major != 10 || p.OS.WindowsBuilds[0].Minor != nil || p.OS.WindowsBuilds[0].MinBuild != 26100 {
		t.Fatalf("unexpected first windows_build: %+v", p.OS.WindowsBuilds[0])
	}
	// Vista / Server 2008 has minor == 0 explicitly.
	var foundVista bool
	for _, wb := range p.OS.WindowsBuilds {
		if wb.Major == 6 && wb.Minor != nil && *wb.Minor == 0 {
			foundVista = true
		}
	}
	if !foundVista {
		t.Fatal("expected Windows Vista / Server 2008 with explicit minor=0")
	}
	if len(p.OS.SNMPSysDescr) < 7 || len(p.OS.HintRules) != 8 {
		t.Fatalf("unexpected OS rules: snmp_sysdescr=%d hint_rules=%d", len(p.OS.SNMPSysDescr), len(p.OS.HintRules))
	}
	if !p.OS.HintRules[0].Exact || p.OS.HintRules[0].Hints[0] != "ot" {
		t.Fatalf("expected first hint rule to be exact 'ot', got %+v", p.OS.HintRules[0])
	}

	// Crypto rules.
	if len(p.Crypto.SSH.WeakKex) != 5 || len(p.Crypto.SSH.WeakCiphers) != 5 || len(p.Crypto.SSH.WeakMACSubstrings) != 2 {
		t.Fatalf("unexpected SSH crypto rules: %+v", p.Crypto.SSH)
	}
	if p.Crypto.SSH.TerrapinStrictKex != "kex-strict-s-v00@openssh.com" || p.Crypto.SSH.TerrapinChaCha != "chacha20-poly1305@openssh.com" {
		t.Fatalf("unexpected terrapin config: %+v", p.Crypto.SSH)
	}
	if p.Crypto.TLS.MinRSABits != 2048 || p.Crypto.TLS.MinECDSABits != 256 || p.Crypto.TLS.ExpiringDays != 30 {
		t.Fatalf("unexpected TLS crypto rules: %+v", p.Crypto.TLS)
	}

	// Probes: 11 declarative probes.
	if len(p.Probes) != 11 {
		t.Fatalf("expected 11 default probes, got %d", len(p.Probes))
	}
	probeByID := map[string]rules.ProbeRule{}
	for _, pr := range p.Probes {
		probeByID[pr.ID] = pr
	}
	bacnet, ok := probeByID["bacnet-udp-exposed"]
	if !ok || !bacnet.SafeSkip || !bytes.Equal(bacnet.Match.PrefixBytes, []byte{0x81}) || len(bacnet.SendBytes) != 12 {
		t.Fatalf("unexpected bacnet probe: %+v", bacnet)
	}
	redis, ok := probeByID["redis-noauth"]
	if !ok || redis.OSHintRegexCompiled == nil || redis.Match.BodyRegexCompiled == nil {
		t.Fatalf("unexpected redis probe: %+v", redis)
	}
}

func TestLoadMissingAndEmptyDirReturnError(t *testing.T) {
	if _, err := rules.Load(""); err == nil {
		t.Fatal("expected error for empty rules dir, got nil")
	}
	if _, err := rules.Load(filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Fatal("expected error for nonexistent dir, got nil")
	}
	if _, err := rules.Load(t.TempDir()); err == nil {
		t.Fatal("expected error for empty dir with no YAML files, got nil")
	}
}

func TestLoadEmptyFilesAndSortedOrder(t *testing.T) {
	dir := t.TempDir()
	// Empty file, comment-only file, ignored non-yaml file, ignored subdirectory.
	mustWrite(t, filepath.Join(dir, "00-empty.yaml"), "")
	mustWrite(t, filepath.Join(dir, "01-comments.yml"), "# just a comment\n")
	mustWrite(t, filepath.Join(dir, "README.txt"), "not yaml: [broken")
	if err := os.Mkdir(filepath.Join(dir, "subdir.yaml"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(dir, "10-first.yaml"), `
checks:
  - id: RBS-9001
    title: First title
    family: Custom
    severity: low
`)
	mustWrite(t, filepath.Join(dir, "20-second.yml"), `
checks:
  - id: RBS-9001
    title: Second title
    severity: high
`)
	p, err := rules.LoadDirs(rules.DefaultDir(), dir)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	c, ok := p.Check("RBS-9001")
	if !ok {
		t.Fatal("missing RBS-9001")
	}
	if c.Title != "Second title" || c.Family != "Custom" || c.Severity != rules.SevHigh {
		t.Fatalf("unexpected merged check: %+v", c)
	}
}

func TestLoadMergeRules(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "custom.yaml"), `
checks:
  - id: RBS-1001
    disabled: true
  - id: RBS-1003
    severity: high
  - id: RBS-1004
    severity: 0
  - id: RBS-9999
    title: Custom Check
    family: Custom
    severity: critical
    cvss: 9.1
    description: Custom weakness
    solution: Fix it

probes:
  - id: ssdp-udp-exposed
    disabled: true
  - id: docker-api-unauth
    protocol: http
    ports: [2375, 23750]
    method: GET
    path: /version
    match:
      status: [200]
      body_contains: ["ApiVersion"]
    service:
      name: docker
      product: Custom Docker
    finding:
      check_id: RBS-1303
      evidence: "Custom docker"
  - id: custom-probe
    protocol: tcp
    ports: [9999]
    send: "PING\r\n"
    match:
      body_prefix: "PONG"
    service:
      name: custom
      product: CustomSvc
    finding:
      check_id: RBS-9999
      evidence: "Custom PONG"

banner_rules:
  - regex: 'CustomSSH_([0-9.]+)'
    product: CustomSSH
    vendor: custom
    cpe_product: customssh
    service: ssh

snmp_products:
  - regex: 'CustomOS ([0-9.]+)'
    part: o
    vendor: custom
    cpe_product: customos

os:
  windows_builds:
    - major: 10
      min_build: 99999
      name: Windows Future
  snmp_sysdescr:
    - contains_any: ["customrouter"]
      name: Custom RouterOS
      family: Network
      device_type: network
      confidence: 95
  hint_rules:
    - hints: ["customlinux"]
      name: Custom Linux
      family: Linux
      device_type: server
      confidence: 80

ports:
  add_common: [65000, 80]
  udp: [53, 161]
  add_udp: [5353]
  add_discovery_tcp: [2222]
  add_tls_ports: [9444]
  well_known_names:
    65000: custom-svc
  ot_ports:
    65001:
      name: Custom OT
      allow_tls: true

crypto:
  ssh:
    weak_kex: ["custom-weak-kex", "rsa1024-sha1"]
    weak_ciphers: ["custom-cipher"]
  tls:
    min_rsa_bits: 3072
`)

	p, err := rules.LoadDirs(rules.DefaultDir(), dir)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	// Checks merge & disable.
	if _, ok := p.Check("RBS-1001"); ok {
		t.Fatal("RBS-1001 should be disabled")
	}
	if c, ok := p.Check("RBS-1003"); !ok || c.Severity != rules.SevHigh || c.Title == "" {
		t.Fatalf("RBS-1003 override failed: %+v", c)
	}
	if c, ok := p.Check("RBS-1004"); !ok || c.Severity != rules.SevInfo {
		t.Fatalf("RBS-1004 severity=0 override failed: %+v", c)
	}
	if c, ok := p.Check("RBS-9999"); !ok || c.Severity != rules.SevCritical {
		t.Fatalf("RBS-9999 add failed: %+v", c)
	}

	// Probes: disabled removed, overridden in place, new appended.
	// Original index 1 was docker-api-unauth; ssdp-udp-exposed removed; custom-probe appended.
	if len(p.Probes) != 11 { // 11 - 1 disabled + 1 new = 11
		t.Fatalf("expected 11 probes, got %d", len(p.Probes))
	}
	if p.Probes[1].ID != "docker-api-unauth" || p.Probes[1].Service.Product != "Custom Docker" || len(p.Probes[1].Ports) != 2 {
		t.Fatalf("docker-api-unauth not overridden in place: %+v", p.Probes[1])
	}
	if p.Probes[len(p.Probes)-1].ID != "custom-probe" {
		t.Fatalf("custom-probe not appended: last=%s", p.Probes[len(p.Probes)-1].ID)
	}
	for _, pr := range p.Probes {
		if pr.ID == "ssdp-udp-exposed" {
			t.Fatal("ssdp-udp-exposed should have been removed")
		}
	}

	// Prepend order for banner_rules, snmp_products, os.
	if p.BannerRules[0].Product != "CustomSSH" || p.BannerRules[0].Part != "a" {
		t.Fatalf("banner_rules not prepended: %+v", p.BannerRules[0])
	}
	if p.SNMPProducts[0].Vendor != "custom" {
		t.Fatalf("snmp_products not prepended: %+v", p.SNMPProducts[0])
	}
	if p.OS.WindowsBuilds[0].Name != "Windows Future" {
		t.Fatalf("windows_builds not prepended: %+v", p.OS.WindowsBuilds[0])
	}
	if p.OS.SNMPSysDescr[0].Name != "Custom RouterOS" {
		t.Fatalf("snmp_sysdescr not prepended: %+v", p.OS.SNMPSysDescr[0])
	}
	if p.OS.HintRules[0].Name != "Custom Linux" {
		t.Fatalf("hint_rules not prepended: %+v", p.OS.HintRules[0])
	}

	// Ports merge.
	if !reflect.DeepEqual(p.Ports.UDP, []int{53, 161, 5353}) {
		t.Fatalf("UDP replace+add failed: %v", p.Ports.UDP)
	}
	if p.WellKnownName(65000) != "custom-svc" || p.WellKnownName(22) != "ssh" {
		t.Fatalf("well_known_names merge failed")
	}
	if !p.IsTLSPort(9444) || !p.IsTLSPort(443) {
		t.Fatalf("add_tls_ports failed")
	}
	if ot, ok := p.OTPortInfo(65001); !ok || !ot.AllowTLS || ot.Name != "Custom OT" {
		t.Fatalf("ot_ports merge failed: %+v", ot)
	}
	count80 := 0
	found65000 := false
	for _, port := range p.Ports.Common {
		if port == 80 {
			count80++
		}
		if port == 65000 {
			found65000 = true
		}
	}
	if count80 != 1 || !found65000 {
		t.Fatalf("add_common dedup failed: count80=%d found65000=%v", count80, found65000)
	}

	// Crypto merge.
	if p.Crypto.TLS.MinRSABits != 3072 || p.Crypto.TLS.MinECDSABits != 256 || p.Crypto.TLS.ExpiringDays != 30 {
		t.Fatalf("TLS thresholds merge failed: %+v", p.Crypto.TLS)
	}
	if len(p.Crypto.SSH.WeakKex) != 6 { // 5 defaults + 1 new (rsa1024-sha1 deduped)
		t.Fatalf("SSH weak_kex dedup failed: %v", p.Crypto.SSH.WeakKex)
	}
}

func TestLoadValidationErrors(t *testing.T) {
	cases := []struct {
		name    string
		content string
		wantErr string
	}{
		{
			name:    "unknown-field",
			content: "bogus_key: 123\n",
			wantErr: "bogus_key",
		},
		{
			name: "invalid-severity-string",
			content: `
checks:
  - id: RBS-9001
    title: Bad
    family: Test
    severity: urgent
`,
			wantErr: "severity",
		},
		{
			name: "invalid-severity-int",
			content: `
checks:
  - id: RBS-9001
    title: Bad
    family: Test
    severity: 5
`,
			wantErr: "severity",
		},
		{
			name: "invalid-severity-non-scalar",
			content: `
checks:
  - id: RBS-9001
    title: Bad
    family: Test
    severity: [high]
`,
			wantErr: "severity",
		},
		{
			name: "invalid-port-zero",
			content: `
ports:
  add_common: [0]
`,
			wantErr: "port",
		},
		{
			name: "invalid-port-high",
			content: `
ports:
  add_udp: [65536]
`,
			wantErr: "port",
		},
		{
			name: "invalid-http-port-zero",
			content: `
ports:
  http_ports: [0]
`,
			wantErr: "port",
		},
		{
			name: "invalid-add-http-port-high",
			content: `
ports:
  add_http_ports: [65536]
`,
			wantErr: "port",
		},
		{
			name: "invalid-ot-port-empty-name",
			content: `
ports:
  ot_ports:
    55555:
      allow_tls: true
`,
			wantErr: "name",
		},
		{
			name: "invalid-banner-regex",
			content: `
banner_rules:
  - regex: "[unclosed"
    product: Broken
`,
			wantErr: "regex",
		},
		{
			name: "invalid-snmp-product-regex",
			content: `
snmp_products:
  - regex: "[unclosed"
    part: o
    vendor: acme
    cpe_product: os
`,
			wantErr: "regex",
		},
		{
			name: "invalid-os-sysdescr-regex",
			content: `
os:
  snmp_sysdescr:
    - regex: "[unclosed"
      name: Bad
      family: Linux
      confidence: 50
`,
			wantErr: "regex",
		},
		{
			name: "invalid-os-sysdescr-no-matcher",
			content: `
os:
  snmp_sysdescr:
    - name: Bad
      family: Linux
      confidence: 50
`,
			wantErr: "contains",
		},
		{
			name: "invalid-crypto-negative-threshold",
			content: `
crypto:
  tls:
    min_rsa_bits: -1
`,
			wantErr: "negative",
		},
		{
			name: "invalid-probe-send-hex",
			content: `
probes:
  - id: bad-hex
    protocol: udp
    ports: [1234]
    send_hex: "zzzz"
`,
			wantErr: "send_hex",
		},
		{
			name: "invalid-probe-send-and-send-hex",
			content: `
probes:
  - id: both-send
    protocol: udp
    ports: [1234]
    send: "hi"
    send_hex: "6869"
`,
			wantErr: "send_hex",
		},
		{
			name: "invalid-probe-prefix-hex",
			content: `
probes:
  - id: bad-prefix-hex
    protocol: udp
    ports: [1234]
    send: "hi"
    match:
      prefix_hex: "0"
`,
			wantErr: "prefix_hex",
		},
		{
			name: "invalid-probe-body-regex",
			content: `
probes:
  - id: bad-body-re
    protocol: tcp
    ports: [1234]
    match:
      body_regex: "[unclosed"
`,
			wantErr: "body_regex",
		},
		{
			name: "invalid-probe-os-hint-regex",
			content: `
probes:
  - id: bad-os-re
    protocol: tcp
    ports: [1234]
    os_hint_regex: "[unclosed"
`,
			wantErr: "os_hint_regex",
		},
		{
			name: "invalid-probe-protocol",
			content: `
probes:
  - id: bad-proto
    protocol: icmp
    ports: [1234]
`,
			wantErr: "protocol",
		},
		{
			name: "dangling-probe-check-id",
			content: `
probes:
  - id: dangling
    protocol: tcp
    ports: [1234]
    finding:
      check_id: RBS-DOES-NOT-EXIST
      evidence: "boom"
`,
			wantErr: "RBS-DOES-NOT-EXIST",
		},
		{
			name: "missing-check-title",
			content: `
checks:
  - id: RBS-9002
    family: Test
    severity: low
`,
			wantErr: "title",
		},
		{
			name: "missing-check-family",
			content: `
checks:
  - id: RBS-9003
    title: No family
    severity: low
`,
			wantErr: "family",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			fname := tc.name + ".yaml"
			mustWrite(t, filepath.Join(dir, fname), tc.content)
			_, err := rules.Load(dir)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantErr)) {
				t.Fatalf("error %q does not mention %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestLoadNonDirReturnsError(t *testing.T) {
	f := filepath.Join(t.TempDir(), "not-a-dir.yaml")
	mustWrite(t, f, "checks: []\n")
	if _, err := rules.Load(f); err == nil {
		t.Fatal("expected error when passing a regular file to Load")
	}
}

func TestPackImmutabilityAndSeverityString(t *testing.T) {
	p := rules.Default()
	cp := p.CommonPorts()
	orig := cp[0]
	cp[0] = 65535
	if p.CommonPorts()[0] != orig {
		t.Fatal("mutating CommonPorts() affected Pack")
	}

	dp := p.DiscoveryTCPPorts()
	origD := dp[0]
	dp[0] = 65535
	if p.DiscoveryTCPPorts()[0] != origD {
		t.Fatal("mutating DiscoveryTCPPorts() affected Pack")
	}

	up := p.UDPPorts()
	origU := up[0]
	up[0] = 65535
	if p.UDPPorts()[0] != origU {
		t.Fatal("mutating UDPPorts() affected Pack")
	}

	wantSev := map[rules.Severity]string{
		rules.SevInfo:     "info",
		rules.SevLow:      "low",
		rules.SevMedium:   "medium",
		rules.SevHigh:     "high",
		rules.SevCritical: "critical",
	}
	for s, name := range wantSev {
		if s.String() != name {
			t.Errorf("Severity(%d).String() = %q, want %q", s.Int(), s.String(), name)
		}
	}
}

func TestLoadMultiFileAndIntraFilePrependOrder(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "10-first.yaml"), `
banner_rules:
  - regex: 'FirstA/([0-9.]+)'
    product: FirstA
  - regex: 'FirstB/([0-9.]+)'
    product: FirstB
os:
  hint_rules:
    - hints: ["hint-a1"]
      name: HintA1
      family: Linux
      confidence: 80
    - hints: ["hint-a2"]
      name: HintA2
      family: Linux
      confidence: 80
`)
	mustWrite(t, filepath.Join(dir, "99-second.yaml"), `
banner_rules:
  - regex: 'SecondA/([0-9.]+)'
    product: SecondA
  - regex: 'SecondB/([0-9.]+)'
    product: SecondB
os:
  hint_rules:
    - hints: ["hint-b1"]
      name: HintB1
      family: Linux
      confidence: 90
    - hints: ["hint-b2"]
      name: HintB2
      family: Linux
      confidence: 90
`)

	p, err := rules.LoadDirs(rules.DefaultDir(), dir)
	if err != nil {
		t.Fatalf("LoadDirs failed: %v", err)
	}
	wantBanners := []string{"SecondA", "SecondB", "FirstA", "FirstB"}
	if len(p.BannerRules) < len(wantBanners)+1 {
		t.Fatalf("too few banner rules: %d", len(p.BannerRules))
	}
	for i, want := range wantBanners {
		if p.BannerRules[i].Product != want {
			t.Fatalf("BannerRules[%d].Product = %q, want %q (order: %v)", i, p.BannerRules[i].Product, want, wantBanners)
		}
	}
	wantHints := []string{"HintB1", "HintB2", "HintA1", "HintA2"}
	if len(p.OS.HintRules) < len(wantHints)+1 {
		t.Fatalf("too few hint rules: %d", len(p.OS.HintRules))
	}
	for i, want := range wantHints {
		if p.OS.HintRules[i].Name != want {
			t.Fatalf("HintRules[%d].Name = %q, want %q", i, p.OS.HintRules[i].Name, want)
		}
	}
}

func TestHTTPPortsReplaceAndAppend(t *testing.T) {
	// Append preserves default http_ports and adds new ports.
	appendDir := t.TempDir()
	mustWrite(t, filepath.Join(appendDir, "append.yaml"), `
ports:
  add_http_ports: [18080, 18081]
`)
	p, err := rules.LoadDirs(rules.DefaultDir(), appendDir)
	if err != nil {
		t.Fatalf("LoadDirs append failed: %v", err)
	}
	if !p.IsHTTPPort(80) || !p.IsHTTPPort(8080) || !p.IsHTTPPort(18080) || !p.IsHTTPPort(18081) {
		t.Fatalf("add_http_ports failed: 80=%v 8080=%v 18080=%v 18081=%v",
			p.IsHTTPPort(80), p.IsHTTPPort(8080), p.IsHTTPPort(18080), p.IsHTTPPort(18081))
	}

	// Non-empty http_ports replaces defaults, then add_http_ports appends to the replacement.
	replaceDir := t.TempDir()
	mustWrite(t, filepath.Join(replaceDir, "replace.yaml"), `
ports:
  http_ports: [8082, 8083]
  add_http_ports: [8084]
`)
	p2, err := rules.LoadDirs(rules.DefaultDir(), replaceDir)
	if err != nil {
		t.Fatalf("LoadDirs replace failed: %v", err)
	}
	if p2.IsHTTPPort(80) || p2.IsHTTPPort(8080) {
		t.Fatalf("http_ports did not replace defaults: 80=%v 8080=%v", p2.IsHTTPPort(80), p2.IsHTTPPort(8080))
	}
	if !p2.IsHTTPPort(8082) || !p2.IsHTTPPort(8083) || !p2.IsHTTPPort(8084) {
		t.Fatalf("http_ports replace+append mismatch: 8082=%v 8083=%v 8084=%v",
			p2.IsHTTPPort(8082), p2.IsHTTPPort(8083), p2.IsHTTPPort(8084))
	}
}

func TestDiscoveryTCPLargeLoadMergeAndFallback(t *testing.T) {
	def := rules.Default()
	wantDef := []int{80, 443, 22, 445, 3389, 8080}
	if got := def.DiscoveryTCPLargePorts(); !reflect.DeepEqual(got, wantDef) {
		t.Fatalf("default DiscoveryTCPLargePorts = %v, want %v", got, wantDef)
	}

	// Extending via add_discovery_tcp_large.
	addDir := t.TempDir()
	mustWrite(t, filepath.Join(addDir, "90-ot.yaml"), `
ports:
  add_discovery_tcp_large: [502, 102, 80]
`)
	pAdd, err := rules.LoadDirs(rules.DefaultDir(), addDir)
	if err != nil {
		t.Fatalf("LoadDirs add_discovery_tcp_large: %v", err)
	}
	wantAdded := []int{80, 443, 22, 445, 3389, 8080, 502, 102}
	if got := pAdd.DiscoveryTCPLargePorts(); !reflect.DeepEqual(got, wantAdded) {
		t.Fatalf("extended DiscoveryTCPLargePorts = %v, want %v", got, wantAdded)
	}

	// Replacing via discovery_tcp_large.
	repDir := t.TempDir()
	mustWrite(t, filepath.Join(repDir, "90-custom.yaml"), `
ports:
  discovery_tcp_large: [80, 443]
`)
	pRep, err := rules.LoadDirs(rules.DefaultDir(), repDir)
	if err != nil {
		t.Fatalf("LoadDirs replace discovery_tcp_large: %v", err)
	}
	if got := pRep.DiscoveryTCPLargePorts(); !reflect.DeepEqual(got, []int{80, 443}) {
		t.Fatalf("replaced DiscoveryTCPLargePorts = %v, want [80 443]", got)
	}

	// Invalid port rejected.
	badDir := t.TempDir()
	mustWrite(t, filepath.Join(badDir, "90-bad.yaml"), `
ports:
  discovery_tcp_large: [70000]
`)
	if _, err := rules.LoadDirs(rules.DefaultDir(), badDir); err == nil {
		t.Fatal("expected error for out-of-range discovery_tcp_large port")
	}

	// Fallback to DiscoveryTCPPorts when DiscoveryTCPLarge is empty.
	emptyLarge := &rules.Pack{Ports: rules.PortsConfig{DiscoveryTCP: []int{22, 80}}}
	if got := emptyLarge.DiscoveryTCPLargePorts(); !reflect.DeepEqual(got, []int{22, 80}) {
		t.Fatalf("fallback DiscoveryTCPLargePorts = %v, want [22 80]", got)
	}
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
