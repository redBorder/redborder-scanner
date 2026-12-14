package rules

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"
)

const systemRulesDir = "/etc/rb-scanner/rules.d"

var (
	defaultOnce sync.Once
	defaultPack *Pack
	defaultErr  error
)

// DefaultDir resolves the default on-disk rules directory for tests and
// convenience helpers: RB_SCANNER_RULES_DIR, then the source checkout's
// rules/ directory when running non-trimpath builds (e.g. go test), then
// /etc/rb-scanner/rules.d.
func DefaultDir() string {
	if env := os.Getenv("RB_SCANNER_RULES_DIR"); env != "" {
		return env
	}
	if _, file, _, ok := runtime.Caller(0); ok && filepath.IsAbs(file) {
		repoRules := filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "rules"))
		if info, err := os.Stat(repoRules); err == nil && info.IsDir() {
			return repoRules
		}
	}
	if info, err := os.Stat(systemRulesDir); err == nil && info.IsDir() {
		return systemRulesDir
	}
	return systemRulesDir
}

// TryDefault returns the cached rules pack loaded from DefaultDir(), or an
// error if no valid rules directory is available. Unlike Default(), it never
// panics and is safe to call from package init.
func TryDefault() (*Pack, error) {
	defaultOnce.Do(func() {
		defaultPack, defaultErr = Load(DefaultDir())
	})
	return defaultPack, defaultErr
}

// Default returns the cached rules pack loaded from DefaultDir(). It panics
// if no valid on-disk rules directory can be loaded. Production callers should
// call Load(dir) directly and handle errors.
func Default() *Pack {
	p, err := TryDefault()
	if err != nil {
		panic("rules: cannot load default rules from disk: " + err.Error())
	}
	return p
}

// Load builds a fresh Pack strictly from *.yaml and *.yml files in dir in
// sorted filename order. It returns an error if dir is empty, missing, not a
// directory, or contains no YAML rule files.
func Load(dir string) (*Pack, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("rules directory must not be empty")
	}
	return LoadDirs(dir)
}

// LoadDirs builds a fresh Pack by loading all *.yaml and *.yml files from each
// directory in dirs in order (files within each directory are sorted lexically).
// Every directory must exist and at least one YAML file must be loaded.
// Later files override earlier ones: maps and keyed lists merge by ID, while
// first-match rule lists (banner_rules, snmp_products, os rules) are prepended
// so later override files match ahead of earlier base files.
func LoadDirs(dirs ...string) (*Pack, error) {
	if len(dirs) == 0 {
		return nil, errors.New("at least one rules directory is required")
	}
	b := newBuilder()
	loaded := 0
	for _, dir := range dirs {
		if strings.TrimSpace(dir) == "" {
			return nil, errors.New("rules directory must not be empty")
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, fmt.Errorf("read rules dir %s: %w", dir, err)
		}
		var files []string
		for _, e := range entries {
			if !e.IsDir() && isYAMLFile(e.Name()) {
				files = append(files, e.Name())
			}
		}
		sort.Strings(files)
		for _, name := range files {
			full := filepath.Join(dir, name)
			f, err := os.Open(full)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", full, err)
			}
			err = b.decodeAndMergeFile(f, full)
			f.Close()
			if err != nil {
				return nil, err
			}
			loaded++
		}
	}
	if loaded == 0 {
		return nil, fmt.Errorf("no YAML rule files found in %s", strings.Join(dirs, ", "))
	}
	return b.build()
}

func isYAMLFile(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	return ext == ".yaml" || ext == ".yml"
}

type builder struct {
	pack *Pack
}

func newBuilder() *builder {
	return &builder{
		pack: &Pack{
			Ports: PortsConfig{
				TLSPorts:       map[int]bool{},
				HTTPPorts:      map[int]bool{},
				WellKnownNames: map[int]string{},
				OTPorts:        map[int]OTPort{},
			},
			Checks: map[string]CheckDef{},
		},
	}
}

func (b *builder) decodeAndMergeFile(r io.Reader, source string) error {
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	var (
		fileBanners     []BannerRule
		fileSNMP        []SNMPProductRule
		fileWinBuilds   []WindowsBuildRule
		fileSNMPSysDesc []SNMPSysDescrRule
		fileHintRules   []OSHintRule
	)
	for {
		var rf ruleFile
		err := dec.Decode(&rf)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("%s: %w", source, err)
		}
		if err := b.merge(&rf); err != nil {
			return fmt.Errorf("%s: %w", source, err)
		}
		if len(rf.BannerRules) > 0 {
			fileBanners = append(fileBanners, rf.BannerRules...)
		}
		if len(rf.SNMPProducts) > 0 {
			fileSNMP = append(fileSNMP, rf.SNMPProducts...)
		}
		if rf.OS != nil {
			fileWinBuilds = append(fileWinBuilds, rf.OS.WindowsBuilds...)
			fileSNMPSysDesc = append(fileSNMPSysDesc, rf.OS.SNMPSysDescr...)
			fileHintRules = append(fileHintRules, rf.OS.HintRules...)
		}
	}
	// Prepend each later file's first-match lists ahead of earlier files while
	// keeping intra-file ordering intact.
	if len(fileBanners) > 0 {
		b.pack.BannerRules = append(fileBanners, b.pack.BannerRules...)
	}
	if len(fileSNMP) > 0 {
		b.pack.SNMPProducts = append(fileSNMP, b.pack.SNMPProducts...)
	}
	if len(fileWinBuilds) > 0 {
		b.pack.OS.WindowsBuilds = append(fileWinBuilds, b.pack.OS.WindowsBuilds...)
	}
	if len(fileSNMPSysDesc) > 0 {
		b.pack.OS.SNMPSysDescr = append(fileSNMPSysDesc, b.pack.OS.SNMPSysDescr...)
	}
	if len(fileHintRules) > 0 {
		b.pack.OS.HintRules = append(fileHintRules, b.pack.OS.HintRules...)
	}
	return nil
}

func (b *builder) merge(rf *ruleFile) error {
	if rf.Ports != nil {
		if err := b.mergePorts(rf.Ports); err != nil {
			return err
		}
	}
	for _, cp := range rf.Checks {
		if err := b.mergeCheck(cp); err != nil {
			return err
		}
	}
	if len(rf.OSHints) > 0 {
		b.pack.OSHints = dedupStrings(append(b.pack.OSHints, rf.OSHints...))
	}
	if rf.Crypto != nil {
		if err := b.mergeCrypto(rf.Crypto); err != nil {
			return err
		}
	}
	for _, pr := range rf.Probes {
		if err := b.mergeProbe(pr); err != nil {
			return err
		}
	}
	return nil
}

func (b *builder) mergePorts(pf *portsFile) error {
	for _, list := range []struct {
		name  string
		ports []int
	}{
		{"common", pf.Common},
		{"add_common", pf.AddCommon},
		{"discovery_tcp", pf.DiscoveryTCP},
		{"add_discovery_tcp", pf.AddDiscoveryTCP},
		{"discovery_tcp_large", pf.DiscoveryTCPLarge},
		{"add_discovery_tcp_large", pf.AddDiscoveryTCPLarge},
		{"udp", pf.UDP},
		{"add_udp", pf.AddUDP},
		{"tls_ports", pf.TLSPorts},
		{"add_tls_ports", pf.AddTLSPorts},
		{"http_ports", pf.HTTPPorts},
		{"add_http_ports", pf.AddHTTPPorts},
	} {
		if err := validatePortSlice(list.name, list.ports); err != nil {
			return err
		}
	}

	if len(pf.Common) > 0 {
		b.pack.Ports.Common = dedupInts(pf.Common)
	}
	if len(pf.AddCommon) > 0 {
		b.pack.Ports.Common = dedupInts(append(b.pack.Ports.Common, pf.AddCommon...))
	}
	if len(pf.DiscoveryTCP) > 0 {
		b.pack.Ports.DiscoveryTCP = dedupInts(pf.DiscoveryTCP)
	}
	if len(pf.AddDiscoveryTCP) > 0 {
		b.pack.Ports.DiscoveryTCP = dedupInts(append(b.pack.Ports.DiscoveryTCP, pf.AddDiscoveryTCP...))
	}
	if len(pf.DiscoveryTCPLarge) > 0 {
		b.pack.Ports.DiscoveryTCPLarge = dedupInts(pf.DiscoveryTCPLarge)
	}
	if len(pf.AddDiscoveryTCPLarge) > 0 {
		b.pack.Ports.DiscoveryTCPLarge = dedupInts(append(b.pack.Ports.DiscoveryTCPLarge, pf.AddDiscoveryTCPLarge...))
	}
	if len(pf.UDP) > 0 {
		b.pack.Ports.UDP = dedupInts(pf.UDP)
	}
	if len(pf.AddUDP) > 0 {
		b.pack.Ports.UDP = dedupInts(append(b.pack.Ports.UDP, pf.AddUDP...))
	}
	if len(pf.TLSPorts) > 0 {
		b.pack.Ports.TLSPorts = make(map[int]bool, len(pf.TLSPorts))
		for _, p := range pf.TLSPorts {
			b.pack.Ports.TLSPorts[p] = true
		}
	}
	for _, p := range pf.AddTLSPorts {
		b.pack.Ports.TLSPorts[p] = true
	}
	if len(pf.HTTPPorts) > 0 {
		b.pack.Ports.HTTPPorts = make(map[int]bool, len(pf.HTTPPorts))
		for _, p := range pf.HTTPPorts {
			b.pack.Ports.HTTPPorts[p] = true
		}
	}
	for _, p := range pf.AddHTTPPorts {
		b.pack.Ports.HTTPPorts[p] = true
	}
	for port, name := range pf.WellKnownNames {
		if err := validatePort("well_known_names", port); err != nil {
			return err
		}
		b.pack.Ports.WellKnownNames[port] = name
	}
	for port, ot := range pf.OTPorts {
		if err := validatePort("ot_ports", port); err != nil {
			return err
		}
		b.pack.Ports.OTPorts[port] = ot
	}
	return nil
}

func (b *builder) mergeCheck(cp checkPatch) error {
	if strings.TrimSpace(cp.ID) == "" {
		return fmt.Errorf("check entry missing id")
	}
	if cp.Disabled {
		delete(b.pack.Checks, cp.ID)
		return nil
	}
	c := b.pack.Checks[cp.ID]
	c.ID = cp.ID
	if cp.Title != nil {
		c.Title = *cp.Title
	}
	if cp.Family != nil {
		c.Family = *cp.Family
	}
	if cp.Severity != nil {
		c.Severity = *cp.Severity
	}
	if cp.CVSS != nil {
		c.CVSS = *cp.CVSS
	}
	if cp.Intrusive != nil {
		c.Intrusive = *cp.Intrusive
	}
	if cp.Description != nil {
		c.Description = *cp.Description
	}
	if cp.Solution != nil {
		c.Solution = *cp.Solution
	}
	if cp.References != nil {
		c.References = append([]string(nil), (*cp.References)...)
	}
	if cp.CVEs != nil {
		c.CVEs = append([]string(nil), (*cp.CVEs)...)
	}
	b.pack.Checks[cp.ID] = c
	return nil
}

func (b *builder) mergeCrypto(c *CryptoRules) error {
	ssh := &b.pack.Crypto.SSH
	ssh.WeakKex = dedupStrings(append(ssh.WeakKex, c.SSH.WeakKex...))
	ssh.CBCSubstrings = dedupStrings(append(ssh.CBCSubstrings, c.SSH.CBCSubstrings...))
	ssh.WeakCiphers = dedupStrings(append(ssh.WeakCiphers, c.SSH.WeakCiphers...))
	ssh.WeakMACSubstrings = dedupStrings(append(ssh.WeakMACSubstrings, c.SSH.WeakMACSubstrings...))
	if c.SSH.TerrapinStrictKex != "" {
		ssh.TerrapinStrictKex = c.SSH.TerrapinStrictKex
	}
	if c.SSH.TerrapinChaCha != "" {
		ssh.TerrapinChaCha = c.SSH.TerrapinChaCha
	}

	tlsCfg := &b.pack.Crypto.TLS
	if c.TLS.MinRSABits < 0 || c.TLS.MinECDSABits < 0 || c.TLS.ExpiringDays < 0 {
		return fmt.Errorf("crypto.tls thresholds must not be negative")
	}
	if c.TLS.MinRSABits > 0 {
		tlsCfg.MinRSABits = c.TLS.MinRSABits
	}
	if c.TLS.MinECDSABits > 0 {
		tlsCfg.MinECDSABits = c.TLS.MinECDSABits
	}
	if c.TLS.ExpiringDays > 0 {
		tlsCfg.ExpiringDays = c.TLS.ExpiringDays
	}
	return nil
}

func (b *builder) mergeProbe(pr ProbeRule) error {
	if strings.TrimSpace(pr.ID) == "" {
		return fmt.Errorf("probe entry missing id")
	}
	idx := -1
	for i := range b.pack.Probes {
		if b.pack.Probes[i].ID == pr.ID {
			idx = i
			break
		}
	}
	if pr.Disabled {
		if idx >= 0 {
			b.pack.Probes = append(b.pack.Probes[:idx], b.pack.Probes[idx+1:]...)
		}
		return nil
	}
	if idx >= 0 {
		b.pack.Probes[idx] = pr
	} else {
		b.pack.Probes = append(b.pack.Probes, pr)
	}
	return nil
}

func (b *builder) build() (*Pack, error) {
	p := b.pack
	if err := compileAndValidate(p); err != nil {
		return nil, err
	}
	return p, nil
}

func compileAndValidate(p *Pack) error {
	// Validate OT ports have names.
	for port, ot := range p.Ports.OTPorts {
		if err := validatePort("ot_ports", port); err != nil {
			return err
		}
		if strings.TrimSpace(ot.Name) == "" {
			return fmt.Errorf("ot_ports[%d]: name must not be empty", port)
		}
	}

	// Validate checks.
	for id, c := range p.Checks {
		if strings.TrimSpace(c.ID) == "" || c.ID != id {
			return fmt.Errorf("check %q has mismatched or empty id", id)
		}
		if strings.TrimSpace(c.Title) == "" {
			return fmt.Errorf("check %s: title must not be empty", id)
		}
		if strings.TrimSpace(c.Family) == "" {
			return fmt.Errorf("check %s: family must not be empty", id)
		}
		if c.Severity < SevInfo || c.Severity > SevCritical {
			return fmt.Errorf("check %s: severity %d out of range 0..4", id, c.Severity)
		}
	}

	// Compile & validate banner rules.
	for i := range p.BannerRules {
		br := &p.BannerRules[i]
		if br.Regex == "" {
			return fmt.Errorf("banner_rules[%d]: regex must not be empty", i)
		}
		re, err := regexp.Compile(br.Regex)
		if err != nil {
			return fmt.Errorf("banner_rules[%d] (%s): invalid regex: %w", i, br.Product, err)
		}
		if strings.TrimSpace(br.Product) == "" {
			return fmt.Errorf("banner_rules[%d]: product must not be empty", i)
		}
		if br.Part == "" {
			br.Part = "a"
		}
		br.Compiled = re
	}

	// Compile & validate SNMP product rules.
	for i := range p.SNMPProducts {
		sr := &p.SNMPProducts[i]
		if sr.Regex == "" {
			return fmt.Errorf("snmp_products[%d]: regex must not be empty", i)
		}
		re, err := regexp.Compile(sr.Regex)
		if err != nil {
			return fmt.Errorf("snmp_products[%d]: invalid regex: %w", i, err)
		}
		sr.Compiled = re
	}

	// Validate OS rules.
	for i, wb := range p.OS.WindowsBuilds {
		if wb.Major <= 0 || wb.MinBuild < 0 || strings.TrimSpace(wb.Name) == "" {
			return fmt.Errorf("os.windows_builds[%d]: invalid entry", i)
		}
	}
	for i := range p.OS.SNMPSysDescr {
		sr := &p.OS.SNMPSysDescr[i]
		if len(sr.Contains) == 0 && len(sr.ContainsAny) == 0 && sr.Regex == "" {
			return fmt.Errorf("os.snmp_sysdescr[%d]: must specify contains, contains_any, or regex", i)
		}
		if sr.Regex != "" {
			re, err := regexp.Compile(sr.Regex)
			if err != nil {
				return fmt.Errorf("os.snmp_sysdescr[%d]: invalid regex: %w", i, err)
			}
			sr.Compiled = re
		}
		if strings.TrimSpace(sr.Name) == "" || strings.TrimSpace(sr.Family) == "" {
			return fmt.Errorf("os.snmp_sysdescr[%d]: name and family must not be empty", i)
		}
		if sr.Confidence < 0 || sr.Confidence > 100 {
			return fmt.Errorf("os.snmp_sysdescr[%d]: confidence %d out of range 0..100", i, sr.Confidence)
		}
	}
	for i, hr := range p.OS.HintRules {
		if len(hr.Hints) == 0 || strings.TrimSpace(hr.Name) == "" || strings.TrimSpace(hr.Family) == "" {
			return fmt.Errorf("os.hint_rules[%d]: hints, name, and family must not be empty", i)
		}
		if hr.Confidence < 0 || hr.Confidence > 100 {
			return fmt.Errorf("os.hint_rules[%d]: confidence %d out of range 0..100", i, hr.Confidence)
		}
	}

	// Validate probes.
	for i := range p.Probes {
		pr := &p.Probes[i]
		switch pr.Protocol {
		case "http", "https", "http_any", "tcp", "udp":
		default:
			return fmt.Errorf("probe %s: invalid protocol %q", pr.ID, pr.Protocol)
		}
		if err := validatePortSlice("probe "+pr.ID+" ports", pr.Ports); err != nil {
			return err
		}
		if pr.Send != "" && pr.SendHex != "" {
			return fmt.Errorf("probe %s: cannot specify both send and send_hex", pr.ID)
		}
		if pr.SendHex != "" {
			raw, err := hex.DecodeString(pr.SendHex)
			if err != nil {
				return fmt.Errorf("probe %s: invalid send_hex: %w", pr.ID, err)
			}
			pr.SendBytes = raw
		} else if pr.Send != "" {
			pr.SendBytes = []byte(pr.Send)
		}
		if pr.Match.PrefixHex != "" {
			raw, err := hex.DecodeString(pr.Match.PrefixHex)
			if err != nil {
				return fmt.Errorf("probe %s: invalid prefix_hex: %w", pr.ID, err)
			}
			pr.Match.PrefixBytes = raw
		}
		if pr.Match.BodyRegex != "" {
			re, err := regexp.Compile(pr.Match.BodyRegex)
			if err != nil {
				return fmt.Errorf("probe %s: invalid body_regex: %w", pr.ID, err)
			}
			pr.Match.BodyRegexCompiled = re
		}
		if pr.OSHintRegex != "" {
			re, err := regexp.Compile(pr.OSHintRegex)
			if err != nil {
				return fmt.Errorf("probe %s: invalid os_hint_regex: %w", pr.ID, err)
			}
			pr.OSHintRegexCompiled = re
		}
		if pr.Finding != nil && pr.Finding.CheckID != "" {
			if _, ok := p.Checks[pr.Finding.CheckID]; !ok {
				return fmt.Errorf("probe %s: finding check_id %q does not exist in checks catalog", pr.ID, pr.Finding.CheckID)
			}
		}
	}

	return nil
}

func validatePort(ctx string, port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("%s: port %d out of range 1..65535", ctx, port)
	}
	return nil
}

func validatePortSlice(ctx string, ports []int) error {
	for _, port := range ports {
		if err := validatePort(ctx, port); err != nil {
			return err
		}
	}
	return nil
}

func dedupInts(in []int) []int {
	seen := make(map[int]bool, len(in))
	out := make([]int, 0, len(in))
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func dedupStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
