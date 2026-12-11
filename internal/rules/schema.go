// Package rules loads, merges, and validates the scanner's YAML rule files
// from disk.
package rules

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Severity represents a finding severity on the scanner's 0..4 scale.
type Severity int

const (
	SevInfo     Severity = 0
	SevLow      Severity = 1
	SevMedium   Severity = 2
	SevHigh     Severity = 3
	SevCritical Severity = 4
)

// Int returns the numeric severity value (0..4).
func (s Severity) Int() int { return int(s) }

// String returns the canonical lowercase severity name.
func (s Severity) String() string {
	switch s {
	case SevInfo:
		return "info"
	case SevLow:
		return "low"
	case SevMedium:
		return "medium"
	case SevHigh:
		return "high"
	case SevCritical:
		return "critical"
	default:
		return fmt.Sprintf("severity(%d)", int(s))
	}
}

// UnmarshalYAML accepts an integer 0..4 or a case-insensitive string
// ("info", "low", "medium", "high", "critical").
func (s *Severity) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.ScalarNode {
		return fmt.Errorf("severity must be an integer (0..4) or string")
	}
	raw := strings.TrimSpace(value.Value)
	if n, err := strconv.Atoi(raw); err == nil {
		if n < int(SevInfo) || n > int(SevCritical) {
			return fmt.Errorf("severity %d out of range 0..4", n)
		}
		*s = Severity(n)
		return nil
	}
	switch strings.ToLower(raw) {
	case "info":
		*s = SevInfo
	case "low":
		*s = SevLow
	case "medium":
		*s = SevMedium
	case "high":
		*s = SevHigh
	case "critical":
		*s = SevCritical
	default:
		return fmt.Errorf("invalid severity %q (want 0..4 or info|low|medium|high|critical)", raw)
	}
	return nil
}

// OTPort describes an industrial / OT protocol port.
type OTPort struct {
	Name        string `yaml:"name"`
	AllowTLS    bool   `yaml:"allow_tls"`
	VerifyNonOT bool   `yaml:"verify_non_ot"`
}

// PortsConfig holds the resolved port lists and lookup maps in a Pack.
type PortsConfig struct {
	Common            []int
	DiscoveryTCP      []int
	DiscoveryTCPLarge []int
	UDP               []int
	TLSPorts       map[int]bool
	HTTPPorts      map[int]bool
	WellKnownNames map[int]string
	OTPorts        map[int]OTPort
}

// CheckDef defines a security check in the catalog.
type CheckDef struct {
	ID          string   `yaml:"id"`
	Title       string   `yaml:"title"`
	Family      string   `yaml:"family"`
	Severity    Severity `yaml:"severity"`
	CVSS        float64  `yaml:"cvss"`
	Intrusive   bool     `yaml:"intrusive"`
	Description string   `yaml:"description"`
	Solution    string   `yaml:"solution"`
	References  []string `yaml:"references"`
	CVEs        []string `yaml:"cves"`
}

// BannerRule matches a product/version/CPE from a service banner or header.
type BannerRule struct {
	Regex      string         `yaml:"regex"`
	Product    string         `yaml:"product"`
	Part       string         `yaml:"part"`
	Vendor     string         `yaml:"vendor"`
	CPEProduct string         `yaml:"cpe_product"`
	Service    string         `yaml:"service"`
	Compiled   *regexp.Regexp `yaml:"-"`
}

// SNMPProductRule extracts an OS/product CPE from an SNMP sysDescr string.
type SNMPProductRule struct {
	Regex      string         `yaml:"regex"`
	Part       string         `yaml:"part"`
	Vendor     string         `yaml:"vendor"`
	CPEProduct string         `yaml:"cpe_product"`
	Compiled   *regexp.Regexp `yaml:"-"`
}

// WindowsBuildRule maps NTLM major/minor/build numbers to a Windows name.
type WindowsBuildRule struct {
	Major    int    `yaml:"major"`
	Minor    *int   `yaml:"minor"` // nil matches any minor version
	MinBuild int    `yaml:"min_build"`
	Name     string `yaml:"name"`
}

// SNMPSysDescrRule infers an OS guess from an SNMP sysDescr string.
type SNMPSysDescrRule struct {
	Contains    []string       `yaml:"contains"`
	ContainsAny []string       `yaml:"contains_any"`
	Regex       string         `yaml:"regex"`
	Name        string         `yaml:"name"`
	Family      string         `yaml:"family"`
	DeviceType  string         `yaml:"device_type"`
	Confidence  int            `yaml:"confidence"`
	Compiled    *regexp.Regexp `yaml:"-"`
}

// OSHintRule maps collected host hints to an OS guess.
type OSHintRule struct {
	Hints      []string `yaml:"hints"`
	Exact      bool     `yaml:"exact"`
	Name       string   `yaml:"name"`
	Family     string   `yaml:"family"`
	DeviceType string   `yaml:"device_type"`
	Confidence int      `yaml:"confidence"`
}

// OSRules holds all OS fingerprinting rule tables.
type OSRules struct {
	WindowsBuilds []WindowsBuildRule `yaml:"windows_builds"`
	SNMPSysDescr  []SNMPSysDescrRule `yaml:"snmp_sysdescr"`
	HintRules     []OSHintRule       `yaml:"hint_rules"`
}

// SSHCryptoRules defines weak SSH algorithm criteria and Terrapin identifiers.
type SSHCryptoRules struct {
	WeakKex           []string `yaml:"weak_kex"`
	CBCSubstrings     []string `yaml:"cbc_substrings"`
	WeakCiphers       []string `yaml:"weak_ciphers"`
	WeakMACSubstrings []string `yaml:"weak_mac_substrings"`
	TerrapinStrictKex string   `yaml:"terrapin_strict_kex"`
	TerrapinChaCha    string   `yaml:"terrapin_chacha"`
}

// TLSCryptoRules defines TLS certificate and key strength thresholds.
type TLSCryptoRules struct {
	MinRSABits   int `yaml:"min_rsa_bits"`
	MinECDSABits int `yaml:"min_ecdsa_bits"`
	ExpiringDays int `yaml:"expiring_days"`
}

// CryptoRules holds SSH and TLS cryptographic assessment rules.
type CryptoRules struct {
	SSH SSHCryptoRules `yaml:"ssh"`
	TLS TLSCryptoRules `yaml:"tls"`
}

// ProbeCPE identifies the CPE template attached when a probe matches.
type ProbeCPE struct {
	Part    string `yaml:"part"`
	Vendor  string `yaml:"vendor"`
	Product string `yaml:"product"`
}

// ProbeService describes the service metadata set when a probe matches.
type ProbeService struct {
	Name    string    `yaml:"name"`
	Product string    `yaml:"product"`
	CPE     *ProbeCPE `yaml:"cpe"`
}

// ProbeMatch defines how a probe response is matched and version-extracted.
type ProbeMatch struct {
	Status            []int          `yaml:"status"`
	BodyContains      []string       `yaml:"body_contains"`
	BodyPrefix        string         `yaml:"body_prefix"`
	PrefixHex         string         `yaml:"prefix_hex"`
	BodyRegex         string         `yaml:"body_regex"`
	PrefixBytes       []byte         `yaml:"-"`
	BodyRegexCompiled *regexp.Regexp `yaml:"-"`
}

// ProbeFinding describes the finding emitted when a probe matches.
type ProbeFinding struct {
	CheckID  string `yaml:"check_id"`
	Evidence string `yaml:"evidence"`
}

// ProbeRule defines a declarative network probe.
type ProbeRule struct {
	ID                  string         `yaml:"id"`
	Disabled            bool           `yaml:"disabled"`
	Protocol            string         `yaml:"protocol"` // http | https | http_any | tcp | udp
	Ports               []int          `yaml:"ports"`
	SafeSkip            bool           `yaml:"safe_skip"`
	Method              string         `yaml:"method"`
	Path                string         `yaml:"path"`
	Send                string         `yaml:"send"`
	SendHex             string         `yaml:"send_hex"`
	SendBytes           []byte         `yaml:"-"`
	Match               ProbeMatch     `yaml:"match"`
	Service             ProbeService   `yaml:"service"`
	OSHint              string         `yaml:"os_hint"`
	OSHintRegex         string         `yaml:"os_hint_regex"`
	OSHintRegexCompiled *regexp.Regexp `yaml:"-"`
	Finding             *ProbeFinding  `yaml:"finding"`
}

// --- Internal YAML decode structs (strict KnownFields) ---

type ruleFile struct {
	Ports        *portsFile        `yaml:"ports"`
	Checks       []checkPatch      `yaml:"checks"`
	BannerRules  []BannerRule      `yaml:"banner_rules"`
	OSHints      []string          `yaml:"os_hints"`
	SNMPProducts []SNMPProductRule `yaml:"snmp_products"`
	OS           *OSRules          `yaml:"os"`
	Crypto       *CryptoRules      `yaml:"crypto"`
	Probes       []ProbeRule       `yaml:"probes"`
}

type portsFile struct {
	Common          []int          `yaml:"common"`
	AddCommon       []int          `yaml:"add_common"`
	DiscoveryTCP         []int          `yaml:"discovery_tcp"`
	AddDiscoveryTCP      []int          `yaml:"add_discovery_tcp"`
	DiscoveryTCPLarge    []int          `yaml:"discovery_tcp_large"`
	AddDiscoveryTCPLarge []int          `yaml:"add_discovery_tcp_large"`
	UDP             []int          `yaml:"udp"`
	AddUDP          []int          `yaml:"add_udp"`
	TLSPorts        []int          `yaml:"tls_ports"`
	AddTLSPorts     []int          `yaml:"add_tls_ports"`
	HTTPPorts       []int          `yaml:"http_ports"`
	AddHTTPPorts    []int          `yaml:"add_http_ports"`
	WellKnownNames  map[int]string `yaml:"well_known_names"`
	OTPorts         map[int]OTPort `yaml:"ot_ports"`
}

// checkPatch uses pointer fields for optional scalars so overrides can cleanly
// update a subset of fields (including setting severity to 0 or intrusive to false).
type checkPatch struct {
	ID          string    `yaml:"id"`
	Disabled    bool      `yaml:"disabled"`
	Title       *string   `yaml:"title"`
	Family      *string   `yaml:"family"`
	Severity    *Severity `yaml:"severity"`
	CVSS        *float64  `yaml:"cvss"`
	Intrusive   *bool     `yaml:"intrusive"`
	Description *string   `yaml:"description"`
	Solution    *string   `yaml:"solution"`
	References  *[]string `yaml:"references"`
	CVEs        *[]string `yaml:"cves"`
}
