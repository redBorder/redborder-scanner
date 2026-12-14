// Package checks is the catalog of weaknesses the engine detects by itself
// (misconfigurations, cleartext protocols, unauthenticated services, weak
// TLS/SSH). Each one has a stable ID that the webui uses as the finding key,
// for rules (accept / false positive / severity override) and history.
package checks

import (
	"sort"

	"redborder-scanner/internal/report"
	"redborder-scanner/internal/rules"
)

// Families group checks in the UI.
const (
	FamilyCleartext = "Cleartext protocols"
	FamilyTLS       = "SSL/TLS"
	FamilySSH       = "SSH"
	FamilyAuth      = "Unauthenticated services"
	FamilyNetwork   = "Network services"
	FamilyWeb       = "Web servers"
	FamilyWindows   = "Windows"
	FamilyOT        = "Industrial (OT)"
)

// Check describes one weakness.
type Check struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Family      string   `json:"family"`
	Severity    int      `json:"severity"`
	CVSS        float64  `json:"cvss"`
	Intrusive   bool     `json:"intrusive"` // sends more than a passive handshake (skipped in safe mode)
	Description string   `json:"description"`
	Solution    string   `json:"solution"`
	References  []string `json:"references,omitempty"`
	CVEs        []string `json:"cves,omitempty"`
}

// Catalog of every check, by ID, populated from the default on-disk rules pack when available.
var Catalog = map[string]Check{}

// IDs of the checks.
const (
	TelnetEnabled         = "RBS-1001"
	FTPAnonymous          = "RBS-1002"
	FTPCleartext          = "RBS-1003"
	SMBv1Enabled          = "RBS-1004"
	SMBSigningNotRequired = "RBS-1005"
	RemoteShell           = "RBS-1006"
	TLS10Enabled          = "RBS-1101"
	TLS11Enabled          = "RBS-1102"
	TLSSweet32            = "RBS-1103"
	TLSRC4                = "RBS-1104"
	TLSCertExpired        = "RBS-1105"
	TLSCertSelfSigned     = "RBS-1106"
	TLSCertExpiring       = "RBS-1107"
	TLSWeakKey            = "RBS-1108"
	TLSSHA1Signature      = "RBS-1109"
	TLSMD5Signature       = "RBS-1110"
	TLSCertNotYetValid    = "RBS-1111"
	SSHWeakKex            = "RBS-1201"
	SSHCBCCiphers         = "RBS-1202"
	SSHWeakMAC            = "RBS-1203"
	SSHv1                 = "RBS-1204"
	SSHWeakCiphers        = "RBS-1205"
	SSHTerrapin           = "RBS-1206"
	RedisNoAuth           = "RBS-1301"
	ElasticNoAuth         = "RBS-1302"
	DockerAPINoAuth       = "RBS-1303"
	MemcachedExposed      = "RBS-1304"
	MongoDBNoAuth         = "RBS-1305"
	VNCNoAuth             = "RBS-1306"
	KubeletNoAuth         = "RBS-1307"
	EtcdNoAuth            = "RBS-1308"
	SNMPDefaultCommunity  = "RBS-1401"
	DNSOpenResolver       = "RBS-1402"
	SSDPExposed           = "RBS-1404"
	MemcachedUDP          = "RBS-1405"
	HTTPVersionDisclosure = "RBS-1501"
	HTTPCleartextLogin    = "RBS-1502"
	OTProtocolExposed     = "RBS-1601"
	RDPExposed            = "RBS-1602"
)

func init() {
	if p, err := rules.TryDefault(); err == nil {
		for id, def := range p.Checks {
			Catalog[id] = checkFromDef(def)
		}
	}
}

func checkFromDef(def rules.CheckDef) Check {
	var refs, cves []string
	if len(def.References) > 0 {
		refs = append([]string(nil), def.References...)
	}
	if len(def.CVEs) > 0 {
		cves = append([]string(nil), def.CVEs...)
	}
	return Check{
		ID:          def.ID,
		Title:       def.Title,
		Family:      def.Family,
		Severity:    def.Severity.Int(),
		CVSS:        def.CVSS,
		Intrusive:   def.Intrusive,
		Description: def.Description,
		Solution:    def.Solution,
		References:  refs,
		CVEs:        cves,
	}
}

func packOrDefault(p *rules.Pack) *rules.Pack {
	if p == nil {
		return rules.Default()
	}
	return p
}

// Lookup returns the check definition for id from p (or rules.Default() when p is nil).
func Lookup(p *rules.Pack, id string) (Check, bool) {
	def, ok := packOrDefault(p).Check(id)
	if !ok {
		return Check{}, false
	}
	return checkFromDef(def), true
}

// New builds a finding for check id from the default catalog.
func New(id string, port int, proto, evidence string) report.Finding {
	c, ok := Catalog[id]
	if !ok {
		panic("unknown check " + id)
	}
	return buildFinding(c, port, proto, evidence)
}

// NewFrom builds a finding for check id using p (or rules.Default() when p is nil).
func NewFrom(p *rules.Pack, id string, port int, proto, evidence string) report.Finding {
	c, ok := Lookup(p, id)
	if !ok {
		panic("unknown check " + id)
	}
	return buildFinding(c, port, proto, evidence)
}

func buildFinding(c Check, port int, proto, evidence string) report.Finding {
	return report.Finding{
		CheckID: c.ID, Title: c.Title, Severity: c.Severity, CVSS: c.CVSS, Family: c.Family,
		Port: port, Protocol: proto, Description: c.Description, Solution: c.Solution,
		Evidence: evidence, References: c.References, CVEs: c.CVEs,
	}
}

// List returns the default catalog sorted by ID.
func List() []Check {
	out := make([]Check, 0, len(Catalog))
	for _, c := range Catalog {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ListFrom returns the checks in p (or rules.Default() when p is nil) sorted by ID.
func ListFrom(p *rules.Pack) []Check {
	defs := packOrDefault(p).CheckList()
	out := make([]Check, len(defs))
	for i, def := range defs {
		out[i] = checkFromDef(def)
	}
	return out
}
