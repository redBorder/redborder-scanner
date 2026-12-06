// Package checks is the catalog of weaknesses the engine detects by itself
// (misconfigurations, cleartext protocols, unauthenticated services, weak
// TLS/SSH). Each one has a stable ID that the webui uses as the finding key,
// for rules (accept / false positive / severity override) and history.
package checks

import (
	"sort"

	"redborder-scanner/internal/report"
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

// Catalog of every check, by ID.
var Catalog = map[string]Check{}

func add(c Check) { Catalog[c.ID] = c }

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
	SSHWeakKex            = "RBS-1201"
	SSHCBCCiphers         = "RBS-1202"
	SSHWeakMAC            = "RBS-1203"
	SSHv1                 = "RBS-1204"
	RedisNoAuth           = "RBS-1301"
	ElasticNoAuth         = "RBS-1302"
	DockerAPINoAuth       = "RBS-1303"
	MemcachedExposed      = "RBS-1304"
	VNCNoAuth             = "RBS-1306"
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
	add(Check{ID: TelnetEnabled, Title: "Unencrypted Telnet server", Family: FamilyCleartext, Severity: report.SevMedium, CVSS: 6.5,
		Description: "The host runs a Telnet server. Telnet sends logins, passwords and commands in cleartext, so anyone able to observe the traffic can steal credentials or hijack the session.",
		Solution:    "Disable Telnet and use SSH instead. If Telnet is required, restrict it to a management network."})
	add(Check{ID: FTPAnonymous, Title: "Anonymous FTP login allowed", Family: FamilyAuth, Severity: report.SevMedium, CVSS: 5.3, Intrusive: true,
		Description: "The FTP server accepts the 'anonymous' user. Anyone can list and download, and possibly upload, files.",
		Solution:    "Disable anonymous access unless the server is meant to publish public files, and in that case make sure no sensitive data is reachable and uploads are not allowed."})
	add(Check{ID: FTPCleartext, Title: "FTP supports cleartext authentication", Family: FamilyCleartext, Severity: report.SevLow, CVSS: 2.6,
		Description: "The FTP server does not offer AUTH TLS (FTPS), so user names and passwords travel in cleartext.",
		Solution:    "Enable FTPS (AUTH TLS) and require it, or replace FTP with SFTP."})
	add(Check{ID: SMBv1Enabled, Title: "SMB version 1 enabled", Family: FamilyWindows, Severity: report.SevMedium, CVSS: 5.9,
		Description: "The host accepts the SMBv1 dialect (NT LM 0.12). SMBv1 is obsolete and was the vector of wormable attacks such as WannaCry and NotPetya (MS17-010).",
		Solution:    "Disable SMBv1 on the server (e.g. Set-SmbServerConfiguration -EnableSMB1Protocol $false) and on Samba set 'server min protocol = SMB2'.",
		References:  []string{"https://learn.microsoft.com/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3"}})
	add(Check{ID: SMBSigningNotRequired, Title: "SMB signing not required", Family: FamilyWindows, Severity: report.SevMedium, CVSS: 5.3,
		Description: "The SMB server does not require message signing, which allows man-in-the-middle and NTLM relay attacks against it.",
		Solution:    "Enforce SMB signing ('Microsoft network server: Digitally sign communications (always)' policy, or 'server signing = mandatory' on Samba)."})
	add(Check{ID: RemoteShell, Title: "Insecure r-services (rexec/rlogin/rsh) enabled", Family: FamilyCleartext, Severity: report.SevHigh, CVSS: 7.5,
		Description: "The host listens on rexec/rlogin/rsh. These services authenticate in cleartext or by trusting the client address and are trivially abused.",
		Solution:    "Disable the r-services and use SSH."})

	add(Check{ID: TLS10Enabled, Title: "TLS 1.0 protocol enabled", Family: FamilyTLS, Severity: report.SevMedium, CVSS: 6.5,
		Description: "The service accepts TLS 1.0, a deprecated protocol (RFC 8996) with known cryptographic weaknesses.",
		Solution:    "Disable TLS 1.0 and TLS 1.1; allow only TLS 1.2 and TLS 1.3.", References: []string{"https://datatracker.ietf.org/doc/html/rfc8996"}})
	add(Check{ID: TLS11Enabled, Title: "TLS 1.1 protocol enabled", Family: FamilyTLS, Severity: report.SevMedium, CVSS: 6.5,
		Description: "The service accepts TLS 1.1, a deprecated protocol (RFC 8996).",
		Solution:    "Disable TLS 1.1; allow only TLS 1.2 and TLS 1.3.", References: []string{"https://datatracker.ietf.org/doc/html/rfc8996"}})
	add(Check{ID: TLSSweet32, Title: "64-bit block cipher suites supported (SWEET32)", Family: FamilyTLS, Severity: report.SevHigh, CVSS: 7.5,
		Description: "The service negotiates 3DES cipher suites. 64-bit block ciphers are vulnerable to the SWEET32 birthday attack on long-lived connections.",
		Solution:    "Disable 3DES/DES cipher suites.", CVEs: []string{"CVE-2016-2183"}})
	add(Check{ID: TLSRC4, Title: "RC4 cipher suites supported", Family: FamilyTLS, Severity: report.SevMedium, CVSS: 5.9,
		Description: "The service negotiates RC4 cipher suites, which have practical plaintext recovery attacks (RFC 7465 forbids them).",
		Solution:    "Disable every RC4 cipher suite.", CVEs: []string{"CVE-2013-2566", "CVE-2015-2808"}})
	add(Check{ID: TLSCertExpired, Title: "SSL/TLS certificate expired", Family: FamilyTLS, Severity: report.SevMedium, CVSS: 5.3,
		Description: "The certificate presented by the service is expired. Clients either fail or are trained to accept certificate warnings.",
		Solution:    "Renew the certificate."})
	add(Check{ID: TLSCertSelfSigned, Title: "SSL/TLS certificate cannot be trusted (self-signed)", Family: FamilyTLS, Severity: report.SevMedium, CVSS: 6.5,
		Description: "The certificate is self-signed, so clients cannot authenticate the server and a man-in-the-middle can impersonate it.",
		Solution:    "Use a certificate issued by a trusted (public or internal) certificate authority."})
	add(Check{ID: TLSCertExpiring, Title: "SSL/TLS certificate expires soon", Family: FamilyTLS, Severity: report.SevInfo,
		Description: "The certificate expires within 30 days.", Solution: "Plan the certificate renewal."})
	add(Check{ID: TLSWeakKey, Title: "SSL/TLS certificate with a weak key", Family: FamilyTLS, Severity: report.SevLow, CVSS: 3.7,
		Description: "The certificate uses an RSA key shorter than 2048 bits.", Solution: "Reissue the certificate with an RSA key of at least 2048 bits or an ECDSA key."})
	add(Check{ID: TLSSHA1Signature, Title: "SSL/TLS certificate signed with SHA-1", Family: FamilyTLS, Severity: report.SevLow, CVSS: 3.7,
		Description: "The certificate is signed with SHA-1, which is no longer collision resistant.", Solution: "Reissue the certificate signed with SHA-256 or better."})

	add(Check{ID: SSHWeakKex, Title: "SSH weak key exchange algorithms enabled", Family: FamilySSH, Severity: report.SevMedium, CVSS: 5.3,
		Description: "The SSH server offers key exchange algorithms considered weak (SHA-1 or 1024-bit Diffie-Hellman groups, RFC 9142).",
		Solution:    "Remove the listed algorithms from the server KexAlgorithms setting.", References: []string{"https://datatracker.ietf.org/doc/html/rfc9142"}})
	add(Check{ID: SSHCBCCiphers, Title: "SSH server CBC mode ciphers enabled", Family: FamilySSH, Severity: report.SevLow, CVSS: 2.6,
		Description: "The SSH server offers CBC mode ciphers, which allow plaintext recovery under some conditions.",
		Solution:    "Disable CBC ciphers and use CTR or GCM modes (or chacha20-poly1305).", CVEs: []string{"CVE-2008-5161"}})
	add(Check{ID: SSHWeakMAC, Title: "SSH weak MAC algorithms enabled", Family: FamilySSH, Severity: report.SevLow, CVSS: 2.6,
		Description: "The SSH server offers MD5 or 96-bit MAC algorithms.", Solution: "Disable MD5 and 96-bit MAC algorithms."})
	add(Check{ID: SSHv1, Title: "SSH protocol version 1 supported", Family: FamilySSH, Severity: report.SevMedium, CVSS: 5.3,
		Description: "The SSH server still accepts protocol version 1, which has serious cryptographic flaws.", Solution: "Disable SSH protocol version 1."})

	add(Check{ID: RedisNoAuth, Title: "Redis server without authentication", Family: FamilyAuth, Severity: report.SevCritical, CVSS: 9.8,
		Description: "The Redis server answers commands without a password. Anyone who can reach it can read or delete the data and often get code execution on the host.",
		Solution:    "Require authentication (requirepass / ACLs), bind Redis to trusted interfaces and enable protected-mode."})
	add(Check{ID: ElasticNoAuth, Title: "Elasticsearch without authentication", Family: FamilyAuth, Severity: report.SevHigh, CVSS: 7.5,
		Description: "The Elasticsearch HTTP API answers without credentials, exposing every index.",
		Solution:    "Enable Elasticsearch security (xpack.security.enabled) and restrict network access."})
	add(Check{ID: DockerAPINoAuth, Title: "Docker remote API without authentication", Family: FamilyAuth, Severity: report.SevCritical, CVSS: 9.8,
		Description: "The Docker Engine API is reachable without TLS client authentication. Anyone can run containers, which is equivalent to root on the host.",
		Solution:    "Do not expose the Docker socket over TCP, or protect it with mutual TLS."})
	add(Check{ID: MemcachedExposed, Title: "Memcached server without authentication", Family: FamilyAuth, Severity: report.SevMedium, CVSS: 5.3,
		Description: "The memcached server answers commands without authentication, exposing cached data.",
		Solution:    "Bind memcached to localhost or a private interface, or enable SASL authentication."})
	add(Check{ID: MemcachedUDP, Title: "Memcached UDP enabled (DDoS amplification)", Family: FamilyNetwork, Severity: report.SevHigh, CVSS: 7.5,
		Description: "Memcached answers over UDP and can be abused for reflected DDoS attacks with very high amplification.",
		Solution:    "Disable the UDP listener (-U 0).", CVEs: []string{"CVE-2018-1000115"}})
	add(Check{ID: VNCNoAuth, Title: "VNC server without authentication", Family: FamilyAuth, Severity: report.SevCritical, CVSS: 10,
		Description: "The VNC server offers the 'None' security type: anyone can take control of the desktop.",
		Solution:    "Require a strong password or certificate authentication on the VNC server."})
	add(Check{ID: SNMPDefaultCommunity, Title: "SNMP agent with a default community", Family: FamilyAuth, Severity: report.SevHigh, CVSS: 7.5, Intrusive: true,
		Description: "The SNMP agent answers to a default or well-known community string, which exposes device configuration and, with write access, allows changing it.",
		Solution:    "Change the community strings, restrict SNMP to management hosts and prefer SNMPv3 with authentication and privacy."})
	add(Check{ID: DNSOpenResolver, Title: "DNS server allows recursive queries", Family: FamilyNetwork, Severity: report.SevMedium, CVSS: 5.0,
		Description: "The DNS server resolves names for anyone. Open resolvers are used for DNS amplification attacks and cache poisoning.",
		Solution:    "Allow recursion only for internal clients."})
	add(Check{ID: SSDPExposed, Title: "SSDP/UPnP service answering", Family: FamilyNetwork, Severity: report.SevInfo,
		Description: "The host answers SSDP (UPnP discovery) requests. It reveals device details and can be abused for reflection if reachable from untrusted networks.",
		Solution:    "Disable UPnP if not needed, and never expose it to untrusted networks."})
	add(Check{ID: HTTPVersionDisclosure, Title: "Web server version disclosure", Family: FamilyWeb, Severity: report.SevInfo,
		Description: "The web server reveals its product and version in the HTTP headers, which helps attackers pick exploits.",
		Solution:    "Hide the version (e.g. ServerTokens Prod on Apache, server_tokens off on nginx)."})
	add(Check{ID: HTTPCleartextLogin, Title: "Web login form sent over cleartext HTTP", Family: FamilyWeb, Severity: report.SevLow, CVSS: 2.6,
		Description: "A page served over plain HTTP contains a password field, so credentials travel unencrypted.",
		Solution:    "Serve the application over HTTPS only and redirect HTTP to HTTPS."})
	add(Check{ID: OTProtocolExposed, Title: "Industrial control protocol exposed", Family: FamilyOT, Severity: report.SevMedium, CVSS: 5.3,
		Description: "The host exposes an industrial protocol (Modbus, S7, BACnet, EtherNet/IP, DNP3, IEC 60870-5-104, OPC UA or Niagara Fox). Most of them have no authentication: anyone reaching the port can read and often write process values.",
		Solution:    "Isolate OT devices in their own zone (IEC 62443), allow the protocol only from the engineering and SCADA hosts and monitor it."})
	add(Check{ID: RDPExposed, Title: "Remote Desktop (RDP) enabled", Family: FamilyWindows, Severity: report.SevInfo,
		Description: "The host accepts Remote Desktop connections. RDP is a frequent target of brute force and of critical vulnerabilities (e.g. BlueKeep).",
		Solution:    "Expose RDP only through a VPN or gateway, require Network Level Authentication and keep the host patched."})
}

// New builds a finding for check id.
func New(id string, port int, proto, evidence string) report.Finding {
	c, ok := Catalog[id]
	if !ok {
		panic("unknown check " + id)
	}
	return report.Finding{
		CheckID: c.ID, Title: c.Title, Severity: c.Severity, CVSS: c.CVSS, Family: c.Family,
		Port: port, Protocol: proto, Description: c.Description, Solution: c.Solution,
		Evidence: evidence, References: c.References, CVEs: c.CVEs,
	}
}

// List returns the catalog sorted by ID.
func List() []Check {
	out := make([]Check, 0, len(Catalog))
	for _, c := range Catalog {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
