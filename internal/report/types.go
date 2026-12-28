// Package report defines what the engine sends back to the webui and the
// HTTP client that sends it.
package report

// Severity levels, same scale as the webui (CVSS v3 based, like Nessus):
// 0 info, 1 low (0.1-3.9), 2 medium (4.0-6.9), 3 high (7.0-8.9), 4 critical (9.0-10).
const (
	SevInfo     = 0
	SevLow      = 1
	SevMedium   = 2
	SevHigh     = 3
	SevCritical = 4
)

// Host is everything found about one live host.
type Host struct {
	IP           string `json:"ip"`
	MAC          string `json:"mac,omitempty"`
	Hostname     string `json:"hostname,omitempty"`
	OS           string `json:"os,omitempty"`
	OSFamily     string `json:"os_family,omitempty"`
	OSConfidence int    `json:"os_confidence,omitempty"` // 0-100
	TTL          int    `json:"ttl,omitempty"`
	DeviceType   string `json:"device_type,omitempty"` // server, workstation, network, printer, ot, ...
	Reason       string `json:"reason,omitempty"`      // how it was found alive
	// The machine the scanner runs on: only discovered, never assessed (as
	// Nessus does). Its own traffic does not cross its firewall, so every
	// listening port would look exposed.
	ScannerItself bool      `json:"scanner_itself,omitempty"`
	Services      []Service `json:"services"`
	Findings      []Finding `json:"findings"`
}

// Service is one open port and what runs behind it.
type Service struct {
	Port     int               `json:"port"`
	Protocol string            `json:"protocol"` // tcp | udp
	Name     string            `json:"name,omitempty"`
	Product  string            `json:"product,omitempty"`
	Version  string            `json:"version,omitempty"`
	CPE      []CPE             `json:"cpe,omitempty"`
	Banner   string            `json:"banner,omitempty"`
	TLS      *TLSInfo          `json:"tls,omitempty"`
	Extra    map[string]string `json:"extra,omitempty"`
}

// CPE identifies a product for vulnerability matching (CPE 2.3 fields).
type CPE struct {
	Part    string `json:"part"` // a (application), o (os), h (hardware)
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
	Version string `json:"version"`
	Update  string `json:"update,omitempty"`
}

// TLSInfo describes the TLS endpoint of a service.
type TLSInfo struct {
	Version       string   `json:"version"`
	Cipher        string   `json:"cipher"`
	Subject       string   `json:"subject,omitempty"`
	Issuer        string   `json:"issuer,omitempty"`
	SANs          []string `json:"sans,omitempty"`
	NotBefore     string   `json:"not_before,omitempty"`
	NotAfter      string   `json:"not_after,omitempty"`
	SelfSigned    bool     `json:"self_signed"`
	KeyType       string   `json:"key_type,omitempty"`
	KeyBits       int      `json:"key_bits,omitempty"`
	SignatureAlgo string   `json:"signature_algorithm,omitempty"`
}

// Finding is the result of a check that failed (a weakness found by the
// engine itself). CVEs are not reported by the engine: the webui derives them
// from the services' CPEs against its vulnerability database.
type Finding struct {
	CheckID     string   `json:"check_id"`
	Title       string   `json:"title"`
	Severity    int      `json:"severity"`
	CVSS        float64  `json:"cvss,omitempty"`
	Port        int      `json:"port,omitempty"`
	Protocol    string   `json:"protocol,omitempty"`
	Family      string   `json:"family"`
	Description string   `json:"description"`
	Solution    string   `json:"solution"`
	Evidence    string   `json:"evidence,omitempty"`
	References  []string `json:"references,omitempty"`
	CVEs        []string `json:"cves,omitempty"`
}

// Started is sent once the targets are expanded.
type Started struct {
	EngineVersion string `json:"engine_version"`
	HostsTotal    int    `json:"hosts_total"`
	Hostname      string `json:"scanner_hostname"`
}

// Progress is sent periodically.
type Progress struct {
	Progress   int    `json:"progress"` // 0-100
	Phase      string `json:"phase"`
	HostsDone  int    `json:"hosts_done"`
	HostsUp    int    `json:"hosts_up"`
	HostsTotal int    `json:"hosts_total"`
}

// HostsBatch carries finished hosts.
type HostsBatch struct {
	Hosts []Host `json:"hosts"`
}

// Topology is sent once, after the last hosts and before finish, when the
// policy asks for it: the networks of the scanner and, for every subnet
// with live hosts, how it is reached (a traceroute to one of its hosts).
type Topology struct {
	Scanner ScannerNetwork `json:"scanner"`
	// icmp: traceroutes ran; unavailable: no raw sockets (CAP_NET_RAW), the
	// subnets only carry the next hop of their route.
	TraceMethod string   `json:"trace_method"`
	Subnets     []Subnet `json:"subnets"`
}

// ScannerNetwork describes the machine the scanner runs on.
type ScannerNetwork struct {
	Hostname   string         `json:"hostname"`
	Interfaces []NetInterface `json:"interfaces"`
	Routes     []Route        `json:"routes"`
}

// NetInterface is an up, non loopback interface of the scanner.
type NetInterface struct {
	Name  string   `json:"name"`
	MAC   string   `json:"mac,omitempty"`
	Addrs []string `json:"addrs"` // CIDR, e.g. 192.168.1.10/24
}

// Route is an entry of the scanner routing table.
type Route struct {
	Dst        string `json:"dst"`               // CIDR, 0.0.0.0/0 and ::/0 are the default routes
	Gateway    string `json:"gateway,omitempty"` // empty: directly connected
	GatewayMAC string `json:"gateway_mac,omitempty"`
	Interface  string `json:"interface"`
	Metric     int    `json:"metric"`
}

// Subnet groups the live hosts of one network.
type Subnet struct {
	Prefix string `json:"prefix"`
	// connected: a network of a scanner interface (its real prefix, no
	// router in between); guessed: a /24 (IPv4) or /64 (IPv6) around remote
	// hosts.
	Source    string `json:"source"`
	Interface string `json:"interface,omitempty"` // scanner interface it is reached through
	// NextHop is the gateway of the scanner route to the subnet (empty when
	// connected). Gateway is the last router before the subnet, from the
	// trace (empty when unknown).
	NextHop string   `json:"next_hop,omitempty"`
	Gateway string   `json:"gateway,omitempty"`
	Hosts   []string `json:"hosts"`
	Trace   *Trace   `json:"trace,omitempty"`
}

// Trace is the path from the scanner to one host of a subnet.
type Trace struct {
	Target  string `json:"target"`
	Reached bool   `json:"reached"`
	Hops    []Hop  `json:"hops"` // hop i has TTL i+1; the target itself is the last hop when reached
}

// Hop is one TTL of a trace.
type Hop struct {
	TTL int    `json:"ttl"`
	IP  string `json:"ip,omitempty"` // empty: no answer
	// RTTMs is the round trip in milliseconds (0 when not measured).
	RTTMs float64 `json:"rtt_ms,omitempty"`
	// FromRoute: not probed, taken from the scanner routing table (the
	// first hop is the gateway of the route).
	FromRoute bool `json:"from_route,omitempty"`
	// Unreachable: the router answered destination unreachable (a firewall
	// or no route): the path ends here.
	Unreachable bool `json:"unreachable,omitempty"`
}

// Finish ends the run.
type Finish struct {
	Status     string `json:"status"` // completed | failed | canceled
	Error      string `json:"error,omitempty"`
	HostsTotal int    `json:"hosts_total"`
	HostsUp    int    `json:"hosts_up"`
	DurationS  int    `json:"duration_seconds"`
}

// Run statuses reported in Finish.
const (
	StatusCompleted = "completed"
	StatusFailed    = "failed"
	StatusCanceled  = "canceled"
)
