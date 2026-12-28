// Package job defines the scan job the webui sends to the engine: what to
// scan (targets), how (policy) and where to report (callback). It is the
// contract between redborder-webui and rb-scanner; bump SpecVersion on any
// incompatible change.
package job

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"

	"redborder-scanner/internal/ports"
)

// SpecVersion is the job format version this engine understands.
const SpecVersion = 1

// Port scopes a policy can ask for.
const (
	ScopeNone      = "none"       // discovery only
	ScopeCommon    = "common"     // curated list of common service ports
	ScopeWellKnown = "well_known" // 1-1024 plus the common list
	ScopeAll       = "all"        // 1-65535
	ScopeCustom    = "custom"     // Policy.Ports
)

// Job is one scan run.
type Job struct {
	Version     int      `json:"version"`
	RunID       int64    `json:"run_id"`
	Token       string   `json:"token"`
	CallbackURL string   `json:"callback_url"`
	InsecureTLS bool     `json:"insecure_tls"`
	Targets     []string `json:"targets"`
	Exclusions  []string `json:"exclusions"`
	Policy      Policy   `json:"policy"`
}

// Policy holds the scan settings. Zero values are replaced by Defaults.
type Policy struct {
	// Host discovery
	PingICMP bool `json:"ping_icmp"`
	PingTCP  bool `json:"ping_tcp"`
	// AssumeUp scans every target even if it did not answer discovery
	// (hosts behind firewalls that drop ping).
	AssumeUp bool `json:"assume_up"`

	// Port scanning
	PortScope string `json:"port_scope"`
	Ports     string `json:"ports"`
	UDP       bool   `json:"udp"`

	// Assessment
	ServiceDetection bool     `json:"service_detection"`
	ActiveChecks     bool     `json:"active_checks"`
	SNMPCommunities  []string `json:"snmp_communities"`

	// Performance / safety
	MaxHosts         int  `json:"max_hosts"`
	MaxChecksPerHost int  `json:"max_checks_per_host"`
	Rate             int  `json:"rate"` // new connections per second, whole scan
	ConnectTimeoutMs int  `json:"connect_timeout_ms"`
	ReadTimeoutMs    int  `json:"read_timeout_ms"`
	HostTimeoutS     int  `json:"host_timeout_s"`
	MaxDurationS     int  `json:"max_duration_s"`
	SafeMode         bool `json:"safe_mode"` // fragile/OT networks: gentle, no intrusive probes

	// Topology sends a "topology" event at the end of the run: the scanner
	// interfaces and routes, the subnets of the live hosts and a traceroute
	// to each remote subnet.
	Topology bool `json:"topology"`
}

// Limits that protect the engine from oversized jobs.
const (
	MaxTargetHosts  = 65536
	maxCommunities  = 10
	maxHostsCeiling = 256
	maxChecksCeil   = 512
	maxRateCeiling  = 20000
)

// Parse reads and validates a job.
func Parse(r io.Reader) (*Job, error) {
	var j Job
	dec := json.NewDecoder(io.LimitReader(r, 4<<20))
	if err := dec.Decode(&j); err != nil {
		return nil, fmt.Errorf("invalid job JSON: %w", err)
	}
	if err := j.Validate(); err != nil {
		return nil, err
	}
	j.Policy.applyDefaults()
	return &j, nil
}

// Validate checks the fields the engine cannot work without.
func (j *Job) Validate() error {
	if j.Version != SpecVersion {
		return fmt.Errorf("unsupported job version %d (engine supports %d)", j.Version, SpecVersion)
	}
	if j.RunID <= 0 {
		return errors.New("run_id must be a positive integer")
	}
	if len(j.Token) < 32 {
		return errors.New("token is missing or too short")
	}
	u, err := url.Parse(j.CallbackURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("callback_url must be an absolute http(s) URL")
	}
	if len(j.Targets) == 0 {
		return errors.New("no targets")
	}
	if _, err := ParseTargetList(j.Targets); err != nil {
		return err
	}
	if _, err := ParseTargetList(j.Exclusions); err != nil {
		return fmt.Errorf("exclusions: %w", err)
	}
	if len(j.Policy.SNMPCommunities) > maxCommunities {
		return fmt.Errorf("at most %d SNMP communities", maxCommunities)
	}
	switch j.Policy.PortScope {
	case "", ScopeNone, ScopeCommon, ScopeWellKnown, ScopeAll:
	case ScopeCustom:
		if strings.TrimSpace(j.Policy.Ports) == "" {
			return errors.New("port_scope custom needs ports")
		}
		if _, err := ports.Parse(j.Policy.Ports); err != nil {
			return fmt.Errorf("invalid ports: %w", err)
		}
	default:
		return fmt.Errorf("unknown port_scope %q", j.Policy.PortScope)
	}
	return nil
}

func clamp(v, def, max int) int {
	if v <= 0 {
		return def
	}
	if v > max {
		return max
	}
	return v
}

func (p *Policy) applyDefaults() {
	if p.PortScope == "" {
		p.PortScope = ScopeCommon
	}
	if !p.PingICMP && !p.PingTCP && !p.AssumeUp {
		p.PingICMP, p.PingTCP = true, true
	}
	if p.SafeMode {
		p.MaxHosts = clamp(p.MaxHosts, 4, 16)
		p.MaxChecksPerHost = clamp(p.MaxChecksPerHost, 8, 32)
		p.Rate = clamp(p.Rate, 50, 200)
	} else {
		p.MaxHosts = clamp(p.MaxHosts, 32, maxHostsCeiling)
		p.MaxChecksPerHost = clamp(p.MaxChecksPerHost, 64, maxChecksCeil)
		p.Rate = clamp(p.Rate, 1000, maxRateCeiling)
	}
	p.ConnectTimeoutMs = clamp(p.ConnectTimeoutMs, 1500, 30000)
	p.ReadTimeoutMs = clamp(p.ReadTimeoutMs, 3000, 60000)
	p.HostTimeoutS = clamp(p.HostTimeoutS, 0, 3600)
	p.MaxDurationS = clamp(p.MaxDurationS, 0, 86400)
}
