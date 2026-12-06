// Package runner executes a job: expands the targets, finds live hosts,
// scans and fingerprints them and streams the results to the webui.
package runner

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"redborder-scanner/internal/discovery"
	"redborder-scanner/internal/fingerprint"
	"redborder-scanner/internal/job"
	"redborder-scanner/internal/netutil"
	"redborder-scanner/internal/ports"
	"redborder-scanner/internal/portscan"
	"redborder-scanner/internal/report"
	"redborder-scanner/internal/version"
)

// Poster is the part of report.Client the runner needs (tests fake it).
type Poster interface {
	Post(ctx context.Context, event string, body any) (*report.Reply, error)
}

// Tunables (variables so tests can shorten them).
var (
	BatchSize        = 25
	FlushEvery       = 10 * time.Second
	ProgressEvery    = 10 * time.Second
	DiscoveryChunk   = 256
	PerHostServices  = 8
	DiscoveryTimeout = 2 * time.Second
)

// ErrCanceled is returned when the user stopped the run.
var ErrCanceled = errors.New("canceled by the user")

type state struct {
	mu         sync.Mutex
	total      int
	up         int
	done       int
	phase      string
	discovered int
	pending    []report.Host
	// ports probed by the hosts being scanned (progress inside a host:
	// a full port scan of one host can take minutes)
	probed       atomic.Int64
	portsPerHost int
}

// Run executes j and always sends a finish event (unless the webui is
// unreachable). The returned Finish is what was sent.
func Run(parent context.Context, j *job.Job, client Poster, logger *log.Logger) report.Finish {
	start := time.Now()
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)

	st := &state{phase: "preparing"}
	finish := func(status, msg string) report.Finish {
		st.mu.Lock()
		f := report.Finish{Status: status, Error: msg, HostsTotal: st.total, HostsUp: st.up, DurationS: int(time.Since(start).Seconds())}
		st.mu.Unlock()
		// the run context may be canceled: use a fresh one for the last call
		// (retried for a while: the webui may be restarting)
		fctx, fcancel := context.WithTimeout(context.Background(), report.PersistFor+time.Minute)
		defer fcancel()
		if _, err := client.Post(fctx, "finish", f); err != nil {
			logger.Printf("finish event failed: %v", err)
		}
		return f
	}

	targets, err := job.ParseTargetList(j.Targets)
	if err != nil {
		return finish(report.StatusFailed, err.Error())
	}
	excl, err := job.ParseTargetList(j.Exclusions)
	if err != nil {
		return finish(report.StatusFailed, err.Error())
	}
	addrs, names, err := job.Expand(ctx, targets, excl)
	if err != nil {
		return finish(report.StatusFailed, err.Error())
	}
	portList, err := scanPorts(j.Policy)
	if err != nil {
		return finish(report.StatusFailed, err.Error())
	}
	st.total = len(addrs)
	st.portsPerHost = len(portList)
	hostname, _ := os.Hostname()
	if reply, err := client.Post(ctx, "started", report.Started{EngineVersion: version.Version, HostsTotal: len(addrs), Hostname: hostname}); err != nil {
		return finish(report.StatusFailed, "cannot report to the webui: "+err.Error())
	} else if reply.Cancel {
		return finish(report.StatusCanceled, "")
	}
	logger.Printf("run %d: %d target addresses, %d ports per host", j.RunID, len(addrs), len(portList))

	lim := netutil.NewLimiter(j.Policy.Rate)
	dialer := &netutil.Dialer{Limiter: lim, Timeout: time.Duration(j.Policy.ConnectTimeoutMs) * time.Millisecond}
	fpOpts := fingerprint.Options{
		Dialer: dialer, ReadTimeout: time.Duration(j.Policy.ReadTimeoutMs) * time.Millisecond,
		Active: j.Policy.ActiveChecks, Safe: j.Policy.SafeMode, SNMPCommunities: j.Policy.SNMPCommunities,
	}

	// Background: progress reports and result batches.
	bgDone := make(chan struct{})
	go func() {
		defer close(bgDone)
		flushT := time.NewTicker(FlushEvery)
		progT := time.NewTicker(ProgressEvery)
		defer flushT.Stop()
		defer progT.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-flushT.C:
				flush(ctx, st, client, cancel, logger, false)
			case <-progT.C:
				sendProgress(ctx, st, client, cancel, logger)
			}
		}
	}()

	local := localAddrs()
	hostWork := make(chan hostJob)
	var wg sync.WaitGroup
	for i := 0; i < j.Policy.MaxHosts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for hj := range hostWork {
				var h report.Host
				if local[hj.addr] {
					h = scannerItself(hj)
					logger.Printf("%s is the scanner itself: discovered, not assessed", hj.addr)
				} else {
					var probed atomic.Int64
					stop := trackProbes(&probed, &st.probed)
					h = scanHost(ctx, hj, portList, j.Policy, dialer, fpOpts, &probed)
					stop()
				}
				st.mu.Lock()
				st.done++
				st.pending = append(st.pending, h)
				full := len(st.pending) >= BatchSize
				st.mu.Unlock()
				if full {
					flush(ctx, st, client, cancel, logger, false)
				}
			}
		}()
	}

	// Discovery in chunks so scanning starts early and progress moves.
	st.mu.Lock()
	st.phase = "discovery"
	st.mu.Unlock()
	discOpts := discovery.Options{ICMP: j.Policy.PingICMP, TCP: j.Policy.PingTCP, Ports: ports.DiscoveryTCP,
		Timeout: DiscoveryTimeout, Workers: 64, Dialer: dialer}
loop:
	for i := 0; i < len(addrs); i += DiscoveryChunk {
		end := i + DiscoveryChunk
		if end > len(addrs) {
			end = len(addrs)
		}
		chunk := addrs[i:end]
		var alive map[netip.Addr]*discovery.Alive
		if j.Policy.AssumeUp {
			alive = map[netip.Addr]*discovery.Alive{}
			found := discovery.Sweep(ctx, chunk, discOpts)
			for _, a := range chunk {
				if f, ok := found[a]; ok {
					alive[a] = f
				} else {
					alive[a] = &discovery.Alive{Reason: "assumed"}
				}
			}
		} else {
			alive = discovery.Sweep(ctx, chunk, discOpts)
		}
		macs := discovery.NeighbourMACs()
		st.mu.Lock()
		st.discovered = end
		st.up += len(alive)
		st.done += len(chunk) - len(alive) // dead hosts count as done
		st.phase = "scanning"
		st.mu.Unlock()
		ordered := make([]netip.Addr, 0, len(alive))
		for a := range alive {
			ordered = append(ordered, a)
		}
		sort.Slice(ordered, func(x, y int) bool { return ordered[x].Less(ordered[y]) })
		for _, a := range ordered {
			select {
			case <-ctx.Done():
				break loop
			case hostWork <- hostJob{addr: a, alive: alive[a], mac: macs[a], name: names[a]}:
			}
		}
	}
	close(hostWork)
	wg.Wait()
	cancelled := context.Cause(ctx)
	cancel(nil)
	<-bgDone

	if errors.Is(cancelled, ErrCanceled) {
		flush(context.Background(), st, client, func(error) {}, logger, true)
		return finish(report.StatusCanceled, "")
	}
	if parent.Err() != nil {
		flush(context.Background(), st, client, func(error) {}, logger, true)
		return finish(report.StatusCanceled, "stopped by signal")
	}
	if err := flush(context.Background(), st, client, func(error) {}, logger, true); err != nil {
		return finish(report.StatusFailed, "cannot deliver results: "+err.Error())
	}
	return finish(report.StatusCompleted, "")
}

type hostJob struct {
	addr  netip.Addr
	alive *discovery.Alive
	mac   string
	name  string
}

func scanPorts(p job.Policy) ([]int, error) {
	switch p.PortScope {
	case job.ScopeNone:
		return nil, nil
	case job.ScopeWellKnown:
		return ports.WellKnown(), nil
	case job.ScopeAll:
		return ports.All(), nil
	case job.ScopeCustom:
		return ports.Parse(p.Ports)
	default:
		return ports.CommonSorted(), nil
	}
}

// localAddrs: the addresses of this machine (a variable for the tests).
var localAddrs = netutil.LocalAddrs

// scannerItself reports the machine the scanner runs on without scanning
// it: from inside, its traffic does not cross its own firewall.
func scannerItself(hj hostJob) report.Host {
	return report.Host{IP: hj.addr.String(), MAC: hj.mac, Hostname: hj.name, TTL: hj.alive.TTL, Reason: hj.alive.Reason,
		ScannerItself: true, Services: []report.Service{}, Findings: []report.Finding{}}
}

// LargeScanPorts: from this many ports per host (a full port scan) the host
// gets LargeScanWorkers connections at once; the rate limit of the policy
// still caps the whole scan.
const (
	LargeScanPorts   = 5000
	LargeScanWorkers = 256
)

// trackProbes adds the probes of a host to the scan total while it runs and
// takes them out when the host is done (it is counted as done then).
func trackProbes(host, total *atomic.Int64) func() {
	done := make(chan struct{})
	finished := make(chan struct{})
	var last int64
	go func() {
		defer close(finished)
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				n := host.Load()
				total.Add(n - last)
				last = n
			}
		}
	}()
	return func() {
		close(done)
		<-finished
		total.Add(-last)
	}
}

func scanHost(ctx context.Context, hj hostJob, portList []int, p job.Policy, d *netutil.Dialer, fo fingerprint.Options, probed *atomic.Int64) report.Host {
	h := report.Host{IP: hj.addr.String(), MAC: hj.mac, Hostname: hj.name, TTL: hj.alive.TTL, Reason: hj.alive.Reason,
		Services: []report.Service{}, Findings: []report.Finding{}}
	info := &fingerprint.HostInfo{}

	var open []int
	if len(portList) > 0 {
		workers := p.MaxChecksPerHost
		if len(portList) >= LargeScanPorts && !p.SafeMode {
			workers = max(workers, LargeScanWorkers)
		}
		open = portscan.TCPAdaptive(ctx, hj.addr, portList, portscan.TCPOptions{
			Workers: workers, Dialer: d, MaxTimeout: d.Timeout, Seed: hj.alive.OpenPorts, Probed: probed,
		})
	}
	if p.PortScope == job.ScopeNone {
		open = hj.alive.OpenPorts
	}
	open = mergePorts(open, hj.alive.OpenPorts, portList)

	if p.ServiceDetection && p.PortScope != job.ScopeNone {
		results := make([]fingerprint.Result, len(open))
		sem := make(chan struct{}, PerHostServices)
		var wg sync.WaitGroup
		var infoMu sync.Mutex
		for i, port := range open {
			wg.Add(1)
			sem <- struct{}{}
			go func(i, port int) {
				defer wg.Done()
				defer func() { <-sem }()
				local := &fingerprint.HostInfo{}
				results[i] = fingerprint.TCP(ctx, hj.addr, port, fo, local)
				infoMu.Lock()
				mergeInfo(info, local)
				infoMu.Unlock()
			}(i, port)
		}
		wg.Wait()
		for _, r := range results {
			h.Services = append(h.Services, r.Service)
			h.Findings = append(h.Findings, r.Findings...)
		}
		if p.UDP {
			for _, r := range fingerprint.UDP(ctx, hj.addr, ports.UDP, fo, info) {
				h.Services = append(h.Services, r.Service)
				h.Findings = append(h.Findings, r.Findings...)
			}
		}
	} else {
		for _, port := range open {
			h.Services = append(h.Services, report.Service{Port: port, Protocol: "tcp"})
		}
	}

	if h.Hostname == "" {
		h.Hostname = discovery.ReverseName(ctx, hj.addr)
	}
	if h.Hostname == "" {
		switch {
		case info.DNSName != "":
			h.Hostname = info.DNSName
		case info.NetBIOSName != "":
			h.Hostname = strings.ToLower(info.NetBIOSName)
		}
	}
	g := fingerprint.GuessOS(info, h.Services, hj.alive.TTL)
	h.OS, h.OSFamily, h.OSConfidence, h.DeviceType = g.Name, g.Family, g.Confidence, g.DeviceType
	return h
}

func mergeInfo(dst, src *fingerprint.HostInfo) {
	set := func(d *string, s string) {
		if *d == "" {
			*d = s
		}
	}
	set(&dst.NetBIOSName, src.NetBIOSName)
	set(&dst.DNSName, src.DNSName)
	set(&dst.Domain, src.Domain)
	set(&dst.WindowsOS, src.WindowsOS)
	set(&dst.SysDescr, src.SysDescr)
	set(&dst.SSHBanner, src.SSHBanner)
	dst.HTTPServers = append(dst.HTTPServers, src.HTTPServers...)
	dst.Hints = append(dst.Hints, src.Hints...)
}

// mergePorts adds the ports seen open during discovery when they belong to
// the scanned list (or when only discovery ran).
func mergePorts(open, fromDiscovery, scanned []int) []int {
	in := map[int]bool{}
	for _, p := range open {
		in[p] = true
	}
	allowed := map[int]bool{}
	for _, p := range scanned {
		allowed[p] = true
	}
	for _, p := range fromDiscovery {
		if !in[p] && (len(scanned) == 0 || allowed[p]) {
			open = append(open, p)
			in[p] = true
		}
	}
	sort.Ints(open)
	return open
}

func flush(ctx context.Context, st *state, client Poster, cancel context.CancelCauseFunc, logger *log.Logger, final bool) error {
	for {
		st.mu.Lock()
		if len(st.pending) == 0 {
			st.mu.Unlock()
			return nil
		}
		n := len(st.pending)
		if n > BatchSize {
			n = BatchSize
		}
		batch := append([]report.Host{}, st.pending[:n]...)
		st.pending = st.pending[n:]
		st.mu.Unlock()

		reply, err := client.Post(ctx, "hosts", report.HostsBatch{Hosts: batch})
		if err != nil {
			logger.Printf("hosts batch failed: %v", err)
			st.mu.Lock()
			st.pending = append(batch, st.pending...)
			st.mu.Unlock()
			return err
		}
		if reply.Cancel {
			cancel(ErrCanceled)
		}
		if !final {
			return nil
		}
	}
}

func sendProgress(ctx context.Context, st *state, client Poster, cancel context.CancelCauseFunc, logger *log.Logger) {
	st.mu.Lock()
	pr := report.Progress{Phase: st.phase, HostsDone: st.done, HostsUp: st.up, HostsTotal: st.total}
	if st.total > 0 {
		done := float64(st.done)
		if st.portsPerHost > 0 {
			// the hosts in progress count for the share of their ports probed
			done += float64(st.probed.Load()) / float64(st.portsPerHost)
		}
		pr.Progress = min(int(done/float64(st.total)*99), 99)
	}
	st.mu.Unlock()
	reply, err := client.Post(ctx, "progress", pr)
	if err != nil {
		logger.Printf("progress failed: %v", err)
		return
	}
	if reply.Cancel {
		cancel(ErrCanceled)
	}
}

// Describe is used in logs.
func Describe(j *job.Job) string {
	return fmt.Sprintf("run=%d targets=%v exclusions=%v scope=%s", j.RunID, j.Targets, j.Exclusions, j.Policy.PortScope)
}
