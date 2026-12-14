// Package runner executes a job: expands the targets, finds live hosts,
// scans and fingerprints them and streams the results to the webui.
package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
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
	"redborder-scanner/internal/rules"
	"redborder-scanner/internal/topology"
	"redborder-scanner/internal/version"
)

// Poster is the part of report.Client the runner needs (tests fake it).
type Poster interface {
	Post(ctx context.Context, event string, body any) (*report.Reply, error)
}

const (
	defaultDiscoveryChunk = 256
	largeDiscoveryChunk   = 2048
	largeSubnetThreshold  = 1024
)

// Tunables (variables so tests can shorten them).
var (
	BatchSize          = 25
	FlushEvery         = 10 * time.Second
	ProgressEvery      = 10 * time.Second
	DiscoveryChunk     = defaultDiscoveryChunk
	PerHostServices    = 8
	DiscoveryTimeout    = 2 * time.Second
	CancelFlushTimeout  = 15 * time.Second
	Verbose             = false
	discoverySweepFn    = discovery.Sweep
	reverseNameFn       = discovery.ReverseName
	conntrackSafeRateFn = netutil.ConntrackSafeRate
	collectTopologyFn   = topology.Collect
	neighbourMACsFn     = discovery.NeighbourMACs
)

func discoveryChunkSize(total int) int {
	if DiscoveryChunk != defaultDiscoveryChunk {
		return max(DiscoveryChunk, 1)
	}
	if total > largeSubnetThreshold {
		return largeDiscoveryChunk
	}
	return defaultDiscoveryChunk
}

func discoveryPortsFor(pack *rules.Pack, total int) []int {
	if total > largeSubnetThreshold {
		return ports.DiscoveryTCPLargeFrom(pack)
	}
	return ports.DiscoveryTCPFrom(pack)
}

func effectiveScanRate(policyRate, totalHosts, probesPerHost int, logger *log.Logger, runID int64) int {
	if policyRate <= 0 {
		return policyRate
	}
	safePPS, ctMax, ctSynS, ok := conntrackSafeRateFn()
	if !ok || policyRate <= safePPS {
		return policyRate
	}
	estProbes := totalHosts * max(probesPerHost, 1)
	if totalHosts <= largeSubnetThreshold && estProbes <= safePPS*10 {
		return policyRate
	}
	if logger != nil {
		logger.Printf("run %d: clamping rate from %d to %d pps to stay within local nf_conntrack headroom (%d max, %ds syn_sent timeout)",
			runID, policyRate, safePPS, ctMax, ctSynS)
	}
	return safePPS
}

// ErrCanceled is returned when the user stopped the run.
var ErrCanceled = errors.New("canceled by the user")

// ErrTimeout is returned when the run exceeded policy.max_duration_s.
var ErrTimeout = errors.New("scan timed out")

type state struct {
	mu      sync.Mutex
	total   int
	up      int
	done    int
	phase   string
	pending []report.Host
	// ports probed by the hosts being scanned (progress inside a host:
	// a full port scan of one host can take minutes)
	probed       atomic.Int64
	portsPerHost int
}

// Run executes j using the default on-disk rules pack and always sends a
// finish event (unless the webui is unreachable). The returned Finish is what
// was sent.
func Run(parent context.Context, j *job.Job, client Poster, logger *log.Logger) report.Finish {
	return RunWithRules(parent, j, rules.Default(), client, logger)
}

// RunWithRules executes j using pack (defaulting to rules.Default() when pack
// is nil) and always sends a finish event (unless the webui is unreachable).
// The returned Finish is what was sent.
func RunWithRules(parent context.Context, j *job.Job, pack *rules.Pack, client Poster, logger *log.Logger) report.Finish {
	if pack == nil {
		pack = rules.Default()
	}
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	start := time.Now()
	runBase := parent
	var timeoutCancel context.CancelFunc
	if j.Policy.MaxDurationS > 0 {
		runBase, timeoutCancel = context.WithTimeoutCause(parent, time.Duration(j.Policy.MaxDurationS)*time.Second, ErrTimeout)
		defer timeoutCancel()
	}
	ctx, cancel := context.WithCancelCause(runBase)
	defer cancel(nil)

	st := &state{phase: "preparing"}
	finishWithCtx := func(fctx context.Context, status, msg string) report.Finish {
		st.mu.Lock()
		f := report.Finish{Status: status, Error: msg, HostsTotal: st.total, HostsUp: st.up, DurationS: int(time.Since(start).Seconds())}
		st.mu.Unlock()
		if _, err := client.Post(fctx, "finish", f); err != nil {
			logger.Printf("finish event failed: %v", err)
		}
		return f
	}
	finish := func(status, msg string) report.Finish {
		// the run context may be canceled: use a fresh one for the last call
		// (retried for a while on completion/failure in case the webui is restarting,
		// bounded to CancelFlushTimeout on cancellation)
		timeout := report.PersistFor + time.Minute
		if status == report.StatusCanceled {
			timeout = CancelFlushTimeout
		}
		fctx, fcancel := context.WithTimeout(context.Background(), timeout)
		defer fcancel()
		return finishWithCtx(fctx, status, msg)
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
	portList, err := scanPorts(j.Policy, pack)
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

	verbose := Verbose
	logLevelName := "info"
	if verbose {
		logLevelName = "debug"
	}
	discPorts := discoveryPortsFor(pack, len(addrs))
	chunkSize := discoveryChunkSize(len(addrs))
	rate := effectiveScanRate(j.Policy.Rate, len(addrs), max(len(portList), len(discPorts)), logger, j.RunID)
	logger.Printf("run %d: config rate=%dpps chunk=%d discovery=%s tcp_ports=%d safe_mode=%v topology=%v log_level=%s",
		j.RunID, rate, chunkSize, describeDiscovery(j.Policy), len(discPorts), j.Policy.SafeMode, j.Policy.Topology, logLevelName)
	lim := netutil.NewLimiter(rate)
	hostLim := netutil.NewHostLimiter(perHostRate(j.Policy))
	dialer := &netutil.Dialer{Limiter: lim, HostLimiter: hostLim, Timeout: time.Duration(j.Policy.ConnectTimeoutMs) * time.Millisecond}
	fpOpts := fingerprint.Options{
		Dialer: dialer, ReadTimeout: time.Duration(j.Policy.ReadTimeoutMs) * time.Millisecond,
		Active: j.Policy.ActiveChecks, Safe: j.Policy.SafeMode, SNMPCommunities: j.Policy.SNMPCommunities,
		Rules: pack,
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
				_ = flush(ctx, st, client, cancel, logger, false)
			case <-progT.C:
				sendProgress(ctx, st, client, cancel, logger)
			}
		}
	}()

	local := localAddrs()
	hostWork := make(chan hostJob)
	maxHosts := max(j.Policy.MaxHosts, 1)
	var wg sync.WaitGroup
	for i := 0; i < maxHosts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for hj := range hostWork {
				func() {
					released := false
					if hj.preScanned {
						defer func() {
							if !released {
								st.probed.Add(-int64(len(portList)))
							}
						}()
					}
					h, ok := func() (res report.Host, ok bool) {
						defer func() {
							if r := recover(); r != nil {
								logger.Printf("panic scanning %s: %v", hj.addr, r)
								ok = false
							}
						}()
						if local[hj.addr] {
							logger.Printf("%s is the scanner itself: discovered, not assessed", hj.addr)
							return scannerItself(hj), true
						}
						var probed atomic.Int64
						if !hj.preScanned {
							stop := trackProbes(&probed, &st.probed)
							defer stop(0)
						}
						h := scanHostFn(ctx, hj, portList, j.Policy, dialer, fpOpts, &probed, logger)
						if verbose {
							logger.Printf("run %d: [debug] host %s up (%s, rtt=%s) hostname=%q os=%q role=%q services=%d findings=%d",
								j.RunID, h.IP, h.Reason, hj.alive.RTT.Round(time.Millisecond), h.Hostname, h.OS, h.DeviceType, len(h.Services), len(h.Findings))
						}
						return h, true
					}()
					if ctx.Err() != nil {
						return
					}
					if !ok {
						st.mu.Lock()
						st.done++
						if hj.preScanned {
							st.probed.Add(-int64(len(portList)))
							released = true
						}
						st.mu.Unlock()
						return
					}
					st.mu.Lock()
					st.done++
					if hj.preScanned {
						st.probed.Add(-int64(len(portList)))
						released = true
					}
					st.pending = append(st.pending, h)
					full := len(st.pending) >= BatchSize
					st.mu.Unlock()
					if full {
						_ = flush(ctx, st, client, cancel, logger, false)
					}
				}()
			}
		}()
	}

	// Discovery in chunks so scanning starts early and progress moves.
	st.mu.Lock()
	st.phase = "discovery"
	st.mu.Unlock()
	synEnabled := len(portList) > 0 && !j.Policy.SafeMode
	discOpts := discovery.Options{
		ICMP:    j.Policy.PingICMP,
		TCP:     j.Policy.PingTCP,
		RawSYN:  !j.Policy.SafeMode,
		Ports:   discPorts,
		Timeout: DiscoveryTimeout,
		Workers: 64,
		Dialer:  dialer,
	}
	discOpts.OnRawSYNUnavailable = func() {
		if discOpts.RawSYN {
			discOpts.RawSYN = false
			logger.Printf("run %d: raw SYN host discovery unavailable (check CAP_NET_RAW / SELinux), falling back to TCP connect", j.RunID)
		}
	}
	totalChunks := (len(addrs) + chunkSize - 1) / chunkSize
	var liveHosts []topology.Host // for the topology
loop:
	for i := 0; i < len(addrs); i += chunkSize {
		if ctx.Err() != nil {
			break
		}
		end := i + chunkSize
		if end > len(addrs) {
			end = len(addrs)
		}
		chunk := addrs[i:end]
		chunkNum := i/chunkSize + 1
		chunkStart := time.Now()
		var alive map[netip.Addr]*discovery.Alive
		if j.Policy.AssumeUp {
			alive = map[netip.Addr]*discovery.Alive{}
			found := discoverySweepFn(ctx, chunk, discOpts)
			for _, a := range chunk {
				if f, ok := found[a]; ok {
					alive[a] = f
				} else {
					alive[a] = &discovery.Alive{Reason: "assumed"}
				}
			}
		} else {
			alive = discoverySweepFn(ctx, chunk, discOpts)
		}
		if ctx.Err() != nil {
			break
		}
		nICMP, nTCP, nAssumed := countAliveReasons(alive)
		logger.Printf("run %d: chunk %d/%d (%d/%d targets): %d alive (icmp=%d tcp=%d assumed=%d) in %s",
			j.RunID, chunkNum, totalChunks, end, len(addrs), len(alive), nICMP, nTCP, nAssumed, time.Since(chunkStart).Round(time.Millisecond))
		macs := discovery.NeighbourMACs()
		st.mu.Lock()
		st.up += len(alive)
		st.done += len(chunk) - len(alive) // dead hosts count as done
		st.phase = "scanning"
		st.mu.Unlock()
		ordered := make([]netip.Addr, 0, len(alive))
		for a := range alive {
			ordered = append(ordered, a)
		}
		sort.Slice(ordered, func(x, y int) bool { return ordered[x].Less(ordered[y]) })
		if j.Policy.Topology {
			for _, a := range ordered {
				liveHosts = append(liveHosts, topology.Host{Addr: a, ICMP: alive[a].Reason == "icmp"})
			}
		}

		dispatchConnect := func(list []netip.Addr) bool {
			for _, a := range list {
				select {
				case <-ctx.Done():
					return false
				case hostWork <- hostJob{addr: a, alive: alive[a], mac: macs[a], name: names[a]}:
				}
			}
			return true
		}

		var remote []netip.Addr
		for _, a := range ordered {
			if local[a] || a.IsLoopback() || a.Zone() != "" {
				select {
				case <-ctx.Done():
					break loop
				case hostWork <- hostJob{addr: a, alive: alive[a], mac: macs[a], name: names[a]}:
				}
				continue
			}
			remote = append(remote, a)
		}

		if synEnabled && len(remote) > 0 {
			for w := 0; w < len(remote); w += maxHosts {
				if ctx.Err() != nil {
					break loop
				}
				wEnd := min(w+maxHosts, len(remote))
				batch := remote[w:wEnd]
				var batchProbed atomic.Int64
				stop := trackProbes(&batchProbed, &st.probed)
				synOpen, err := synSweepFn(ctx, batch, portList, portscan.SYNOptions{
					Limiter:     lim,
					HostLimiter: hostLim,
					Probed:      &batchProbed,
				})
				if err != nil {
					stop(0)
					if errors.Is(err, portscan.ErrSYNUnavailable) {
						synEnabled = false
						logger.Printf("run %d: raw SYN port scan unavailable (check CAP_NET_RAW / SELinux), falling back to TCP connect", j.RunID)
						if !dispatchConnect(remote[w:]) {
							break loop
						}
						break
					}
					if ctx.Err() != nil {
						break loop
					}
					if !dispatchConnect(batch) {
						break loop
					}
					continue
				}
				if ctx.Err() != nil {
					stop(0)
					break loop
				}
				// Atomically replace tracked batch probes with the full batch credit
				// so st.probed never dips backwards while hostWork waits on busy workers.
				stop(int64(len(batch) * len(portList)))
				dispatched := 0
				for _, a := range batch {
					if ctx.Err() != nil {
						st.probed.Add(-int64((len(batch) - dispatched) * len(portList)))
						break loop
					}
					openPorts := synOpen[a]
					if len(openPorts) == 0 {
						openPorts = synOpen[a.Unmap()]
					}
					select {
					case <-ctx.Done():
						st.probed.Add(-int64((len(batch) - dispatched) * len(portList)))
						break loop
					case hostWork <- hostJob{
						addr:       a,
						alive:      alive[a],
						mac:        macs[a],
						name:       names[a],
						preScanned: true,
						openPorts:  openPorts,
					}:
						dispatched++
					}
				}
			}
		} else if len(remote) > 0 {
			if !dispatchConnect(remote) {
				break loop
			}
		}
	}
	close(hostWork)
	wg.Wait()
	if j.Policy.Topology && ctx.Err() == nil {
		sendTopology(ctx, st, liveHosts, j, client, cancel, logger)
	}
	cancelled := context.Cause(ctx)
	cancel(nil)
	<-bgDone

	cancelAndFinish := func(msg string) report.Finish {
		cancelCtx, cancelDone := context.WithTimeout(context.Background(), CancelFlushTimeout)
		defer cancelDone()
		flushCtx, flushDone := context.WithTimeout(cancelCtx, CancelFlushTimeout/2)
		defer flushDone()
		_ = flush(flushCtx, st, client, func(error) {}, logger, true)
		return finishWithCtx(cancelCtx, report.StatusCanceled, msg)
	}
	if errors.Is(cancelled, ErrCanceled) {
		return cancelAndFinish("")
	}
	if parent.Err() != nil {
		return cancelAndFinish("stopped by signal")
	}
	if errors.Is(cancelled, ErrTimeout) {
		_ = flush(context.Background(), st, client, func(error) {}, logger, true)
		return finish(report.StatusFailed, "scan exceeded max_duration_s")
	}
	if err := flush(context.Background(), st, client, func(error) {}, logger, true); err != nil {
		return finish(report.StatusFailed, "cannot deliver results: "+err.Error())
	}
	return finish(report.StatusCompleted, "")
}

type hostJob struct {
	addr       netip.Addr
	alive      *discovery.Alive
	mac        string
	name       string
	preScanned bool
	openPorts  []int
}

func perHostRate(p job.Policy) int {
	if p.Rate <= 0 {
		return 0
	}
	if p.SafeMode {
		return min(p.Rate, 50)
	}
	return min(p.Rate, max(250, p.Rate/4))
}

func scanPorts(p job.Policy, pack *rules.Pack) ([]int, error) {
	switch p.PortScope {
	case job.ScopeNone:
		return nil, nil
	case job.ScopeWellKnown:
		return ports.WellKnownFrom(pack), nil
	case job.ScopeAll:
		return ports.All(), nil
	case job.ScopeCustom:
		return ports.Parse(p.Ports)
	default:
		return ports.CommonFrom(pack), nil
	}
}

// localAddrs: the addresses of this machine (a variable for the tests).
var localAddrs = netutil.LocalAddrs

// scanHostFn: host scanner function (a variable for the tests).
var scanHostFn = scanHost

// synSweepFn: raw TCP SYN batch sweeper (a variable for the tests).
var synSweepFn = portscan.SYNSweep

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

// trackProbes adds the probes of a host or wave to the scan total while it
// runs; calling the returned stop(credit) replaces the tracked probes with
// credit in a single atomic step (0 when done, or batch probes when handing off
// to workers).
func trackProbes(host, total *atomic.Int64) func(credit int64) {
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
	return func(credit int64) {
		close(done)
		<-finished
		total.Add(credit - last)
	}
}

func scanHost(ctx context.Context, hj hostJob, portList []int, p job.Policy, d *netutil.Dialer, fo fingerprint.Options, probed *atomic.Int64, logger *log.Logger) report.Host {
	hctx := ctx
	if p.HostTimeoutS > 0 {
		var hcancel context.CancelFunc
		hctx, hcancel = context.WithTimeout(ctx, time.Duration(p.HostTimeoutS)*time.Second)
		defer hcancel()
	}
	hostFO := fo
	hostFO.Hostname = hj.name

	h := report.Host{IP: hj.addr.String(), MAC: hj.mac, Hostname: hj.name, TTL: hj.alive.TTL, Reason: hj.alive.Reason,
		Services: []report.Service{}, Findings: []report.Finding{}}
	info := &fingerprint.HostInfo{}

	var open []int
	if hj.preScanned {
		open = append([]int(nil), hj.openPorts...)
	} else if len(portList) > 0 && hctx.Err() == nil {
		workers := p.MaxChecksPerHost
		if len(portList) >= LargeScanPorts && !p.SafeMode {
			workers = max(workers, LargeScanWorkers)
		}
		open = portscan.TCPAdaptive(hctx, hj.addr, portList, portscan.TCPOptions{
			Workers: workers, Dialer: d, MaxTimeout: d.Timeout, Seed: hj.alive.OpenPorts, SeedRTT: hj.alive.RTT, Probed: probed,
		})
	}
	if p.PortScope == job.ScopeNone {
		open = hj.alive.OpenPorts
	}
	open = mergePorts(open, hj.alive.OpenPorts, portList)

	if hctx.Err() == nil && p.ServiceDetection && p.PortScope != job.ScopeNone {
		results := make([]fingerprint.Result, len(open))
		portInfos := make([]*fingerprint.HostInfo, len(open))
		sem := make(chan struct{}, PerHostServices)
		var wg sync.WaitGroup
		for i, port := range open {
			if hctx.Err() != nil {
				results[i] = fingerprint.Result{Service: report.Service{Port: port, Protocol: "tcp"}}
				continue
			}
			select {
			case <-hctx.Done():
				results[i] = fingerprint.Result{Service: report.Service{Port: port, Protocol: "tcp"}}
				continue
			case sem <- struct{}{}:
			}
			wg.Add(1)
			go func(i, port int) {
				defer wg.Done()
				defer func() { <-sem }()
				results[i] = fingerprint.Result{Service: report.Service{Port: port, Protocol: "tcp"}}
				defer func() {
					if r := recover(); r != nil && logger != nil {
						logger.Printf("panic fingerprinting %s:%d: %v", hj.addr, port, r)
					}
				}()
				local := &fingerprint.HostInfo{}
				results[i] = fingerprint.TCP(hctx, hj.addr, port, hostFO, local)
				portInfos[i] = local
			}(i, port)
		}
		wg.Wait()
		for _, pi := range portInfos {
			if pi != nil {
				mergeInfo(info, pi)
			}
		}
		for _, r := range results {
			h.Services = append(h.Services, r.Service)
			h.Findings = append(h.Findings, r.Findings...)
		}
	} else {
		for _, port := range open {
			h.Services = append(h.Services, report.Service{Port: port, Protocol: "tcp"})
		}
	}

	if hctx.Err() == nil && p.UDP && p.PortScope != job.ScopeNone {
		udpInfo := info
		if !p.ServiceDetection {
			udpInfo = nil
		}
		for _, r := range fingerprint.UDP(hctx, hj.addr, ports.UDPFrom(hostFO.Rules), hostFO, udpInfo) {
			if p.ServiceDetection {
				h.Services = append(h.Services, r.Service)
				h.Findings = append(h.Findings, r.Findings...)
			} else {
				h.Services = append(h.Services, report.Service{
					Port:     r.Service.Port,
					Protocol: "udp",
					Name:     r.Service.Name,
				})
			}
		}
	}

	h.Hostname = resolveHostname(hctx, hj.addr, h.Hostname, info)
	g := fingerprint.GuessOSWithRules(hostFO.Rules, info, h.Services, hj.alive.TTL)
	h.OS, h.OSFamily, h.OSConfidence, h.DeviceType = g.Name, g.Family, g.Confidence, g.DeviceType
	return h
}

func resolveHostname(ctx context.Context, addr netip.Addr, current string, info *fingerprint.HostInfo) string {
	if current != "" {
		return current
	}
	if info != nil {
		if info.DNSName != "" {
			return info.DNSName
		}
		if info.NetBIOSName != "" {
			return strings.ToLower(info.NetBIOSName)
		}
	}
	if ctx.Err() == nil {
		return reverseNameFn(ctx, addr)
	}
	return ""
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
		batch := append([]report.Host(nil), st.pending[:n]...)
		clear(st.pending[:n])
		if len(st.pending) == n {
			st.pending = nil
		} else {
			rem := len(st.pending) - n
			copy(st.pending, st.pending[n:])
			clear(st.pending[rem:])
			st.pending = st.pending[:rem]
			if cap(st.pending) > 4*BatchSize && len(st.pending)*4 < cap(st.pending) {
				st.pending = append([]report.Host(nil), st.pending...)
			}
		}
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

// sendTopology traces the subnets of the live hosts and sends the topology
// event, after the hosts it refers to. A webui that does not know the event
// (an older version) answers an error: it is only logged.
func sendTopology(ctx context.Context, st *state, hosts []topology.Host, j *job.Job, client Poster, cancel context.CancelCauseFunc, logger *log.Logger) {
	st.mu.Lock()
	st.phase = "topology"
	st.mu.Unlock()
	start := time.Now()
	topo := collectTopologyFn(ctx, hosts, neighbourMACsFn(), topology.Options{Rate: min(j.Policy.Rate, topology.DefaultRate)})
	if ctx.Err() != nil {
		return
	}
	traced := 0
	for _, s := range topo.Subnets {
		if s.Trace != nil {
			traced++
		}
	}
	logger.Printf("run %d: topology: %d subnets, %d traced (trace method %s) in %s",
		j.RunID, len(topo.Subnets), traced, topo.TraceMethod, time.Since(start).Round(time.Millisecond))
	// the hosts first: the topology refers to them
	if err := flush(ctx, st, client, cancel, logger, true); err != nil || ctx.Err() != nil {
		return
	}
	reply, err := client.Post(ctx, "topology", topo)
	if err != nil {
		logger.Printf("run %d: topology event failed: %v", j.RunID, err)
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

func describeDiscovery(p job.Policy) string {
	var parts []string
	if p.PingICMP {
		parts = append(parts, "icmp")
	}
	if p.PingTCP {
		if p.SafeMode {
			parts = append(parts, "tcp-connect")
		} else {
			parts = append(parts, "tcp-syn")
		}
	}
	if p.AssumeUp {
		parts = append(parts, "assume-up")
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "+")
}

func countAliveReasons(alive map[netip.Addr]*discovery.Alive) (icmpCount, tcpCount, assumedCount int) {
	for _, a := range alive {
		if a == nil {
			continue
		}
		switch {
		case a.Reason == "icmp":
			icmpCount++
		case strings.HasPrefix(a.Reason, "tcp"):
			tcpCount++
		case a.Reason == "assumed":
			assumedCount++
		}
	}
	return icmpCount, tcpCount, assumedCount
}
