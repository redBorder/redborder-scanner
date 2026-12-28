package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"redborder-scanner/internal/discovery"
	"redborder-scanner/internal/fingerprint"
	"redborder-scanner/internal/job"
	"redborder-scanner/internal/netutil"
	"redborder-scanner/internal/portscan"
	"redborder-scanner/internal/report"
	"redborder-scanner/internal/rules"
	"redborder-scanner/internal/topology"
)

type fakePoster struct {
	mu          sync.Mutex
	events      []string
	hosts       []report.Host
	finish      report.Finish
	cancelAt    string
	onPost      func(ctx context.Context, event string, body any) (*report.Reply, error)
	finishCtxDL time.Time
	hasFinishDL bool
}

func (f *fakePoster) Post(ctx context.Context, event string, body any) (*report.Reply, error) {
	if f.onPost != nil {
		return f.onPost(ctx, event, body)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, event)
	switch b := body.(type) {
	case report.HostsBatch:
		f.hosts = append(f.hosts, b.Hosts...)
	case report.Finish:
		f.finish = b
		f.finishCtxDL, f.hasFinishDL = ctx.Deadline()
	}
	return &report.Reply{Cancel: f.cancelAt == event}, nil
}

func listen(t *testing.T, banner string) int {
	t.Helper()
	job.AllowLoopback = true
	t.Cleanup(func() { job.AllowLoopback = false })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte(banner))
			time.Sleep(50 * time.Millisecond)
			c.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func listenOn(t *testing.T, ip, banner string, delay time.Duration) int {
	t.Helper()
	job.AllowLoopback = true
	t.Cleanup(func() { job.AllowLoopback = false })
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if delay > 0 {
					time.Sleep(delay)
				}
				if banner != "" {
					_, _ = conn.Write([]byte(banner))
				}
				time.Sleep(50 * time.Millisecond)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func listenTarpit(t *testing.T, ip string, hold time.Duration, accepted chan<- struct{}) int {
	t.Helper()
	job.AllowLoopback = true
	t.Cleanup(func() { job.AllowLoopback = false })
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		close(done)
		ln.Close()
	})
	var notified atomic.Bool
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if accepted != nil && notified.CompareAndSwap(false, true) {
				close(accepted)
			}
			go func(conn net.Conn) {
				defer conn.Close()
				select {
				case <-done:
				case <-time.After(hold):
				}
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func testJob(ports string) *job.Job {
	j := &job.Job{Version: 1, RunID: 1, Token: "0123456789abcdef0123456789abcdef", CallbackURL: "http://127.0.0.1/x",
		Targets: []string{"127.0.0.1"},
		Policy: job.Policy{PingTCP: true, AssumeUp: true, PortScope: job.ScopeCustom, Ports: ports, ServiceDetection: true, ActiveChecks: true,
			MaxHosts: 2, MaxChecksPerHost: 16, Rate: 0, ConnectTimeoutMs: 500, ReadTimeoutMs: 1000}}
	return j
}

func TestRunEndToEndOnLoopback(t *testing.T) {
	ssh := listen(t, "SSH-1.99-OpenSSH_3.9p1\r\n")
	telnet := listen(t, "\xff\xfd\x18\xff\xfd\x20")
	f := &fakePoster{}
	fin := Run(context.Background(), testJob(strconv.Itoa(ssh)+","+strconv.Itoa(telnet)), f, log.New(io.Discard, "", 0))
	if fin.Status != report.StatusCompleted || fin.HostsUp != 1 {
		t.Fatalf("finish %+v events %v", fin, f.events)
	}
	if f.events[0] != "started" || f.events[len(f.events)-1] != "finish" {
		t.Fatalf("events %v", f.events)
	}
	if len(f.hosts) != 1 || len(f.hosts[0].Services) != 2 {
		t.Fatalf("hosts %+v", f.hosts)
	}
	ids := map[string]bool{}
	for _, fd := range f.hosts[0].Findings {
		ids[fd.CheckID] = true
	}
	if !ids["RBS-1204"] || !ids["RBS-1001"] {
		t.Fatalf("findings %+v", f.hosts[0].Findings)
	}
}

func TestRunCanceledFromWebui(t *testing.T) {
	f := &fakePoster{cancelAt: "started"}
	fin := Run(context.Background(), testJob("1"), f, log.New(io.Discard, "", 0))
	if fin.Status != report.StatusCanceled {
		t.Fatalf("%+v", fin)
	}
}

func TestRunFailsOnBadPorts(t *testing.T) {
	j := testJob("99999")
	f := &fakePoster{}
	fin := Run(context.Background(), j, f, log.New(io.Discard, "", 0))
	if fin.Status != report.StatusFailed {
		t.Fatalf("%+v", fin)
	}
}

// The machine the scanner runs on is discovered but not assessed: from
// inside, its own firewall is not in the path.
func TestScannerItselfNotAssessed(t *testing.T) {
	ssh := listen(t, "SSH-1.99-OpenSSH_3.9p1\r\n")
	localAddrs = func() map[netip.Addr]bool { return map[netip.Addr]bool{netip.MustParseAddr("127.0.0.1"): true} }
	t.Cleanup(func() { localAddrs = netutil.LocalAddrs })

	f := &fakePoster{}
	fin := Run(context.Background(), testJob(strconv.Itoa(ssh)), f, log.New(io.Discard, "", 0))
	if fin.Status != report.StatusCompleted || fin.HostsUp != 1 {
		t.Fatalf("finish %+v", fin)
	}
	if len(f.hosts) != 1 || !f.hosts[0].ScannerItself || len(f.hosts[0].Services) != 0 || len(f.hosts[0].Findings) != 0 {
		t.Fatalf("hosts %+v", f.hosts)
	}
}

func TestWorkerPanicRecovery(t *testing.T) {
	job.AllowLoopback = true
	t.Cleanup(func() { job.AllowLoopback = false })

	origScan := scanHostFn
	t.Cleanup(func() { scanHostFn = origScan })
	scanHostFn = func(ctx context.Context, hj hostJob, portList []int, p job.Policy, d *netutil.Dialer, fo fingerprint.Options, probed *atomic.Int64, logger *log.Logger) report.Host {
		if hj.addr == netip.MustParseAddr("127.0.0.1") {
			panic("simulated malformed target panic")
		}
		return report.Host{IP: hj.addr.String(), Services: []report.Service{}, Findings: []report.Finding{}}
	}

	var logBuf bytes.Buffer
	j := testJob("22")
	j.Targets = []string{"127.0.0.1", "127.0.0.2"}
	j.Policy.PingTCP = false
	j.Policy.MaxHosts = 1 // single worker must survive panic and still scan 127.0.0.2

	f := &fakePoster{}
	fin := RunWithRules(context.Background(), j, nil, f, log.New(&logBuf, "", 0))
	if fin.Status != report.StatusCompleted {
		t.Fatalf("status = %q, want completed (err=%q)", fin.Status, fin.Error)
	}
	if len(f.hosts) != 1 || f.hosts[0].IP != "127.0.0.2" {
		t.Fatalf("hosts = %+v, want only 127.0.0.2", f.hosts)
	}
	if !strings.Contains(logBuf.String(), "panic scanning 127.0.0.1") {
		t.Fatalf("expected panic log, got %q", logBuf.String())
	}
}

func TestCancelSuppressesHalfScannedAndBoundsFlushTimeout(t *testing.T) {
	origTimeout := CancelFlushTimeout
	CancelFlushTimeout = 120 * time.Millisecond
	t.Cleanup(func() { CancelFlushTimeout = origTimeout })

	accepted := make(chan struct{})
	tarpitPort := listenTarpit(t, "127.0.0.1", 10*time.Second, accepted)

	j := testJob(strconv.Itoa(tarpitPort))
	j.Policy.PingTCP = false
	j.Policy.ReadTimeoutMs = 5000
	j.Policy.HostTimeoutS = 10

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var finishBlocked bool
	var finishDur time.Duration
	f := &fakePoster{}
	f.onPost = func(pctx context.Context, event string, body any) (*report.Reply, error) {
		f.mu.Lock()
		f.events = append(f.events, event)
		switch b := body.(type) {
		case report.HostsBatch:
			f.hosts = append(f.hosts, b.Hosts...)
		case report.Finish:
			f.finish = b
		}
		f.mu.Unlock()
		if event == "finish" {
			// Simulate unreachable webui; context must expire around CancelFlushTimeout.
			start := time.Now()
			<-pctx.Done()
			finishDur = time.Since(start)
			finishBlocked = true
			return nil, pctx.Err()
		}
		return &report.Reply{}, nil
	}

	go func() {
		<-accepted
		cancel()
	}()

	start := time.Now()
	fin := RunWithRules(ctx, j, rules.Default(), f, log.New(io.Discard, "", 0))
	elapsed := time.Since(start)

	if fin.Status != report.StatusCanceled {
		t.Fatalf("status = %q, want canceled", fin.Status)
	}
	if len(f.hosts) != 0 {
		t.Fatalf("half-scanned host should not be flushed on cancel, got %+v", f.hosts)
	}
	if !finishBlocked {
		t.Fatal("expected finish post to be attempted")
	}
	if finishDur > time.Second || elapsed > 2*time.Second {
		t.Fatalf("cancel flush/finish not bounded by CancelFlushTimeout: finishDur=%s elapsed=%s", finishDur, elapsed)
	}
}

func TestHostTimeoutAbortsTarpitHost(t *testing.T) {
	tarpitPort := listenTarpit(t, "127.0.0.1", 10*time.Second, nil)
	sshPort := listenOn(t, "127.0.0.2", "SSH-2.0-OpenSSH_9.0\r\n", 0)

	j := testJob(strconv.Itoa(tarpitPort) + "," + strconv.Itoa(sshPort))
	j.Targets = []string{"127.0.0.1", "127.0.0.2"}
	j.Policy.PingTCP = false
	j.Policy.ReadTimeoutMs = 5000
	j.Policy.HostTimeoutS = 1
	j.Policy.MaxHosts = 2

	f := &fakePoster{}
	start := time.Now()
	fin := RunWithRules(context.Background(), j, rules.Default(), f, log.New(io.Discard, "", 0))
	elapsed := time.Since(start)

	if fin.Status != report.StatusCompleted {
		t.Fatalf("status = %q (err=%q), want completed", fin.Status, fin.Error)
	}
	if elapsed > 4*time.Second {
		t.Fatalf("HostTimeoutS did not abort tarpit host promptly: took %s", elapsed)
	}
	if len(f.hosts) != 2 {
		t.Fatalf("expected both hosts reported (timed-out host keeps partial results), got %d: %+v", len(f.hosts), f.hosts)
	}
	byIP := map[string]report.Host{}
	for _, h := range f.hosts {
		byIP[h.IP] = h
	}
	h2 := byIP["127.0.0.2"]
	foundSSH := false
	for _, s := range h2.Services {
		if s.Port == sshPort && s.Name == "ssh" {
			foundSSH = true
		}
	}
	if !foundSSH {
		t.Fatalf("expected SSH service on 127.0.0.2, got %+v", h2.Services)
	}
}

func TestMaxDurationSTimesOutRun(t *testing.T) {
	tarpitPort := listenTarpit(t, "127.0.0.1", 10*time.Second, nil)

	j := testJob(strconv.Itoa(tarpitPort))
	j.Policy.PingTCP = false
	j.Policy.ReadTimeoutMs = 10000
	j.Policy.HostTimeoutS = 10
	j.Policy.MaxDurationS = 1

	f := &fakePoster{}
	start := time.Now()
	fin := RunWithRules(context.Background(), j, rules.Default(), f, log.New(io.Discard, "", 0))
	elapsed := time.Since(start)

	if fin.Status != report.StatusFailed {
		t.Fatalf("status = %q, want failed", fin.Status)
	}
	if !strings.Contains(fin.Error, "max_duration_s") && !strings.Contains(fin.Error, "timed out") {
		t.Fatalf("expected timeout error message, got %q", fin.Error)
	}
	if elapsed > 4*time.Second {
		t.Fatalf("MaxDurationS took %s, expected ~1s", elapsed)
	}
	if len(f.hosts) != 0 {
		t.Fatalf("in-flight host aborted by MaxDurationS should not be flushed, got %+v", f.hosts)
	}
}

func TestUDPRunsWhenServiceDetectionFalse(t *testing.T) {
	job.AllowLoopback = true
	t.Cleanup(func() { job.AllowLoopback = false })

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	udpPort := pc.LocalAddr().(*net.UDPAddr).Port

	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if strings.Contains(string(buf[:n]), "PING-CUSTOM") {
				_, _ = pc.WriteTo([]byte("CUSTOM-UDP-OK 2.5"), addr)
			}
		}
	}()

	dir := t.TempDir()
	yamlText := fmt.Sprintf(`
ports:
  udp: [%d]
checks:
  - id: RBS-9901
    title: "Custom UDP test check"
    family: "Test"
    severity: low
    cvss: 2.0
    description: "Test UDP finding."
    solution: "None."
probes:
  - id: custom-udp-test
    protocol: udp
    ports: [%d]
    send: "PING-CUSTOM"
    match:
      body_contains: ["CUSTOM-UDP-OK"]
      body_regex: 'CUSTOM-UDP-OK ([0-9.]+)'
    service:
      name: customudp
      product: CustomUDP
    finding:
      check_id: RBS-9901
      evidence: "Custom UDP {{version}} answered."
`, udpPort, udpPort)
	if err := os.WriteFile(filepath.Join(dir, "custom.yaml"), []byte(yamlText), 0o600); err != nil {
		t.Fatal(err)
	}
	pack, err := rules.Load(dir)
	if err != nil {
		t.Fatalf("rules.Load: %v", err)
	}

	// Case 1: ServiceDetection=false, UDP=true -> UDP port discovered without findings/product/banner.
	j := testJob("1")
	j.Policy.PingTCP = false
	j.Policy.ServiceDetection = false
	j.Policy.UDP = true
	f1 := &fakePoster{}
	fin1 := RunWithRules(context.Background(), j, pack, f1, log.New(io.Discard, "", 0))
	if fin1.Status != report.StatusCompleted || len(f1.hosts) != 1 {
		t.Fatalf("case1 finish=%+v hosts=%+v", fin1, f1.hosts)
	}
	var gotUDP *report.Service
	for i := range f1.hosts[0].Services {
		s := &f1.hosts[0].Services[i]
		if s.Protocol == "udp" && s.Port == udpPort {
			gotUDP = s
		}
	}
	if gotUDP == nil {
		t.Fatalf("case1: expected UDP service on port %d, got %+v", udpPort, f1.hosts[0].Services)
	}
	if gotUDP.Name != "customudp" || gotUDP.Product != "" || gotUDP.Banner != "" || gotUDP.Version != "" {
		t.Fatalf("case1: expected minimal UDP service without metadata, got %+v", *gotUDP)
	}
	if len(f1.hosts[0].Findings) != 0 {
		t.Fatalf("case1: expected no findings when ServiceDetection=false, got %+v", f1.hosts[0].Findings)
	}

	// Case 2: ServiceDetection=true, UDP=true -> full UDP service + finding.
	j2 := testJob("1")
	j2.Policy.PingTCP = false
	j2.Policy.ServiceDetection = true
	j2.Policy.UDP = true
	f2 := &fakePoster{}
	fin2 := RunWithRules(context.Background(), j2, pack, f2, log.New(io.Discard, "", 0))
	if fin2.Status != report.StatusCompleted || len(f2.hosts) != 1 {
		t.Fatalf("case2 finish=%+v hosts=%+v", fin2, f2.hosts)
	}
	foundFull := false
	for _, s := range f2.hosts[0].Services {
		if s.Protocol == "udp" && s.Port == udpPort && s.Product == "CustomUDP" && s.Version == "2.5" {
			foundFull = true
		}
	}
	if !foundFull {
		t.Fatalf("case2: expected full UDP service, got %+v", f2.hosts[0].Services)
	}
	if len(f2.hosts[0].Findings) != 1 || f2.hosts[0].Findings[0].CheckID != "RBS-9901" {
		t.Fatalf("case2: expected RBS-9901 finding, got %+v", f2.hosts[0].Findings)
	}
}

func TestRunWithRulesCustomYAMLProbeEndToEnd(t *testing.T) {
	job.AllowLoopback = true
	t.Cleanup(func() { job.AllowLoopback = false })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	port := ln.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				buf := make([]byte, 512)
				n, _ := conn.Read(buf)
				if strings.Contains(string(buf[:n]), "GET /custom-health") {
					resp := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nRB-CUSTOM-APP version=4.2.1"
					_, _ = conn.Write([]byte(resp))
				}
			}(c)
		}
	}()

	dir := t.TempDir()
	yamlText := fmt.Sprintf(`
ports:
  common: [%d]
checks:
  - id: RBS-9902
    title: "Custom HTTP probe finding"
    family: "Test"
    severity: medium
    cvss: 5.0
    description: "Custom probe matched."
    solution: "Restrict access."
probes:
  - id: custom-http-probe
    protocol: http
    ports: [%d]
    method: GET
    path: /custom-health
    match:
      status: [200]
      body_contains: ["RB-CUSTOM-APP"]
      body_regex: 'version=([0-9.]+)'
    service:
      name: customapp
      product: CustomApp
    finding:
      check_id: RBS-9902
      evidence: "CustomApp {{version}} exposed."
`, port, port)
	if err := os.WriteFile(filepath.Join(dir, "probe.yaml"), []byte(yamlText), 0o600); err != nil {
		t.Fatal(err)
	}
	pack, err := rules.Load(dir)
	if err != nil {
		t.Fatalf("rules.Load: %v", err)
	}

	j := testJob("")
	j.Policy.PingTCP = false
	j.Policy.PortScope = job.ScopeCommon // exercises ports.CommonFrom(pack)
	f := &fakePoster{}
	fin := RunWithRules(context.Background(), j, pack, f, log.New(io.Discard, "", 0))
	if fin.Status != report.StatusCompleted || len(f.hosts) != 1 {
		t.Fatalf("finish=%+v hosts=%+v", fin, f.hosts)
	}
	h := f.hosts[0]
	foundSvc := false
	for _, s := range h.Services {
		if s.Port == port && s.Name == "customapp" && s.Product == "CustomApp" && s.Version == "4.2.1" {
			foundSvc = true
		}
	}
	if !foundSvc {
		t.Fatalf("expected custom probe service, got %+v", h.Services)
	}
	foundCheck := false
	for _, fd := range h.Findings {
		if fd.CheckID == "RBS-9902" && strings.Contains(fd.Evidence, "4.2.1") {
			foundCheck = true
		}
	}
	if !foundCheck {
		t.Fatalf("expected RBS-9902 finding with version 4.2.1, got %+v", h.Findings)
	}
}

func TestScopeNoneAndAssumeUp(t *testing.T) {
	job.AllowLoopback = true
	t.Cleanup(func() { job.AllowLoopback = false })

	j := testJob("")
	j.Policy.PingICMP = false
	j.Policy.PingTCP = false
	j.Policy.AssumeUp = true
	j.Policy.PortScope = job.ScopeNone
	j.Policy.UDP = true // must NOT run when ScopeNone

	f := &fakePoster{}
	fin := RunWithRules(context.Background(), j, rules.Default(), f, log.New(io.Discard, "", 0))
	if fin.Status != report.StatusCompleted || fin.HostsUp != 1 {
		t.Fatalf("finish=%+v", fin)
	}
	if len(f.hosts) != 1 || f.hosts[0].Reason != "assumed" || len(f.hosts[0].Services) != 0 {
		t.Fatalf("hosts=%+v", f.hosts)
	}
}

func TestMergePorts(t *testing.T) {
	got := mergePorts([]int{443, 22}, []int{80, 22, 9999}, []int{22, 80, 443})
	want := []int{22, 80, 443}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("mergePorts filtered = %v, want %v", got, want)
	}

	gotAll := mergePorts(nil, []int{443, 22}, nil)
	wantAll := []int{22, 443}
	if !reflect.DeepEqual(gotAll, wantAll) {
		t.Fatalf("mergePorts empty scanned = %v, want %v", gotAll, wantAll)
	}
}

func TestWebuiCancelFlushesCompletedOnlyAndBoundsTimeout(t *testing.T) {
	job.AllowLoopback = true
	t.Cleanup(func() { job.AllowLoopback = false })

	origBatch := BatchSize
	BatchSize = 1
	t.Cleanup(func() { BatchSize = origBatch })

	origTimeout := CancelFlushTimeout
	CancelFlushTimeout = 120 * time.Millisecond
	t.Cleanup(func() { CancelFlushTimeout = origTimeout })

	origScan := scanHostFn
	t.Cleanup(func() { scanHostFn = origScan })
	scanHostFn = func(ctx context.Context, hj hostJob, _ []int, _ job.Policy, _ *netutil.Dialer, _ fingerprint.Options, _ *atomic.Int64, _ *log.Logger) report.Host {
		if hj.addr == netip.MustParseAddr("127.0.0.2") {
			// Wait until canceled by webui reply on host 1's batch.
			<-ctx.Done()
		}
		return report.Host{IP: hj.addr.String(), Services: []report.Service{}, Findings: []report.Finding{}}
	}

	j := testJob("22")
	j.Targets = []string{"127.0.0.1", "127.0.0.2"}
	j.Policy.PingTCP = false
	j.Policy.MaxHosts = 2

	var finishHadDeadline bool
	var finishRemain time.Duration
	f := &fakePoster{}
	f.onPost = func(pctx context.Context, event string, body any) (*report.Reply, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.events = append(f.events, event)
		switch b := body.(type) {
		case report.HostsBatch:
			f.hosts = append(f.hosts, b.Hosts...)
			return &report.Reply{Cancel: true}, nil
		case report.Finish:
			f.finish = b
			if dl, ok := pctx.Deadline(); ok {
				finishHadDeadline = true
				finishRemain = time.Until(dl)
			}
		}
		return &report.Reply{}, nil
	}

	fin := RunWithRules(context.Background(), j, rules.Default(), f, log.New(io.Discard, "", 0))
	if fin.Status != report.StatusCanceled {
		t.Fatalf("status = %q, want canceled", fin.Status)
	}
	if len(f.hosts) != 1 || f.hosts[0].IP != "127.0.0.1" {
		t.Fatalf("expected only completed host 127.0.0.1 flushed, got %+v", f.hosts)
	}
	if !finishHadDeadline || finishRemain > time.Second {
		t.Fatalf("expected finish bounded by CancelFlushTimeout, hasDL=%v remain=%s", finishHadDeadline, finishRemain)
	}
}

func TestScanHostForwardsHostnameHeader(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	port := ln.Addr().(*net.TCPAddr).Port

	var mu sync.Mutex
	var sawHost string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 1024)
				n, err := conn.Read(buf)
				if err != nil || n == 0 {
					return
				}
				for _, line := range strings.Split(string(buf[:n]), "\r\n") {
					if strings.HasPrefix(strings.ToLower(line), "host:") {
						mu.Lock()
						if sawHost == "" {
							sawHost = strings.TrimSpace(line[len("host:"):])
						}
						mu.Unlock()
					}
				}
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nServer: test-vhost\r\nConnection: close\r\n\r\nok"))
			}(c)
		}
	}()

	d := &netutil.Dialer{Timeout: 500 * time.Millisecond}
	fo := fingerprint.Options{Dialer: d, ReadTimeout: 400 * time.Millisecond, Rules: rules.Default()}
	p := job.Policy{PortScope: job.ScopeCustom, ServiceDetection: true, MaxChecksPerHost: 4}
	hj := hostJob{addr: netip.MustParseAddr("127.0.0.1"), name: "vhost.internal", alive: &discovery.Alive{Reason: "assumed"}}

	var probed atomic.Int64
	_ = scanHost(context.Background(), hj, []int{port}, p, d, fo, &probed, log.New(io.Discard, "", 0))

	mu.Lock()
	got := sawHost
	mu.Unlock()
	if !strings.HasPrefix(got, "vhost.internal") {
		t.Fatalf("expected HTTP Host header to carry target hostname, got %q", got)
	}
}

func TestScanPortsScopes(t *testing.T) {
	pack := &rules.Pack{
		Ports: rules.PortsConfig{
			Common: []int{2222, 8080},
		},
	}
	if p, err := scanPorts(job.Policy{PortScope: job.ScopeNone}, pack); err != nil || p != nil {
		t.Fatalf("ScopeNone = %v, %v", p, err)
	}
	if p, err := scanPorts(job.Policy{PortScope: job.ScopeCommon}, pack); err != nil || !reflect.DeepEqual(p, []int{2222, 8080}) {
		t.Fatalf("ScopeCommon = %v, %v", p, err)
	}
	if p, err := scanPorts(job.Policy{PortScope: job.ScopeWellKnown}, pack); err != nil || len(p) != 1026 {
		t.Fatalf("ScopeWellKnown len = %d, err = %v", len(p), err)
	}
	if p, err := scanPorts(job.Policy{PortScope: job.ScopeAll}, pack); err != nil || len(p) != 65535 {
		t.Fatalf("ScopeAll len = %d, err = %v", len(p), err)
	}
	if p, err := scanPorts(job.Policy{PortScope: job.ScopeCustom, Ports: "443,80"}, pack); err != nil || !reflect.DeepEqual(p, []int{80, 443}) {
		t.Fatalf("ScopeCustom = %v, %v", p, err)
	}
}

func TestMergeInfoDeterministicOrder(t *testing.T) {
	// Open two local SSH ports on 127.0.0.1. Make the lower port respond slower
	// than the higher port so the higher port finishes first concurrently.
	// Deterministic port-order merging must still pick the lower port's SSHBanner
	// (OpenSSH -> OS "Linux/Unix") over the faster higher port's Dropbear banner.
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln1.Close() })
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln2.Close() })

	port1 := ln1.Addr().(*net.TCPAddr).Port
	port2 := ln2.Addr().(*net.TCPAddr).Port
	lowLn, highLn := ln1, ln2
	lowPort, highPort := port1, port2
	if port1 > port2 {
		lowLn, highLn = ln2, ln1
		lowPort, highPort = port2, port1
	}
	serve := func(ln net.Listener, banner string, slow bool) {
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					if slow {
						time.Sleep(120 * time.Millisecond)
					}
					_, _ = conn.Write([]byte(banner))
					time.Sleep(30 * time.Millisecond)
				}(c)
			}
		}()
	}
	serve(lowLn, "SSH-2.0-OpenSSH_8.9\r\n", true)
	serve(highLn, "SSH-2.0-Dropbear_2022.83\r\n", false)

	d := &netutil.Dialer{Timeout: 500 * time.Millisecond}
	fo := fingerprint.Options{Dialer: d, ReadTimeout: time.Second, Rules: rules.Default()}
	p := job.Policy{PortScope: job.ScopeCustom, ServiceDetection: true, MaxChecksPerHost: 8}
	hj := hostJob{addr: netip.MustParseAddr("127.0.0.1"), alive: &discovery.Alive{Reason: "assumed"}}

	var probed atomic.Int64
	h := scanHost(context.Background(), hj, []int{lowPort, highPort}, p, d, fo, &probed, log.New(io.Discard, "", 0))
	if len(h.Services) != 2 || h.Services[0].Port != lowPort || h.Services[1].Port != highPort {
		t.Fatalf("unexpected services: %+v", h.Services)
	}
	if h.OS != "Linux/Unix" {
		t.Fatalf("expected deterministic OS guess from lower port's OpenSSH banner (Linux/Unix), got OS=%q", h.OS)
	}
}

func TestFlushRetryAndSliceHygiene(t *testing.T) {
	origBatch := BatchSize
	BatchSize = 2
	t.Cleanup(func() { BatchSize = origBatch })

	st := &state{
		pending: []report.Host{
			{IP: "10.0.0.1"},
			{IP: "10.0.0.2"},
			{IP: "10.0.0.3"},
		},
	}

	var attempts atomic.Int32
	var delivered []string
	f := &fakePoster{
		onPost: func(_ context.Context, event string, body any) (*report.Reply, error) {
			if event != "hosts" {
				return &report.Reply{}, nil
			}
			if attempts.Add(1) == 1 {
				return nil, errors.New("transient 503")
			}
			b := body.(report.HostsBatch)
			for _, h := range b.Hosts {
				delivered = append(delivered, h.IP)
			}
			return &report.Reply{}, nil
		},
	}

	logger := log.New(io.Discard, "", 0)
	// First flush fails: batch must be restored to front of st.pending.
	if err := flush(context.Background(), st, f, func(error) {}, logger, false); err == nil {
		t.Fatal("expected transient error on first flush")
	}
	if len(st.pending) != 3 || st.pending[0].IP != "10.0.0.1" || st.pending[2].IP != "10.0.0.3" {
		t.Fatalf("pending after failed flush = %+v", st.pending)
	}

	// Final flush drains all batches in order and resets st.pending to nil.
	if err := flush(context.Background(), st, f, func(error) {}, logger, true); err != nil {
		t.Fatalf("final flush failed: %v", err)
	}
	want := []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}
	if !reflect.DeepEqual(delivered, want) {
		t.Fatalf("delivered = %v, want %v", delivered, want)
	}
	if st.pending != nil {
		t.Fatalf("expected st.pending == nil after full drain, got len=%d cap=%d", len(st.pending), cap(st.pending))
	}
}

func TestCancelSharedBudgetForFlushAndFinish(t *testing.T) {
	origTimeout := CancelFlushTimeout
	CancelFlushTimeout = 300 * time.Millisecond
	t.Cleanup(func() { CancelFlushTimeout = origTimeout })

	job.AllowLoopback = true
	t.Cleanup(func() { job.AllowLoopback = false })

	origScan := scanHostFn
	t.Cleanup(func() { scanHostFn = origScan })
	inSecondHost := make(chan struct{})
	scanHostFn = func(ctx context.Context, hj hostJob, portList []int, p job.Policy, d *netutil.Dialer, fo fingerprint.Options, probed *atomic.Int64, logger *log.Logger) report.Host {
		if hj.addr == netip.MustParseAddr("127.0.0.1") {
			// Completes immediately and sits in st.pending waiting for final flush.
			return report.Host{IP: "127.0.0.1", Services: []report.Service{}, Findings: []report.Finding{}}
		}
		close(inSecondHost)
		<-ctx.Done()
		return report.Host{IP: hj.addr.String()}
	}

	j := testJob("22")
	j.Targets = []string{"127.0.0.1", "127.0.0.2"}
	j.Policy.PingICMP = false
	j.Policy.PingTCP = false
	j.Policy.AssumeUp = true
	j.Policy.MaxHosts = 1

	var (
		mu           sync.Mutex
		hostsCalled  bool
		finishCalled bool
		hostsDur     time.Duration
		finishDur    time.Duration
	)
	f := &fakePoster{}
	f.onPost = func(pctx context.Context, event string, body any) (*report.Reply, error) {
		if event == "hosts" {
			start := time.Now()
			<-pctx.Done()
			mu.Lock()
			hostsCalled = true
			hostsDur = time.Since(start)
			mu.Unlock()
			return nil, pctx.Err()
		}
		if event == "finish" {
			start := time.Now()
			<-pctx.Done()
			mu.Lock()
			finishCalled = true
			finishDur = time.Since(start)
			mu.Unlock()
			return nil, pctx.Err()
		}
		return &report.Reply{}, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cancelAtCh := make(chan time.Time, 1)
	go func() {
		<-inSecondHost
		cancelAtCh <- time.Now()
		cancel()
	}()

	fin := RunWithRules(ctx, j, rules.Default(), f, log.New(io.Discard, "", 0))
	cancelAt := <-cancelAtCh
	totalAfterCancel := time.Since(cancelAt)

	if fin.Status != report.StatusCanceled {
		t.Fatalf("status = %q, want canceled", fin.Status)
	}
	mu.Lock()
	hc, fc, hd, fd := hostsCalled, finishCalled, hostsDur, finishDur
	mu.Unlock()
	if !hc || !fc {
		t.Fatalf("expected both hosts flush and finish to be attempted (hostsCalled=%v finishCalled=%v)", hc, fc)
	}
	if fd < 50*time.Millisecond {
		t.Fatalf("finish did not get meaningful budget after flush timed out: hostsDur=%s finishDur=%s", hd, fd)
	}
	// Combined flush + finish must stay within CancelFlushTimeout (not 2*CancelFlushTimeout).
	maxAllowed := CancelFlushTimeout + 150*time.Millisecond
	if totalAfterCancel > maxAllowed {
		t.Fatalf("combined cancel flush+finish exceeded CancelFlushTimeout: total=%s (hostsDur=%s finishDur=%s budget=%s)",
			totalAfterCancel, hd, fd, CancelFlushTimeout)
	}
}

func TestPerHostRate(t *testing.T) {
	cases := []struct {
		name string
		p    job.Policy
		want int
	}{
		{name: "unlimited", p: job.Policy{Rate: 0}, want: 0},
		{name: "negative", p: job.Policy{Rate: -10}, want: 0},
		{name: "safe_mode_unlimited", p: job.Policy{Rate: 0, SafeMode: true}, want: 0},
		{name: "safe_mode_caps_at_50", p: job.Policy{Rate: 1000, SafeMode: true}, want: 50},
		{name: "safe_mode_respects_lower_rate", p: job.Policy{Rate: 25, SafeMode: true}, want: 25},
		{name: "normal_1000", p: job.Policy{Rate: 1000}, want: 250},
		{name: "normal_4000", p: job.Policy{Rate: 4000}, want: 1000},
		{name: "normal_100", p: job.Policy{Rate: 100}, want: 100},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := perHostRate(tc.p); got != tc.want {
				t.Fatalf("perHostRate(%+v) = %d, want %d", tc.p, got, tc.want)
			}
		})
	}
}

func TestRunUsesSYNSweepWhenAvailable(t *testing.T) {
	job.AllowLoopback = true
	t.Cleanup(func() { job.AllowLoopback = false })

	// Start an HTTP listener and a second open listener on 127.0.0.2.
	// The SYN stub will report only httpPort as open; because preScanned skips
	// TCPAdaptive, skippedPort must not appear when SYN sweep is used.
	ln, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	httpPort := ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(time.Second))
				buf := make([]byte, 512)
				n, err := conn.Read(buf)
				if err != nil || n == 0 {
					return
				}
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nServer: syn-stub-httpd/1.0\r\nConnection: close\r\n\r\nok"))
			}(c)
		}
	}()
	skippedPort := listenOn(t, "127.0.0.2", "SSH-2.0-OpenSSH_9.0\r\n", 0)

	origLocal := localAddrs
	localAddrs = func() map[netip.Addr]bool {
		return map[netip.Addr]bool{netip.MustParseAddr("192.0.2.1"): true}
	}
	t.Cleanup(func() { localAddrs = origLocal })

	origScan := scanHostFn
	t.Cleanup(func() { scanHostFn = origScan })
	scanHostFn = func(ctx context.Context, hj hostJob, portList []int, p job.Policy, d *netutil.Dialer, fo fingerprint.Options, probed *atomic.Int64, logger *log.Logger) report.Host {
		if hj.addr == netip.MustParseAddr("192.0.2.2") {
			localHJ := hj
			localHJ.addr = netip.MustParseAddr("127.0.0.2")
			h := origScan(ctx, localHJ, portList, p, d, fo, probed, logger)
			h.IP = hj.addr.String()
			return h
		}
		return origScan(ctx, hj, portList, p, d, fo, probed, logger)
	}

	origSYN := synSweepFn
	t.Cleanup(func() { synSweepFn = origSYN })

	var (
		mu       sync.Mutex
		synCalls int
		synHosts []netip.Addr
		sawOpts  portscan.SYNOptions
	)
	synSweepFn = func(_ context.Context, hosts []netip.Addr, ports []int, o portscan.SYNOptions) (map[netip.Addr][]int, error) {
		mu.Lock()
		synCalls++
		synHosts = append(synHosts, hosts...)
		sawOpts = o
		mu.Unlock()
		if o.Probed != nil {
			o.Probed.Add(int64(len(hosts) * len(ports)))
		}
		out := make(map[netip.Addr][]int, len(hosts))
		for _, h := range hosts {
			out[h] = []int{httpPort}
		}
		return out, nil
	}

	portsSpec := strconv.Itoa(httpPort) + "," + strconv.Itoa(skippedPort)
	j := testJob(portsSpec)
	j.Targets = []string{"192.0.2.1", "192.0.2.2"}
	j.Policy.PingICMP = false
	j.Policy.PingTCP = false
	j.Policy.AssumeUp = true
	j.Policy.Rate = 1000

	f := &fakePoster{}
	fin := RunWithRules(context.Background(), j, rules.Default(), f, log.New(io.Discard, "", 0))
	if fin.Status != report.StatusCompleted {
		t.Fatalf("status = %q (err=%q), want completed", fin.Status, fin.Error)
	}
	if synCalls != 1 {
		t.Fatalf("synCalls = %d, want 1", synCalls)
	}
	wantHosts := []netip.Addr{netip.MustParseAddr("192.0.2.2")}
	if !reflect.DeepEqual(synHosts, wantHosts) {
		t.Fatalf("synSweepFn hosts = %v, want %v (must exclude localAddrs)", synHosts, wantHosts)
	}
	if sawOpts.Limiter == nil || sawOpts.HostLimiter == nil || sawOpts.Probed == nil {
		t.Fatalf("expected Limiter, HostLimiter, and Probed in SYNOptions, got %+v", sawOpts)
	}

	byIP := map[string]report.Host{}
	for _, h := range f.hosts {
		byIP[h.IP] = h
	}
	if !byIP["192.0.2.1"].ScannerItself {
		t.Fatalf("expected 192.0.2.1 marked ScannerItself, got %+v", byIP["192.0.2.1"])
	}
	h2 := byIP["192.0.2.2"]
	if len(h2.Services) != 1 || h2.Services[0].Port != httpPort || h2.Services[0].Name != "http" {
		t.Fatalf("expected only pre-scanned HTTP service on port %d (TCPAdaptive skipped), got %+v", httpPort, h2.Services)
	}

	// SafeMode must never invoke synSweepFn and must fall back to TCPAdaptive.
	var safeCalls atomic.Int32
	synSweepFn = func(_ context.Context, _ []netip.Addr, _ []int, _ portscan.SYNOptions) (map[netip.Addr][]int, error) {
		safeCalls.Add(1)
		return nil, errors.New("synSweepFn must not be called in SafeMode")
	}
	jSafe := testJob(portsSpec)
	jSafe.Targets = []string{"192.0.2.2"}
	jSafe.Policy.PingICMP = false
	jSafe.Policy.PingTCP = false
	jSafe.Policy.AssumeUp = true
	jSafe.Policy.SafeMode = true

	fSafe := &fakePoster{}
	finSafe := RunWithRules(context.Background(), jSafe, rules.Default(), fSafe, log.New(io.Discard, "", 0))
	if finSafe.Status != report.StatusCompleted {
		t.Fatalf("safe mode status = %q (err=%q), want completed", finSafe.Status, finSafe.Error)
	}
	if safeCalls.Load() != 0 {
		t.Fatalf("expected 0 synSweepFn calls in SafeMode, got %d", safeCalls.Load())
	}
	if len(fSafe.hosts) != 1 || len(fSafe.hosts[0].Services) != 2 {
		t.Fatalf("expected TCPAdaptive in SafeMode to detect both open ports, got %+v", fSafe.hosts)
	}
}

func TestRunFallsBackWhenSYNUnavailable(t *testing.T) {
	job.AllowLoopback = true
	t.Cleanup(func() { job.AllowLoopback = false })

	origChunk := DiscoveryChunk
	DiscoveryChunk = 1
	t.Cleanup(func() { DiscoveryChunk = origChunk })

	origLocal := localAddrs
	localAddrs = func() map[netip.Addr]bool { return map[netip.Addr]bool{} }
	t.Cleanup(func() { localAddrs = origLocal })

	ssh1 := listenOn(t, "127.0.0.1", "SSH-2.0-OpenSSH_9.0\r\n", 0)
	ssh2 := listenOn(t, "127.0.0.2", "SSH-2.0-OpenSSH_9.0\r\n", 0)

	origScan := scanHostFn
	t.Cleanup(func() { scanHostFn = origScan })
	scanHostFn = func(ctx context.Context, hj hostJob, portList []int, p job.Policy, d *netutil.Dialer, fo fingerprint.Options, probed *atomic.Int64, logger *log.Logger) report.Host {
		localHJ := hj
		switch hj.addr {
		case netip.MustParseAddr("192.0.2.1"):
			localHJ.addr = netip.MustParseAddr("127.0.0.1")
		case netip.MustParseAddr("192.0.2.2"):
			localHJ.addr = netip.MustParseAddr("127.0.0.2")
		}
		h := origScan(ctx, localHJ, portList, p, d, fo, probed, logger)
		h.IP = hj.addr.String()
		return h
	}

	origSYN := synSweepFn
	t.Cleanup(func() { synSweepFn = origSYN })
	var synCalls atomic.Int32
	synSweepFn = func(_ context.Context, _ []netip.Addr, _ []int, _ portscan.SYNOptions) (map[netip.Addr][]int, error) {
		synCalls.Add(1)
		return nil, portscan.ErrSYNUnavailable
	}

	j := testJob(strconv.Itoa(ssh1) + "," + strconv.Itoa(ssh2))
	j.Targets = []string{"192.0.2.1", "192.0.2.2"}
	j.Policy.PingICMP = false
	j.Policy.PingTCP = false
	j.Policy.AssumeUp = true
	j.Policy.MaxHosts = 1

	f := &fakePoster{}
	var logBuf bytes.Buffer
	fin := RunWithRules(context.Background(), j, rules.Default(), f, log.New(&logBuf, "", 0))
	if fin.Status != report.StatusCompleted {
		t.Fatalf("status = %q (err=%q), want completed", fin.Status, fin.Error)
	}
	if synCalls.Load() != 1 {
		t.Fatalf("synSweepFn calls = %d, want 1 (must disable after ErrSYNUnavailable)", synCalls.Load())
	}
	if got := strings.Count(logBuf.String(), "raw SYN port scan unavailable"); got != 1 {
		t.Fatalf("raw SYN port scan fallback warning count = %d, want 1 (logs: %q)", got, logBuf.String())
	}
	if len(f.hosts) != 2 {
		t.Fatalf("hosts len = %d, want 2: %+v", len(f.hosts), f.hosts)
	}
	byIP := map[string]report.Host{}
	for _, h := range f.hosts {
		byIP[h.IP] = h
	}
	checkSSH := func(ip string, port int) {
		t.Helper()
		h := byIP[ip]
		for _, s := range h.Services {
			if s.Port == port && s.Name == "ssh" {
				return
			}
		}
		t.Fatalf("expected ssh on %s:%d via TCPAdaptive fallback, got %+v", ip, port, h.Services)
	}
	checkSSH("192.0.2.1", ssh1)
	checkSSH("192.0.2.2", ssh2)
}

func TestRunRoutesZonedAndLoopbackToConnectWithoutDisablingSYN(t *testing.T) {
	job.AllowLoopback = true
	t.Cleanup(func() { job.AllowLoopback = false })

	sshPort := listenOn(t, "127.0.0.2", "SSH-2.0-OpenSSH_9.0\r\n", 0)

	origLocal := localAddrs
	localAddrs = func() map[netip.Addr]bool { return map[netip.Addr]bool{} }
	t.Cleanup(func() { localAddrs = origLocal })

	origSYN := synSweepFn
	t.Cleanup(func() { synSweepFn = origSYN })
	var (
		mu       sync.Mutex
		synHosts []netip.Addr
	)
	synSweepFn = func(_ context.Context, hosts []netip.Addr, _ []int, o portscan.SYNOptions) (map[netip.Addr][]int, error) {
		for _, h := range hosts {
			if h.IsLoopback() || h.Zone() != "" {
				return nil, portscan.ErrSYNUnavailable
			}
		}
		mu.Lock()
		synHosts = append(synHosts, hosts...)
		mu.Unlock()
		if o.Probed != nil {
			o.Probed.Add(int64(len(hosts)))
		}
		out := make(map[netip.Addr][]int, len(hosts))
		for _, h := range hosts {
			out[h] = []int{sshPort}
		}
		return out, nil
	}

	origScan := scanHostFn
	t.Cleanup(func() { scanHostFn = origScan })
	preScannedByIP := map[string]bool{}
	scanHostFn = func(ctx context.Context, hj hostJob, portList []int, p job.Policy, d *netutil.Dialer, fo fingerprint.Options, probed *atomic.Int64, logger *log.Logger) report.Host {
		mu.Lock()
		preScannedByIP[hj.addr.String()] = hj.preScanned
		mu.Unlock()
		if hj.addr == netip.MustParseAddr("127.0.0.2") {
			return origScan(ctx, hj, portList, p, d, fo, probed, logger)
		}
		var svcs []report.Service
		for _, pt := range hj.openPorts {
			svcs = append(svcs, report.Service{Port: pt, Protocol: "tcp"})
		}
		return report.Host{IP: hj.addr.String(), Services: svcs, Findings: []report.Finding{}}
	}

	j := testJob(strconv.Itoa(sshPort))
	j.Targets = []string{"127.0.0.2", "fe80::1%eth0", "192.0.2.10", "192.0.2.11"}
	j.Policy.PingICMP = false
	j.Policy.PingTCP = false
	j.Policy.AssumeUp = true
	j.Policy.MaxHosts = 4

	f := &fakePoster{}
	fin := RunWithRules(context.Background(), j, rules.Default(), f, log.New(io.Discard, "", 0))
	if fin.Status != report.StatusCompleted {
		t.Fatalf("status = %q (err=%q), want completed", fin.Status, fin.Error)
	}

	wantSYN := []netip.Addr{
		netip.MustParseAddr("192.0.2.10"),
		netip.MustParseAddr("192.0.2.11"),
	}
	if !reflect.DeepEqual(synHosts, wantSYN) {
		t.Fatalf("synSweepFn hosts = %v, want %v (zoned and loopback must bypass SYN without disabling it)", synHosts, wantSYN)
	}
	if preScannedByIP["127.0.0.2"] {
		t.Fatal("127.0.0.2 should fall back to connect scan (preScanned=false)")
	}
	if preScannedByIP["fe80::1%eth0"] {
		t.Fatalf("%s should fall back to connect scan (preScanned=false)", "fe80::1%eth0")
	}
	if !preScannedByIP["192.0.2.10"] || !preScannedByIP["192.0.2.11"] {
		t.Fatalf("normal hosts should stay SYN pre-scanned, got %v", preScannedByIP)
	}

	byIP := map[string]report.Host{}
	for _, h := range f.hosts {
		byIP[h.IP] = h
	}
	hLoop := byIP["127.0.0.2"]
	foundSSH := false
	for _, s := range hLoop.Services {
		if s.Port == sshPort && s.Name == "ssh" {
			foundSSH = true
		}
	}
	if !foundSSH {
		t.Fatalf("expected TCPAdaptive fallback to detect ssh on 127.0.0.2:%d, got %+v", sshPort, hLoop.Services)
	}
}

func TestRunSYNProgressMonotonicWhenHostWorkBlocked(t *testing.T) {
	origProgress := ProgressEvery
	ProgressEvery = 20 * time.Millisecond
	t.Cleanup(func() { ProgressEvery = origProgress })

	origLocal := localAddrs
	localAddrs = func() map[netip.Addr]bool { return map[netip.Addr]bool{} }
	t.Cleanup(func() { localAddrs = origLocal })

	origSYN := synSweepFn
	t.Cleanup(func() { synSweepFn = origSYN })
	origScan := scanHostFn
	t.Cleanup(func() { scanHostFn = origScan })

	releaseWave1 := make(chan struct{})
	wave2Done := make(chan struct{})
	var wave atomic.Int32
	synSweepFn = func(_ context.Context, hosts []netip.Addr, ports []int, o portscan.SYNOptions) (map[netip.Addr][]int, error) {
		w := wave.Add(1)
		if o.Probed != nil {
			o.Probed.Add(int64(len(hosts) * len(ports)))
		}
		if w == 2 {
			// Wait past trackProbes's 1s ticker so wave 2's probes are credited
			// to st.probed before synSweepFn returns while workers are still busy.
			time.Sleep(1150 * time.Millisecond)
			close(wave2Done)
		}
		out := make(map[netip.Addr][]int, len(hosts))
		for _, h := range hosts {
			out[h] = []int{}
		}
		return out, nil
	}

	var wave1Workers atomic.Int32
	scanHostFn = func(_ context.Context, hj hostJob, _ []int, _ job.Policy, _ *netutil.Dialer, _ fingerprint.Options, _ *atomic.Int64, _ *log.Logger) report.Host {
		if hj.addr == netip.MustParseAddr("192.0.2.1") || hj.addr == netip.MustParseAddr("192.0.2.2") {
			wave1Workers.Add(1)
			<-releaseWave1
		}
		return report.Host{IP: hj.addr.String(), Services: []report.Service{}, Findings: []report.Finding{}}
	}

	go func() {
		<-wave2Done
		// Keep wave 1 workers busy so hostWork blocks after wave 2 SYN finishes
		// and multiple progress ticks fire during the blocked dispatch.
		time.Sleep(150 * time.Millisecond)
		close(releaseWave1)
	}()

	var (
		mu       sync.Mutex
		progress []int
	)
	f := &fakePoster{}
	f.onPost = func(_ context.Context, event string, body any) (*report.Reply, error) {
		mu.Lock()
		defer mu.Unlock()
		f.events = append(f.events, event)
		switch b := body.(type) {
		case report.Progress:
			progress = append(progress, b.Progress)
		case report.HostsBatch:
			f.hosts = append(f.hosts, b.Hosts...)
		case report.Finish:
			f.finish = b
		}
		return &report.Reply{}, nil
	}

	j := testJob("80,443")
	j.Targets = []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"}
	j.Policy.PingICMP = false
	j.Policy.PingTCP = false
	j.Policy.AssumeUp = true
	j.Policy.MaxHosts = 2

	fin := RunWithRules(context.Background(), j, rules.Default(), f, log.New(io.Discard, "", 0))
	if fin.Status != report.StatusCompleted {
		t.Fatalf("status = %q (err=%q), want completed", fin.Status, fin.Error)
	}
	if len(f.hosts) != 4 {
		t.Fatalf("hosts len = %d, want 4", len(f.hosts))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(progress) < 3 {
		t.Fatalf("expected multiple progress updates, got %v", progress)
	}
	for i := 1; i < len(progress); i++ {
		if progress[i] < progress[i-1] {
			t.Fatalf("progress dipped backwards at index %d: %v", i, progress)
		}
	}
}

func TestDiscoveryChunkSize(t *testing.T) {
	orig := DiscoveryChunk
	t.Cleanup(func() { DiscoveryChunk = orig })

	DiscoveryChunk = defaultDiscoveryChunk
	if got := discoveryChunkSize(254); got != 256 {
		t.Fatalf("discoveryChunkSize(254) = %d, want 256", got)
	}
	if got := discoveryChunkSize(1024); got != 256 {
		t.Fatalf("discoveryChunkSize(1024) = %d, want 256", got)
	}
	if got := discoveryChunkSize(65534); got != largeDiscoveryChunk {
		t.Fatalf("discoveryChunkSize(65534) = %d, want %d", got, largeDiscoveryChunk)
	}

	// Explicit test/caller override of DiscoveryChunk must be honoured.
	DiscoveryChunk = 64
	if got := discoveryChunkSize(65534); got != 64 {
		t.Fatalf("discoveryChunkSize with override 64 = %d, want 64", got)
	}
}

func TestRunDiscoveryRawSYNPolicyAndFallback(t *testing.T) {
	t.Run("SafeMode false enables RawSYN and OnRawSYNUnavailable disables subsequent chunks", func(t *testing.T) {
		origChunk := DiscoveryChunk
		origSweep := discoverySweepFn
		t.Cleanup(func() {
			DiscoveryChunk = origChunk
			discoverySweepFn = origSweep
		})
		DiscoveryChunk = 1

		var rawSYNSeen []bool
		discoverySweepFn = func(_ context.Context, _ []netip.Addr, opts discovery.Options) map[netip.Addr]*discovery.Alive {
			rawSYNSeen = append(rawSYNSeen, opts.RawSYN)
			if len(rawSYNSeen) == 1 && opts.OnRawSYNUnavailable != nil {
				opts.OnRawSYNUnavailable()
				opts.OnRawSYNUnavailable() // repeated call must stay one-shot
			}
			return map[netip.Addr]*discovery.Alive{}
		}

		j := testJob("80")
		j.Targets = []string{"192.0.2.10", "192.0.2.11"}
		j.Policy.PingICMP = false
		j.Policy.PingTCP = true
		j.Policy.AssumeUp = false
		j.Policy.SafeMode = false

		f := &fakePoster{}
		var logBuf bytes.Buffer
		fin := RunWithRules(context.Background(), j, rules.Default(), f, log.New(&logBuf, "", 0))
		if fin.Status != report.StatusCompleted {
			t.Fatalf("status = %q (err=%q), want completed", fin.Status, fin.Error)
		}
		if len(rawSYNSeen) != 2 || !rawSYNSeen[0] || rawSYNSeen[1] {
			t.Fatalf("RawSYN across chunks = %v, want [true false]", rawSYNSeen)
		}
		if got := strings.Count(logBuf.String(), "raw SYN host discovery unavailable"); got != 1 {
			t.Fatalf("raw SYN discovery fallback warning count = %d, want 1 (logs: %q)", got, logBuf.String())
		}
	})

	t.Run("SafeMode true disables RawSYN", func(t *testing.T) {
		origSweep := discoverySweepFn
		t.Cleanup(func() { discoverySweepFn = origSweep })

		var rawSYNSeen []bool
		discoverySweepFn = func(_ context.Context, _ []netip.Addr, opts discovery.Options) map[netip.Addr]*discovery.Alive {
			rawSYNSeen = append(rawSYNSeen, opts.RawSYN)
			return map[netip.Addr]*discovery.Alive{}
		}

		j := testJob("80")
		j.Targets = []string{"192.0.2.10"}
		j.Policy.PingICMP = false
		j.Policy.PingTCP = true
		j.Policy.AssumeUp = false
		j.Policy.SafeMode = true

		f := &fakePoster{}
		fin := RunWithRules(context.Background(), j, rules.Default(), f, log.New(io.Discard, "", 0))
		if fin.Status != report.StatusCompleted {
			t.Fatalf("status = %q (err=%q), want completed", fin.Status, fin.Error)
		}
		if len(rawSYNSeen) != 1 || rawSYNSeen[0] {
			t.Fatalf("RawSYN with SafeMode=true = %v, want [false]", rawSYNSeen)
		}
	})
}

func TestResolveHostnamePrefersDiscoveredNamesBeforePTR(t *testing.T) {
	orig := reverseNameFn
	t.Cleanup(func() { reverseNameFn = orig })

	var ptrCalls int
	reverseNameFn = func(_ context.Context, _ netip.Addr) string {
		ptrCalls++
		return "ptr.example"
	}
	ip := netip.MustParseAddr("10.1.0.5")

	if got := resolveHostname(context.Background(), ip, "target.example", &fingerprint.HostInfo{DNSName: "dns.example"}); got != "target.example" || ptrCalls != 0 {
		t.Fatalf("existing hostname: got %q (ptrCalls=%d), want target.example (0)", got, ptrCalls)
	}
	if got := resolveHostname(context.Background(), ip, "", &fingerprint.HostInfo{DNSName: "dns.example", NetBIOSName: "NBHOST"}); got != "dns.example" || ptrCalls != 0 {
		t.Fatalf("DNSName: got %q (ptrCalls=%d), want dns.example (0)", got, ptrCalls)
	}
	if got := resolveHostname(context.Background(), ip, "", &fingerprint.HostInfo{NetBIOSName: "NBHOST"}); got != "nbhost" || ptrCalls != 0 {
		t.Fatalf("NetBIOSName: got %q (ptrCalls=%d), want nbhost (0)", got, ptrCalls)
	}
	if got := resolveHostname(context.Background(), ip, "", &fingerprint.HostInfo{}); got != "ptr.example" || ptrCalls != 1 {
		t.Fatalf("PTR fallback: got %q (ptrCalls=%d), want ptr.example (1)", got, ptrCalls)
	}
	if got := resolveHostname(context.Background(), ip, "", nil); got != "ptr.example" || ptrCalls != 2 {
		t.Fatalf("nil info PTR fallback: got %q (ptrCalls=%d), want ptr.example (2)", got, ptrCalls)
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := resolveHostname(canceledCtx, ip, "", nil); got != "" || ptrCalls != 2 {
		t.Fatalf("canceled ctx: got %q (ptrCalls=%d), want empty (2)", got, ptrCalls)
	}
}

func TestDiscoveryPortsForAndEffectiveScanRate(t *testing.T) {
	pack := rules.Default()
	small := discoveryPortsFor(pack, 254)
	large := discoveryPortsFor(pack, 2048)
	if len(small) != 18 {
		t.Fatalf("small subnet discovery ports = %d (%v), want 18", len(small), small)
	}
	if len(large) != 6 {
		t.Fatalf("large subnet discovery ports = %d (%v), want 6", len(large), large)
	}

	origCT := conntrackSafeRateFn
	t.Cleanup(func() { conntrackSafeRateFn = origCT })

	conntrackSafeRateFn = func() (int, int, int, bool) { return 1310, 262144, 120, true }
	var buf bytes.Buffer
	l := log.New(&buf, "", 0)

	// Within headroom: unchanged, no warning.
	if got := effectiveScanRate(1000, 65534, 6, l, 1); got != 1000 || buf.Len() != 0 {
		t.Fatalf("within headroom: got %d (log=%q), want 1000 (empty)", got, buf.String())
	}
	// Small scan above headroom (estProbes <= safePPS*10): not clamped.
	if got := effectiveScanRate(5000, 1, 200, l, 2); got != 5000 || buf.Len() != 0 {
		t.Fatalf("small scan: got %d (log=%q), want 5000 (empty)", got, buf.String())
	}
	// Large subnet above headroom: clamped + logged.
	if got := effectiveScanRate(3000, 65534, 6, l, 3); got != 1310 || !strings.Contains(buf.String(), "clamping rate from 3000 to 1310 pps") {
		t.Fatalf("large subnet clamp: got %d (log=%q), want 1310 with warning", got, buf.String())
	}
	// Single-host all-ports scan above headroom: clamped + logged.
	buf.Reset()
	if got := effectiveScanRate(3000, 1, 65535, l, 4); got != 1310 || !strings.Contains(buf.String(), "clamping rate from 3000 to 1310 pps") {
		t.Fatalf("all-ports clamp: got %d (log=%q), want 1310 with warning", got, buf.String())
	}
	// Conntrack unavailable: untouched.
	buf.Reset()
	conntrackSafeRateFn = func() (int, int, int, bool) { return 0, 0, 0, false }
	if got := effectiveScanRate(3000, 65534, 6, l, 5); got != 3000 || buf.Len() != 0 {
		t.Fatalf("unavailable conntrack: got %d (log=%q), want 3000 (empty)", got, buf.String())
	}
}

func TestRunLoggingInfoAndDebug(t *testing.T) {
	runOnce := func(verbose bool) string {
		origVerbose := Verbose
		origSweep := discoverySweepFn
		origScan := scanHostFn
		t.Cleanup(func() {
			Verbose = origVerbose
			discoverySweepFn = origSweep
			scanHostFn = origScan
		})
		Verbose = verbose

		ip := netip.MustParseAddr("192.0.2.42")
		discoverySweepFn = func(_ context.Context, _ []netip.Addr, _ discovery.Options) map[netip.Addr]*discovery.Alive {
			return map[netip.Addr]*discovery.Alive{
				ip: {Reason: "icmp", RTT: 2 * time.Millisecond},
			}
		}
		scanHostFn = func(_ context.Context, hj hostJob, _ []int, _ job.Policy, _ *netutil.Dialer, _ fingerprint.Options, _ *atomic.Int64, _ *log.Logger) report.Host {
			return report.Host{
				IP:         hj.addr.String(),
				Reason:     hj.alive.Reason,
				Hostname:   "app1.local",
				OS:         "Linux",
				DeviceType: "server",
				Services:   []report.Service{{Port: 22, Protocol: "tcp", Name: "ssh"}},
				Findings:   []report.Finding{},
			}
		}

		j := testJob("none")
		j.Policy.PortScope = job.ScopeNone
		j.Targets = []string{ip.String()}
		j.Policy.PingICMP = true
		j.Policy.PingTCP = true
		j.Policy.AssumeUp = false

		var logBuf bytes.Buffer
		fin := RunWithRules(context.Background(), j, rules.Default(), &fakePoster{}, log.New(&logBuf, "", 0))
		if fin.Status != report.StatusCompleted {
			t.Fatalf("status = %q (err=%q), want completed", fin.Status, fin.Error)
		}
		return logBuf.String()
	}

	infoLogs := runOnce(false)
	if !strings.Contains(infoLogs, "config rate=") || !strings.Contains(infoLogs, "chunk 1/1 (1/1 targets): 1 alive (icmp=1 tcp=0 assumed=0)") {
		t.Fatalf("expected startup config and chunk summary in info logs, got:\n%s", infoLogs)
	}
	if strings.Contains(infoLogs, "[debug]") {
		t.Fatalf("unexpected [debug] lines in info mode:\n%s", infoLogs)
	}

	debugLogs := runOnce(true)
	if !strings.Contains(debugLogs, "[debug] host 192.0.2.42 up (icmp, rtt=2ms) hostname=\"app1.local\" os=\"Linux\" role=\"server\" services=1 findings=0") {
		t.Fatalf("expected per-host [debug] line in debug mode, got:\n%s", debugLogs)
	}
}

func TestRunTopologyEvent(t *testing.T) {
	oldCollect, oldMACs := collectTopologyFn, neighbourMACsFn
	t.Cleanup(func() { collectTopologyFn, neighbourMACsFn = oldCollect, oldMACs })
	neighbourMACsFn = func() map[netip.Addr]string { return map[netip.Addr]string{} }
	var gotHosts []topology.Host
	var gotRate int
	collectTopologyFn = func(_ context.Context, hosts []topology.Host, _ map[netip.Addr]string, o topology.Options) report.Topology {
		gotHosts, gotRate = hosts, o.Rate
		return report.Topology{TraceMethod: topology.MethodNone, Subnets: []report.Subnet{{Prefix: "127.0.0.0/8", Hosts: []string{"127.0.0.1"}}}}
	}
	port := listen(t, "SSH-2.0-OpenSSH_9.6\r\n")

	// off: no topology phase
	f := &fakePoster{}
	Run(context.Background(), testJob(strconv.Itoa(port)), f, log.New(io.Discard, "", 0))
	for _, e := range f.events {
		if e == "topology" {
			t.Fatalf("topology sent without the policy: %v", f.events)
		}
	}
	if gotHosts != nil {
		t.Fatal("collect called without the policy")
	}

	// on: after the hosts, before finish
	var topo report.Topology
	f = &fakePoster{}
	events := []string{}
	var mu sync.Mutex
	f.onPost = func(ctx context.Context, event string, body any) (*report.Reply, error) {
		mu.Lock()
		events = append(events, event)
		if b, ok := body.(report.Topology); ok {
			topo = b
		}
		mu.Unlock()
		return &report.Reply{}, nil
	}
	j := testJob(strconv.Itoa(port))
	j.Policy.Topology = true
	j.Policy.Rate = 5000
	fin := Run(context.Background(), j, f, log.New(io.Discard, "", 0))
	if fin.Status != report.StatusCompleted {
		t.Fatalf("finish %+v", fin)
	}
	if len(gotHosts) != 1 || gotHosts[0].Addr != netip.MustParseAddr("127.0.0.1") || gotRate != topology.DefaultRate {
		t.Fatalf("collect: hosts=%+v rate=%d", gotHosts, gotRate)
	}
	iTopo, iHosts, iFinish := -1, -1, -1
	for i, e := range events {
		switch e {
		case "topology":
			iTopo = i
		case "hosts":
			iHosts = i
		case "finish":
			iFinish = i
		}
	}
	if iTopo < 0 || iHosts > iTopo || iFinish < iTopo || len(topo.Subnets) != 1 {
		t.Fatalf("events %v topology %+v", events, topo)
	}
}

func TestRunTopologyEventFailureDoesNotFailRun(t *testing.T) {
	oldCollect, oldMACs := collectTopologyFn, neighbourMACsFn
	t.Cleanup(func() { collectTopologyFn, neighbourMACsFn = oldCollect, oldMACs })
	neighbourMACsFn = func() map[netip.Addr]string { return nil }
	collectTopologyFn = func(context.Context, []topology.Host, map[netip.Addr]string, topology.Options) report.Topology {
		return report.Topology{TraceMethod: topology.MethodNone}
	}
	port := listen(t, "SSH-2.0-OpenSSH_9.6\r\n")
	f := &fakePoster{}
	f.onPost = func(ctx context.Context, event string, body any) (*report.Reply, error) {
		if event == "topology" {
			return nil, errors.New("topology: webui answered 404")
		}
		return &report.Reply{}, nil
	}
	j := testJob(strconv.Itoa(port))
	j.Policy.Topology = true
	if fin := Run(context.Background(), j, f, log.New(io.Discard, "", 0)); fin.Status != report.StatusCompleted {
		t.Fatalf("an older webui without the event must not fail the run: %+v", fin)
	}
}
