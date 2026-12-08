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
	"redborder-scanner/internal/report"
	"redborder-scanner/internal/rules"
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
				n, _ := conn.Read(buf)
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
