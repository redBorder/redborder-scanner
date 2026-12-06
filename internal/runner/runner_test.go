package runner

import (
	"context"
	"io"
	"log"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"net/netip"
	"redborder-scanner/internal/job"
	"redborder-scanner/internal/netutil"
	"redborder-scanner/internal/report"
)

type fakePoster struct {
	mu       sync.Mutex
	events   []string
	hosts    []report.Host
	finish   report.Finish
	cancelAt string
}

func (f *fakePoster) Post(_ context.Context, event string, body any) (*report.Reply, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, event)
	switch b := body.(type) {
	case report.HostsBatch:
		f.hosts = append(f.hosts, b.Hosts...)
	case report.Finish:
		f.finish = b
	}
	return &report.Reply{Cancel: f.cancelAt == event}, nil
}

func listen(t *testing.T, banner string) int {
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
