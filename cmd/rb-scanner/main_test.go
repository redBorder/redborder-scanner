package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"redborder-scanner/internal/checks"
	"redborder-scanner/internal/rules"
)

func setupTestEnv(t *testing.T) (string, string, string) {
	t.Helper()
	base := t.TempDir()
	sDir := filepath.Join(base, "state")
	lDir := filepath.Join(base, "log")
	rDir := filepath.Join(base, "rules.d")
	copyBaseRules(t, rDir)

	origState, origLog, origRules := stateDir, logDir, rulesDir
	origSelf := selfExecutable
	stateDir, logDir, rulesDir = sDir, lDir, rDir
	t.Setenv("RB_SCANNER_NO_SYSTEMD", "1")

	t.Cleanup(func() {
		stateDir, logDir, rulesDir = origState, origLog, origRules
		selfExecutable = origSelf
		signal.Reset(syscall.SIGTERM, syscall.SIGINT)
	})
	return sDir, lDir, rDir
}

func copyBaseRules(t *testing.T, dst string) {
	t.Helper()
	if err := os.MkdirAll(dst, 0o755); err != nil {
		t.Fatal(err)
	}
	src := rules.DefaultDir()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatalf("read base rules dir %s: %v", src, err)
	}
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".yaml" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	defer func() { os.Stdout = origStdout }()

	var buf bytes.Buffer
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(&buf, r)
		close(done)
	}()

	runErr := fn()
	_ = w.Close()
	<-done
	_ = r.Close()
	return buf.String(), runErr
}

func withStdin(t *testing.T, input string, fn func() error) error {
	t.Helper()
	origStdin := os.Stdin
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	if _, err := io.WriteString(w, input); err != nil {
		t.Fatalf("write stdin: %v", err)
	}
	_ = w.Close()
	os.Stdin = r
	defer func() {
		os.Stdin = origStdin
		_ = r.Close()
	}()
	return fn()
}

func sampleJobJSON(runID int64, callbackURL string) string {
	return `{
		"version": 1,
		"run_id": ` + strconv.FormatInt(runID, 10) + `,
		"token": "0123456789abcdef0123456789abcdef",
		"callback_url": "` + callbackURL + `",
		"targets": ["127.0.0.1"],
		"policy": {"port_scope": "none"}
	}`
}

func TestCmdValidateRules_Default(t *testing.T) {
	_, _, rDir := setupTestEnv(t)

	out, err := captureStdout(t, func() error {
		return cmdValidateRules(nil)
	})
	if err != nil {
		t.Fatalf("cmdValidateRules returned error: %v", err)
	}
	var resp struct {
		OK       bool   `json:"ok"`
		Checks   int    `json:"checks"`
		Probes   int    `json:"probes"`
		RulesDir string `json:"rules_dir"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("invalid JSON output %q: %v", out, err)
	}
	if !resp.OK || resp.Checks == 0 || resp.Probes == 0 || resp.RulesDir != rDir {
		t.Fatalf("unexpected validate-rules response: %+v", resp)
	}
}

func TestCmdValidateRules_InvalidYAML(t *testing.T) {
	_, _, rDir := setupTestEnv(t)
	if err := os.MkdirAll(rDir, 0o755); err != nil {
		t.Fatal(err)
	}
	badFile := filepath.Join(rDir, "99-bad.yaml")
	if err := os.WriteFile(badFile, []byte("unknown_top_level: [1, 2]\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	err := cmdValidateRules([]string{"-rules-dir", rDir})
	if err == nil {
		t.Fatal("expected error for invalid YAML, got nil")
	}
}

func TestCmdValidateRules_MissingDirFails(t *testing.T) {
	setupTestEnv(t)
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if err := cmdValidateRules([]string{"-rules-dir", missing}); err == nil {
		t.Fatal("expected error when rules dir does not exist (no embedded fallback)")
	}
}

func TestCmdChecks_DefaultAndCustomOverride(t *testing.T) {
	_, _, rDir := setupTestEnv(t)

	out, err := captureStdout(t, func() error {
		return cmdChecks(nil)
	})
	if err != nil {
		t.Fatalf("cmdChecks default failed: %v", err)
	}
	var list []checks.Check
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		t.Fatalf("invalid checks JSON: %v", err)
	}
	if len(list) == 0 {
		t.Fatal("expected non-empty default checks list")
	}

	if err := os.MkdirAll(rDir, 0o755); err != nil {
		t.Fatal(err)
	}
	customYAML := `checks:
  - id: RBS-9999
    title: Custom test check
    family: Web servers
    severity: high
    cvss: 7.5
    description: Custom check loaded from rules.d
    solution: Fix it
`
	if err := os.WriteFile(filepath.Join(rDir, "custom.yaml"), []byte(customYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	out2, err := captureStdout(t, func() error {
		return cmdChecks([]string{"-rules-dir", rDir})
	})
	if err != nil {
		t.Fatalf("cmdChecks with custom rules failed: %v", err)
	}
	var list2 []checks.Check
	if err := json.Unmarshal([]byte(out2), &list2); err != nil {
		t.Fatalf("invalid custom checks JSON: %v", err)
	}
	found := false
	for _, c := range list2 {
		if c.ID == "RBS-9999" && c.Title == "Custom test check" && c.Severity == 3 {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected custom check RBS-9999 in cmdChecks output, got %d checks", len(list2))
	}
}

func TestCmdStatus_EmptyReturnsEmptyArray(t *testing.T) {
	setupTestEnv(t)

	out, err := captureStdout(t, func() error {
		return cmdStatus()
	})
	if err != nil {
		t.Fatalf("cmdStatus failed: %v", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		t.Fatalf("invalid JSON %q: %v", out, err)
	}
	if got := strings.TrimSpace(string(raw["running"])); got != "[]" {
		t.Fatalf("expected running to be [], got %s (full output: %s)", got, out)
	}
}

func TestIsZombieStat(t *testing.T) {
	tests := []struct {
		name string
		stat string
		want bool
	}{
		{"zombie", "1234 (rb-scanner) Z 1 1234 1234 0 -1", true},
		{"dead", "1234 (rb-scanner) X 1 1234 1234 0 -1", true},
		{"sleeping", "1234 (rb-scanner) S 1 1234 1234 0 -1", false},
		{"running", "1234 (rb-scanner) R 1 1234 1234 0 -1", false},
		{"comm with parens zombie", "1234 (weird ) name)) Z 1 1234", true},
		{"comm with parens sleeping", "1234 (weird ) name)) S 1 1234", false},
		{"malformed", "1234 no-parens", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isZombieStat(tc.stat); got != tc.want {
				t.Fatalf("isZombieStat(%q) = %v, want %v", tc.stat, got, tc.want)
			}
		})
	}
}

func TestIsScannerCmdline(t *testing.T) {
	tests := []struct {
		name    string
		cmdline []byte
		want    bool
	}{
		{"relative binary run", []byte("rb-scanner\x00run\x00-job\x00/var/lib/rb-scanner/runs/1/job.json\x00"), true},
		{"absolute binary run", []byte("/usr/lib/redborder/bin/rb-scanner\x00run\x00-job\x00/tmp/j.json\x00"), true},
		{"vim editing rb-scanner", []byte("vim\x00rb-scanner\x00"), false},
		{"tail log file", []byte("tail\x00-f\x00/var/log/rb-scanner/run-1.log\x00"), false},
		{"different subcommand", []byte("rb-scanner\x00status\x00"), false},
		{"binary only", []byte("rb-scanner\x00"), false},
		{"empty", []byte(""), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isScannerCmdline(tc.cmdline); got != tc.want {
				t.Fatalf("isScannerCmdline(%q) = %v, want %v", tc.cmdline, got, tc.want)
			}
		})
	}
}

func TestProcessAlive(t *testing.T) {
	procRoot := t.TempDir()
	pid := os.Getpid()
	pidDir := filepath.Join(procRoot, strconv.Itoa(pid))
	if err := os.MkdirAll(pidDir, 0o755); err != nil {
		t.Fatal(err)
	}

	writeProc := func(stat, cmdline string) {
		if err := os.WriteFile(filepath.Join(pidDir, "stat"), []byte(stat), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pidDir, "cmdline"), []byte(cmdline), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	writeProc("1 (rb-scanner) S 1", "/usr/lib/redborder/bin/rb-scanner\x00run\x00-job\x00/tmp/j.json\x00")
	if !processAlive(pid, procRoot) {
		t.Fatal("expected processAlive=true for sleeping rb-scanner run")
	}

	writeProc("1 (rb-scanner) Z 1", "/usr/lib/redborder/bin/rb-scanner\x00run\x00-job\x00/tmp/j.json\x00")
	if processAlive(pid, procRoot) {
		t.Fatal("expected processAlive=false for zombie process")
	}

	writeProc("1 (tail) S 1", "tail\x00-f\x00/var/log/rb-scanner/run-1.log\x00")
	if processAlive(pid, procRoot) {
		t.Fatal("expected processAlive=false for non-scanner process")
	}

	if processAlive(0, procRoot) {
		t.Fatal("expected processAlive=false for pid 0")
	}
}

func TestUseSystemd_DisabledOnRulesDirOverride(t *testing.T) {
	origState, origLog, origRules := stateDir, logDir, rulesDir
	t.Cleanup(func() {
		stateDir, logDir, rulesDir = origState, origLog, origRules
	})
	t.Setenv("RB_SCANNER_NO_SYSTEMD", "")
	stateDir = defaultStateDir
	logDir = defaultLogDir
	rulesDir = t.TempDir()
	if useSystemd() {
		t.Fatal("expected useSystemd() == false when rulesDir is overridden")
	}
}

func TestCmdStart_RejectsInvalidRulesBeforeCreatingRunDir(t *testing.T) {
	_, _, rDir := setupTestEnv(t)
	if err := os.MkdirAll(rDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rDir, "broken.yaml"), []byte("bad_key: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	err := withStdin(t, sampleJobJSON(55, "http://127.0.0.1:1/cb"), func() error {
		return cmdStart(nil)
	})
	if err == nil {
		t.Fatal("expected cmdStart to fail with invalid rules")
	}
	if _, statErr := os.Stat(runDir(55)); !os.IsNotExist(statErr) {
		t.Fatalf("run dir should not have been created on rules validation failure: %v", statErr)
	}
}

func TestCmdStart_CleansUpJobOnStartupFailure(t *testing.T) {
	sDir, _, _ := setupTestEnv(t)
	selfExecutable = func() (string, error) {
		return filepath.Join(sDir, "does-not-exist-binary"), nil
	}

	err := withStdin(t, sampleJobJSON(56, "http://127.0.0.1:1/cb"), func() error {
		return cmdStart(nil)
	})
	if err == nil {
		t.Fatal("expected cmdStart to fail when child cannot start")
	}
	if _, statErr := os.Stat(runDir(56)); !os.IsNotExist(statErr) {
		t.Fatalf("run dir (and job.json) must be removed on startup failure, got err=%v", statErr)
	}
	lockPath := filepath.Join(sDir, "runs", ".56.lock")
	if _, statErr := os.Stat(lockPath); !os.IsNotExist(statErr) {
		t.Fatalf("lockfile must be removed after cmdStart returns, got err=%v", statErr)
	}
}

func TestSweepRuns_PrunesStaleRunsAndLogs(t *testing.T) {
	_, lDir, _ := setupTestEnv(t)

	for _, id := range []int64{10, 11, 12} {
		if err := os.MkdirAll(runDir(id), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	staleRunTime := time.Now().Add(-20 * time.Minute)
	if err := os.Chtimes(runDir(10), staleRunTime, staleRunTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(runDir(12), staleRunTime, staleRunTime); err != nil {
		t.Fatal(err)
	}

	if err := os.MkdirAll(lDir, 0o750); err != nil {
		t.Fatal(err)
	}
	staleLog := filepath.Join(lDir, "run-10.log")
	freshLog := filepath.Join(lDir, "run-11.log")
	exceptLog := filepath.Join(lDir, "run-12.log")
	otherLog := filepath.Join(lDir, "other.log")
	for _, p := range []string{staleLog, freshLog, exceptLog, otherLog} {
		if err := os.WriteFile(p, []byte("log\n"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	oldLogTime := time.Now().Add(-31 * 24 * time.Hour)
	for _, p := range []string{staleLog, exceptLog, otherLog} {
		if err := os.Chtimes(p, oldLogTime, oldLogTime); err != nil {
			t.Fatal(err)
		}
	}

	sweepRuns(12)

	if _, err := os.Stat(runDir(10)); !os.IsNotExist(err) {
		t.Fatalf("expected stale run dir 10 to be removed, err=%v", err)
	}
	if _, err := os.Stat(runDir(11)); err != nil {
		t.Fatalf("expected fresh run dir 11 to be kept, err=%v", err)
	}
	if _, err := os.Stat(runDir(12)); err != nil {
		t.Fatalf("expected excepted run dir 12 to be kept, err=%v", err)
	}
	if _, err := os.Stat(staleLog); !os.IsNotExist(err) {
		t.Fatalf("expected stale log run-10.log to be removed, err=%v", err)
	}
	if _, err := os.Stat(freshLog); err != nil {
		t.Fatalf("expected fresh log run-11.log to be kept, err=%v", err)
	}
	if _, err := os.Stat(exceptLog); err != nil {
		t.Fatalf("expected excepted log run-12.log to be kept, err=%v", err)
	}
	if _, err := os.Stat(otherLog); err != nil {
		t.Fatalf("expected unrelated file other.log to be kept, err=%v", err)
	}
}

func TestCmdRun_CleansUpJobPidAndRunDir(t *testing.T) {
	_, _, rDir := setupTestEnv(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/started") {
			_, _ = w.Write([]byte(`{"cancel":true}`))
			return
		}
		_, _ = w.Write([]byte(`{"cancel":false}`))
	}))
	defer srv.Close()

	dir := runDir(77)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	jobPath := filepath.Join(dir, "job.json")
	pidPath := filepath.Join(dir, "pid")
	if err := os.WriteFile(jobPath, []byte(sampleJobJSON(77, srv.URL)), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := cmdRun([]string{"-job", jobPath, "-pidfile", pidPath, "-rules-dir", rDir}); err != nil {
		t.Fatalf("cmdRun returned error: %v", err)
	}

	for _, p := range []string{jobPath, pidPath, dir} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be removed after cmdRun, err=%v", p, err)
		}
	}
}

func TestCmdRun_CleansUpJobWhenPidfileWriteFails(t *testing.T) {
	_, _, rDir := setupTestEnv(t)

	dir := runDir(78)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	jobPath := filepath.Join(dir, "job.json")
	if err := os.WriteFile(jobPath, []byte(sampleJobJSON(78, "http://127.0.0.1:1/cb")), 0o600); err != nil {
		t.Fatal(err)
	}
	badPidPath := filepath.Join(dir, "missing-subdir", "pid")

	err := cmdRun([]string{"-job", jobPath, "-pidfile", badPidPath, "-rules-dir", rDir})
	if err == nil {
		t.Fatal("expected cmdRun to fail when pidfile cannot be written")
	}
	if _, statErr := os.Stat(jobPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected job.json to be removed even when pidfile write fails, err=%v", statErr)
	}
	if _, statErr := os.Stat(dir); !os.IsNotExist(statErr) {
		t.Fatalf("expected run dir to be removed even when pidfile write fails, err=%v", statErr)
	}
}

func TestCmdStart_DetachedWritesPidBeforeReturning(t *testing.T) {
	setupTestEnv(t)

	// Fake child binary that sleeps without writing any pidfile itself.
	script := filepath.Join(t.TempDir(), "fake-scanner.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexec sleep 30\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	selfExecutable = func() (string, error) { return script, nil }

	var out string
	err := withStdin(t, sampleJobJSON(57, "http://127.0.0.1:1/cb"), func() error {
		var runErr error
		out, runErr = captureStdout(t, func() error {
			return cmdStart(nil)
		})
		return runErr
	})
	if err != nil {
		t.Fatalf("cmdStart returned error: %v", err)
	}

	var resp struct {
		OK      bool `json:"ok"`
		Started bool `json:"started"`
		PID     int  `json:"pid"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("invalid JSON %q: %v", out, err)
	}
	if !resp.OK || !resp.Started || resp.PID <= 0 {
		t.Fatalf("unexpected cmdStart response: %+v", resp)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(resp.PID, syscall.SIGKILL)
		var ws syscall.WaitStatus
		_, _ = syscall.Wait4(resp.PID, &ws, 0, nil)
	})

	pidPath := filepath.Join(runDir(57), "pid")
	if got := readPid(runDir(57)); got != resp.PID {
		t.Fatalf("pidfile %s = %d immediately after cmdStart returned, want %d", pidPath, got, resp.PID)
	}
	fi, err := os.Stat(pidPath)
	if err != nil {
		t.Fatalf("stat pidfile: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("pidfile mode = %o, want 600", fi.Mode().Perm())
	}
}

func TestCmdStart_KillsChildWhenPidfileWriteFails(t *testing.T) {
	setupTestEnv(t)

	// Pre-create runs/58/pid as a directory so os.WriteFile(pidPath, ...) fails.
	pidPath := filepath.Join(runDir(58), "pid")
	if err := os.MkdirAll(pidPath, 0o700); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(t.TempDir(), "fake-scanner.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexec sleep 30\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	selfExecutable = func() (string, error) { return script, nil }

	err := withStdin(t, sampleJobJSON(58, "http://127.0.0.1:1/cb"), func() error {
		return cmdStart(nil)
	})
	if err == nil {
		t.Fatal("expected cmdStart to fail when pidfile cannot be written")
	}
	if _, statErr := os.Stat(runDir(58)); !os.IsNotExist(statErr) {
		t.Fatalf("run dir should be cleaned up when pidfile write fails, err=%v", statErr)
	}
}

func TestBinaryVersionWithoutRulesDir(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "rb-scanner")
	build := exec.Command("go", "build", "-mod=vendor", "-trimpath", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, out)
	}
	cmd := exec.Command(bin, "version")
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "RB_SCANNER_RULES_DIR="+filepath.Join(t.TempDir(), "does-not-exist"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("rb-scanner version panicked or failed without rules dir: %v\n%s", err, out)
	}
	if strings.TrimSpace(string(out)) == "" {
		t.Fatalf("expected non-empty version output")
	}
}

func TestParseLogLevel(t *testing.T) {
	for _, tc := range []struct {
		in      string
		want    bool
		wantErr bool
	}{
		{"", false, false},
		{"info", false, false},
		{"INFO", false, false},
		{"debug", true, false},
		{" DEBUG ", true, false},
		{"trace", false, true},
	} {
		got, err := parseLogLevel(tc.in)
		if (err != nil) != tc.wantErr {
			t.Fatalf("parseLogLevel(%q) err=%v, wantErr=%v", tc.in, err, tc.wantErr)
		}
		if err == nil && got != tc.want {
			t.Fatalf("parseLogLevel(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestCmdDebugAndResolveLogLevel(t *testing.T) {
	origState := stateDir
	stateDir = t.TempDir()
	t.Cleanup(func() { stateDir = origState })

	// Default: off.
	if v, err := resolveLogLevel("info", false, "", debugFlagPath()); err != nil || v {
		t.Fatalf("default resolveLogLevel = (%v, %v), want (false, nil)", v, err)
	}

	// Toggle on creates marker file and enables debug.
	if err := cmdDebug([]string{"on"}); err != nil {
		t.Fatalf("cmdDebug(on): %v", err)
	}
	if _, err := os.Stat(debugFlagPath()); err != nil {
		t.Fatalf("expected debug marker file: %v", err)
	}
	if v, err := resolveLogLevel("info", false, "", debugFlagPath()); err != nil || !v {
		t.Fatalf("with marker file resolveLogLevel = (%v, %v), want (true, nil)", v, err)
	}

	// Env var overrides marker file; explicit flag overrides env var.
	if v, err := resolveLogLevel("info", false, "info", debugFlagPath()); err != nil || v {
		t.Fatalf("env=info should override marker: got (%v, %v)", v, err)
	}
	if v, err := resolveLogLevel("debug", true, "info", debugFlagPath()); err != nil || !v {
		t.Fatalf("flag=debug should override env=info: got (%v, %v)", v, err)
	}
	if v, err := resolveLogLevel("info", true, "debug", debugFlagPath()); err != nil || v {
		t.Fatalf("flag=info should override env=debug: got (%v, %v)", v, err)
	}

	// Status and idempotent off.
	if err := cmdDebug([]string{"status"}); err != nil {
		t.Fatalf("cmdDebug(status): %v", err)
	}
	if err := cmdDebug([]string{"off"}); err != nil {
		t.Fatalf("cmdDebug(off): %v", err)
	}
	if err := cmdDebug([]string{"off"}); err != nil {
		t.Fatalf("second cmdDebug(off) should be idempotent: %v", err)
	}
	if v, err := resolveLogLevel("info", false, "", debugFlagPath()); err != nil || v {
		t.Fatalf("after off resolveLogLevel = (%v, %v), want (false, nil)", v, err)
	}

	// Invalid action or too many args rejected.
	if err := cmdDebug([]string{"invalid"}); err == nil {
		t.Fatal("expected error for invalid debug action")
	}
	if err := cmdDebug([]string{"on", "extra"}); err == nil {
		t.Fatal("expected error for extra args")
	}
}

func TestStartFailure(t *testing.T) {
	dir := t.TempDir()
	pidPath := filepath.Join(dir, "pid")
	logPath := filepath.Join(dir, "run-1.log")

	// lines of an earlier start of the same run are not this start
	old := `{"error":"an older error","ok":false}` + "\n"
	if err := os.WriteFile(logPath, []byte(old), 0o640); err != nil {
		t.Fatal(err)
	}
	offset := int64(len(old))

	// nothing new: started as far as we know, once the watch ends
	if msg := startFailure(pidPath, logPath, offset, 200*time.Millisecond); msg != "" {
		t.Fatalf("no news: got %q, want no error", msg)
	}

	// the run died before reading its job
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("rb-scanner: some text\n" + `{"error":"open /var/lib/rb-scanner/runs/1/job.json: permission denied","ok":false}` + "\n")
	_ = f.Close()
	if msg := startFailure(pidPath, logPath, offset, 2*time.Second); !strings.Contains(msg, "permission denied") {
		t.Fatalf("dead run: got %q, want the permission error", msg)
	}

	// the run read its job (pidfile): started, whatever the log says
	if err := os.WriteFile(pidPath, []byte("123"), 0o600); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if msg := startFailure(pidPath, logPath, offset, 2*time.Second); msg != "" {
		t.Fatalf("started run: got %q, want no error", msg)
	}
	if time.Since(start) > time.Second {
		t.Fatal("a started run should not wait for the whole watch")
	}
}

func TestRunErrorIgnoresSuccessAndText(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "run.log")
	content := "plain text\n" + `{"ok":true,"started":true}` + "\n" + `{"ok":false}` + "\n"
	if err := os.WriteFile(logPath, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
	if msg := runError(logPath, 0); msg != "" {
		t.Fatalf("got %q, want no error", msg)
	}
	if msg := runError(filepath.Join(t.TempDir(), "missing.log"), 0); msg != "" {
		t.Fatalf("missing log: got %q", msg)
	}
}
