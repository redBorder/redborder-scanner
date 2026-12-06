// rb-scanner is the redBorder network and vulnerability scan engine.
//
//	rb-scanner start              read a job (JSON) on stdin, run it in the background, print {"started":true,...}
//	rb-scanner run -job FILE|-    run a job in the foreground
//	rb-scanner cancel -run-id N   stop a background run
//	rb-scanner status             list the runs in progress
//	rb-scanner checks             print the check catalog (JSON)
//	rb-scanner version
//
// "start" and "cancel" are what redborder-webui calls, locally on a manager
// or through redborder-satellite on a client proxy.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"redborder-scanner/internal/checks"
	"redborder-scanner/internal/job"
	"redborder-scanner/internal/report"
	"redborder-scanner/internal/runner"
	"redborder-scanner/internal/version"
)

var (
	stateDir = envOr("RB_SCANNER_STATE_DIR", "/var/lib/rb-scanner")
	logDir   = envOr("RB_SCANNER_LOG_DIR", "/var/log/rb-scanner")
)

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "start":
		err = cmdStart(os.Args[2:])
	case "run":
		err = cmdRun(os.Args[2:])
	case "cancel":
		err = cmdCancel(os.Args[2:])
	case "status":
		err = cmdStatus()
	case "checks":
		err = json.NewEncoder(os.Stdout).Encode(checks.List())
	case "version", "-v", "--version":
		fmt.Println(version.Version)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		printJSON(map[string]any{"ok": false, "error": err.Error()})
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: rb-scanner start|run -job FILE|cancel -run-id N|status|checks|version")
}

func printJSON(v any) { _ = json.NewEncoder(os.Stdout).Encode(v) }

func runDir(id int64) string { return filepath.Join(stateDir, "runs", strconv.FormatInt(id, 10)) }

// cmdStart validates the job, stores it (0600: it holds the run token) and
// re-executes itself detached with "run".
func cmdStart(_ []string) error {
	data, err := io.ReadAll(io.LimitReader(os.Stdin, 4<<20))
	if err != nil {
		return err
	}
	j, err := job.Parse(bytes.NewReader(data))
	if err != nil {
		return err
	}
	dir := runDir(j.RunID)
	if pid := readPid(dir); pid > 0 && alive(pid) {
		printJSON(map[string]any{"ok": true, "started": false, "already_running": true, "pid": pid, "run_id": j.RunID})
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(logDir, 0o750); err != nil {
		return err
	}
	jobPath := filepath.Join(dir, "job.json")
	if err := os.WriteFile(jobPath, data, 0o600); err != nil {
		return err
	}
	logPath := filepath.Join(logDir, fmt.Sprintf("run-%d.log", j.RunID))
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	defer logFile.Close()
	self, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(self, "run", "-job", jobPath, "-pidfile", filepath.Join(dir, "pid"))
	cmd.Stdout, cmd.Stderr = logFile, logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	printJSON(map[string]any{"ok": true, "started": true, "pid": pid, "run_id": j.RunID, "engine_version": version.Version, "log": logPath})
	return nil
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	jobPath := fs.String("job", "-", "job file, - for stdin")
	pidfile := fs.String("pidfile", "", "write the pid here while running")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var in io.Reader = os.Stdin
	if *jobPath != "-" {
		f, err := os.Open(*jobPath)
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	j, err := job.Parse(in)
	if err != nil {
		return err
	}
	if *jobPath != "-" {
		// started by "start": remove its run directory once the job file and
		// the pidfile are gone (deferred first, so it runs last)
		if dir := filepath.Dir(*jobPath); filepath.Dir(dir) == filepath.Join(stateDir, "runs") {
			defer os.Remove(dir)
		}
	}
	if *pidfile != "" {
		if err := os.WriteFile(*pidfile, []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
			return err
		}
		defer os.Remove(*pidfile)
	}
	logger := log.New(os.Stderr, fmt.Sprintf("rb-scanner[run %d] ", j.RunID), log.LstdFlags)
	logger.Printf("starting %s (engine %s)", runner.Describe(j), version.Version)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	client := report.NewClient(j.CallbackURL, j.Token, j.InsecureTLS)
	f := runner.Run(ctx, j, client, logger)
	logger.Printf("finished: status=%s hosts_up=%d/%d in %ds %s", f.Status, f.HostsUp, f.HostsTotal, f.DurationS, f.Error)
	if *jobPath != "-" {
		// the job holds the token: do not leave it behind
		_ = os.Remove(*jobPath)
	}
	if f.Status == report.StatusFailed {
		return errors.New(f.Error)
	}
	return nil
}

func cmdCancel(args []string) error {
	fs := flag.NewFlagSet("cancel", flag.ContinueOnError)
	id := fs.Int64("run-id", 0, "run to stop")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *id <= 0 {
		return errors.New("-run-id is required")
	}
	dir := runDir(*id)
	pid := readPid(dir)
	if pid <= 0 || !alive(pid) {
		printJSON(map[string]any{"ok": true, "canceled": false, "running": false, "run_id": *id})
		return nil
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		return err
	}
	// give it time to report "canceled" itself, then force
	for i := 0; i < 50 && alive(pid); i++ {
		time.Sleep(200 * time.Millisecond)
	}
	if alive(pid) {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	printJSON(map[string]any{"ok": true, "canceled": true, "run_id": *id})
	return nil
}

func cmdStatus() error {
	entries, _ := os.ReadDir(filepath.Join(stateDir, "runs"))
	var runs []map[string]any
	for _, e := range entries {
		id, err := strconv.ParseInt(e.Name(), 10, 64)
		if err != nil {
			continue
		}
		pid := readPid(runDir(id))
		if pid > 0 && alive(pid) {
			runs = append(runs, map[string]any{"run_id": id, "pid": pid})
		}
	}
	printJSON(map[string]any{"ok": true, "engine_version": version.Version, "running": runs})
	return nil
}

func readPid(dir string) int {
	b, err := os.ReadFile(filepath.Join(dir, "pid"))
	if err != nil {
		return 0
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return pid
}

func alive(pid int) bool {
	if syscall.Kill(pid, 0) != nil {
		return false
	}
	// zombie or reused pid: make sure it is us
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	return err == nil && strings.Contains(string(cmdline), "rb-scanner")
}
