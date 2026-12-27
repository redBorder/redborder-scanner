// rb-scanner is the redBorder network and vulnerability scan engine.
//
//	rb-scanner start              read a job (JSON) on stdin, run it in the background, print {"started":true,...}
//	rb-scanner run -job FILE|-    run a job in the foreground
//	rb-scanner cancel -run-id N   stop a background run
//	rb-scanner status             list the runs in progress
//	rb-scanner debug [on|off|status] toggle debug logging for subsequent runs
//	rb-scanner checks             print the check catalog (JSON)
//	rb-scanner validate-rules     validate YAML rule files in the rules directory
//	rb-scanner version
//
// "start" and "cancel" are what redborder-webui calls, locally on a manager
// or through redborder-satellite on a client proxy. "start" runs the job as
// its own systemd unit (rb-scanner-run@<id>.service) when it can, so that
// restarting the webui or the satellite (an update) does not kill the scans
// in progress: a detached child would still belong to their cgroup.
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
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"redborder-scanner/internal/checks"
	"redborder-scanner/internal/job"
	"redborder-scanner/internal/report"
	"redborder-scanner/internal/rules"
	"redborder-scanner/internal/runner"
	"redborder-scanner/internal/version"
)

const (
	defaultStateDir = "/var/lib/rb-scanner"
	defaultLogDir   = "/var/log/rb-scanner"
	defaultRulesDir = "/etc/rb-scanner/rules.d"
	logRetention    = 30 * 24 * time.Hour
	// template unit of the package: runs "run" on the job of /var/lib/rb-scanner/runs/%i
	unitTemplate = "/usr/lib/systemd/system/rb-scanner-run@.service"
)

var (
	stateDir       = envOr("RB_SCANNER_STATE_DIR", defaultStateDir)
	logDir         = envOr("RB_SCANNER_LOG_DIR", defaultLogDir)
	rulesDir       = envOr("RB_SCANNER_RULES_DIR", defaultRulesDir)
	logLevel       = envOr("RB_SCANNER_LOG_LEVEL", "info")
	selfExecutable = os.Executable
)

func parseLogLevel(level string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "", "info":
		return false, nil
	case "debug":
		return true, nil
	default:
		return false, fmt.Errorf("invalid log level %q (want info or debug)", level)
	}
}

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
	case "debug":
		err = cmdDebug(os.Args[2:])
	case "checks":
		err = cmdChecks(os.Args[2:])
	case "validate-rules":
		err = cmdValidateRules(os.Args[2:])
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
	fmt.Fprintln(os.Stderr, "usage: rb-scanner start|run -job FILE|cancel -run-id N|status|debug [on|off|status]|checks|validate-rules|version")
}

func debugFlagPath() string {
	return filepath.Join(stateDir, "debug")
}

func resolveLogLevel(flagVal string, flagSet bool, envVal, debugFile string) (bool, error) {
	if flagSet {
		return parseLogLevel(flagVal)
	}
	if strings.TrimSpace(envVal) != "" {
		return parseLogLevel(envVal)
	}
	if debugFile != "" {
		if _, err := os.Stat(debugFile); err == nil {
			return true, nil
		}
	}
	return false, nil
}

func cmdDebug(args []string) error {
	action := "status"
	if len(args) > 1 {
		return errors.New("usage: rb-scanner debug [on|off|status]")
	}
	if len(args) == 1 {
		action = strings.ToLower(strings.TrimSpace(args[0]))
	}
	path := debugFlagPath()
	switch action {
	case "on":
		if err := os.MkdirAll(stateDir, 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte("debug\n"), 0o644); err != nil {
			return err
		}
		printJSON(map[string]any{"ok": true, "debug": true, "file": path})
		return nil
	case "off":
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		printJSON(map[string]any{"ok": true, "debug": false, "file": path})
		return nil
	case "status":
		_, err := os.Stat(path)
		printJSON(map[string]any{"ok": true, "debug": err == nil, "file": path})
		return nil
	default:
		return fmt.Errorf("unknown debug action %q (want on, off, or status)", action)
	}
}

func cmdChecks(args []string) error {
	fs := flag.NewFlagSet("checks", flag.ContinueOnError)
	dir := fs.String("rules-dir", rulesDir, "rules directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pack, err := rules.Load(*dir)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(checks.ListFrom(pack))
}

func cmdValidateRules(args []string) error {
	fs := flag.NewFlagSet("validate-rules", flag.ContinueOnError)
	dir := fs.String("rules-dir", rulesDir, "rules directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pack, err := rules.Load(*dir)
	if err != nil {
		return err
	}
	printJSON(map[string]any{
		"ok":        true,
		"checks":    len(pack.Checks),
		"probes":    len(pack.Probes),
		"rules_dir": *dir,
	})
	return nil
}

func printJSON(v any) { _ = json.NewEncoder(os.Stdout).Encode(v) }

func runDir(id int64) string { return filepath.Join(stateDir, "runs", strconv.FormatInt(id, 10)) }

func unitName(id int64) string { return fmt.Sprintf("rb-scanner-run@%d.service", id) }

// The runs go to systemd units when the package unit is installed and the
// default directories are used (the unit has them fixed).
func useSystemd() bool {
	if os.Getenv("RB_SCANNER_NO_SYSTEMD") != "" ||
		stateDir != defaultStateDir ||
		logDir != defaultLogDir ||
		rulesDir != defaultRulesDir {
		return false
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return false
	}
	if _, err := os.Stat(unitTemplate); err != nil {
		return false
	}
	_, err := exec.LookPath("systemctl")
	return err == nil
}

// systemctl without asking for a password: the polkit rule of the package
// lets the webui and satellite users start and stop rb-scanner-run@ units.
func systemctl(args ...string) ([]byte, error) {
	return exec.Command("systemctl", append([]string{"--no-ask-password"}, args...)...).CombinedOutput()
}

// The unit of the run is starting or running (it may not have written its
// pidfile yet).
func unitActive(id int64) bool {
	if !useSystemd() {
		return false
	}
	out, _ := exec.Command("systemctl", "is-active", unitName(id)).Output()
	state := strings.TrimSpace(string(out))
	return state == "active" || state == "activating" || state == "deactivating"
}

// sweepRuns removes the directories of runs that died without cleaning up
// (killed, the host restarted...): their job holds a token. Only those
// not touched for a while, so that a run being started is never removed.
// It also prunes old run-*.log files past logRetention.
func sweepRuns(except int64) {
	if entries, err := os.ReadDir(filepath.Join(stateDir, "runs")); err == nil {
		for _, e := range entries {
			id, err := strconv.ParseInt(e.Name(), 10, 64)
			if err != nil || id == except || !e.IsDir() {
				continue
			}
			info, err := e.Info()
			if err != nil || time.Since(info.ModTime()) < 10*time.Minute {
				continue
			}
			if pid := readPid(runDir(id)); (pid > 0 && alive(pid)) || unitActive(id) {
				continue
			}
			_ = os.RemoveAll(runDir(id))
		}
	}
	if entries, err := os.ReadDir(logDir); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if !strings.HasPrefix(name, "run-") || !strings.HasSuffix(name, ".log") {
				continue
			}
			idStr := strings.TrimSuffix(strings.TrimPrefix(name, "run-"), ".log")
			id, err := strconv.ParseInt(idStr, 10, 64)
			if err != nil || id == except {
				continue
			}
			info, err := e.Info()
			if err != nil || time.Since(info.ModTime()) < logRetention {
				continue
			}
			if pid := readPid(runDir(id)); (pid > 0 && alive(pid)) || unitActive(id) {
				continue
			}
			_ = os.Remove(filepath.Join(logDir, name))
		}
	}
}

func unitUser(unit string) string {
	out, err := exec.Command("systemctl", "show", "-p", "User", "--value", unit).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// handOver gives the run directory, the job and the log to the user the unit
// runs as, when the caller is root and the unit another user (the satellite
// of the proxies runs as root, the unit as redborder-satellite).
func handOver(unit, dir, jobPath, logPath string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	name := unitUser(unit)
	if name == "" || name == "root" {
		return nil
	}
	u, err := user.Lookup(name)
	if err != nil {
		return fmt.Errorf("unit user %s: %w", name, err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	for _, path := range []string{dir, jobPath, logPath} {
		if err := os.Chown(path, uid, gid); err != nil {
			return fmt.Errorf("cannot give %s to %s: %w", path, name, err)
		}
	}
	return nil
}

func acquireRunLock(runsRoot string, runID int64) (func(), error) {
	lockPath := filepath.Join(runsRoot, fmt.Sprintf(".%d.lock", runID))
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return nil, err
		}
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
			_ = f.Close()
			return nil, err
		}
		fi, err1 := f.Stat()
		pi, err2 := os.Stat(lockPath)
		if err1 == nil && err2 == nil && os.SameFile(fi, pi) {
			return func() {
				_ = os.Remove(lockPath)
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
			}, nil
		}
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}
}

// cmdStart validates the job, stores it (0600: it holds the run token) and
// runs it in the background: as a systemd unit, or re-executing itself
// detached with "run" when that is not possible.
func cmdStart(_ []string) error {
	data, err := io.ReadAll(io.LimitReader(os.Stdin, 4<<20))
	if err != nil {
		return err
	}
	j, err := job.Parse(bytes.NewReader(data))
	if err != nil {
		return err
	}
	if _, err := rules.Load(rulesDir); err != nil {
		return err
	}
	runsRoot := filepath.Join(stateDir, "runs")
	if err := os.MkdirAll(runsRoot, 0o750); err != nil {
		return err
	}
	unlock, err := acquireRunLock(runsRoot, j.RunID)
	if err != nil {
		return err
	}
	defer unlock()

	dir := runDir(j.RunID)
	sweepRuns(j.RunID)
	if pid := readPid(dir); (pid > 0 && alive(pid)) || unitActive(j.RunID) {
		printJSON(map[string]any{"ok": true, "started": false, "already_running": true, "pid": pid, "run_id": j.RunID})
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	started := false
	defer func() {
		if !started {
			_ = os.RemoveAll(dir)
		}
	}()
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
	if useSystemd() {
		unit := unitName(j.RunID)
		if err := handOver(unit, dir, jobPath, logPath); err != nil {
			fmt.Fprintf(logFile, "rb-scanner: %v\n", err)
			return err
		}
		logStart := fileSize(logPath)
		out, err := systemctl("--no-block", "start", unit)
		if err == nil {
			// a run that cannot even read its job (wrong unit user...) dies
			// before it can tell the webui: report it here, or the run would
			// stay dispatched until the webui gives up on it
			if msg := startFailure(filepath.Join(dir, "pid"), logPath, logStart, startWatch); msg != "" {
				return fmt.Errorf("%s did not start: %s", unit, msg)
			}
			started = true
			printJSON(map[string]any{"ok": true, "started": true, "unit": unit, "run_id": j.RunID,
				"engine_version": version.Version, "log": logPath})
			return nil
		}
		if os.Geteuid() == 0 {
			if u := unitUser(unit); u != "" && u != "root" {
				fmt.Fprintf(logFile, "rb-scanner: cannot start %s (%v: %s)\n", unit, err, strings.TrimSpace(string(out)))
				return fmt.Errorf("cannot start %s: %v: %s", unit, err, strings.TrimSpace(string(out)))
			}
		}
		// not allowed (no polkit rule) or systemd failing: run it detached
		fmt.Fprintf(logFile, "rb-scanner: cannot start %s (%v: %s), running it detached\n",
			unit, err, strings.TrimSpace(string(out)))
	}
	self, err := selfExecutable()
	if err != nil {
		return err
	}
	pidPath := filepath.Join(dir, "pid")
	cmd := exec.Command(self, "run", "-job", jobPath, "-pidfile", pidPath, "-rules-dir", rulesDir)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	pid := cmd.Process.Pid
	if err := os.WriteFile(pidPath, []byte(strconv.Itoa(pid)), 0o600); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return err
	}
	started = true
	_ = cmd.Process.Release()
	printJSON(map[string]any{"ok": true, "started": true, "pid": pid, "run_id": j.RunID, "engine_version": version.Version, "log": logPath})
	return nil
}

// startWatch is how long "start" watches a new run unit for an early death.
var startWatch = 3 * time.Second

func fileSize(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return info.Size()
}

// startFailure waits until the run has read its job (it writes its pidfile)
// or has died, for up to watch. It returns the error the run wrote to its log
// after offset ({"ok":false,"error":...}), or "" when it started or when
// nothing is known yet.
func startFailure(pidPath, logPath string, offset int64, watch time.Duration) string {
	deadline := time.Now().Add(watch)
	for {
		if _, err := os.Stat(pidPath); err == nil {
			return ""
		}
		if msg := runError(logPath, offset); msg != "" {
			return msg
		}
		if time.Now().After(deadline) {
			return ""
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// runError is the error of the last {"ok":false,"error":...} line written to
// the log after offset.
func runError(logPath string, offset int64) string {
	f, err := os.Open(logPath)
	if err != nil {
		return ""
	}
	defer f.Close()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return ""
	}
	msg := ""
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var res struct {
			OK    *bool  `json:"ok"`
			Error string `json:"error"`
		}
		if json.Unmarshal([]byte(line), &res) == nil && res.OK != nil && !*res.OK && res.Error != "" {
			msg = res.Error
		}
	}
	return msg
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	jobPath := fs.String("job", "-", "job file, - for stdin")
	pidfile := fs.String("pidfile", "", "write the pid here while running")
	rdir := fs.String("rules-dir", rulesDir, "rules directory")
	lvl := fs.String("log-level", logLevel, "log level: info or debug")
	if err := fs.Parse(args); err != nil {
		return err
	}
	logLevelSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "log-level" {
			logLevelSet = true
		}
	})
	verbose, err := resolveLogLevel(*lvl, logLevelSet, os.Getenv("RB_SCANNER_LOG_LEVEL"), debugFlagPath())
	if err != nil {
		return err
	}
	runner.Verbose = verbose
	var in io.Reader = os.Stdin
	var jobFile *os.File
	if *jobPath != "-" {
		f, err := os.Open(*jobPath)
		if err != nil {
			return err
		}
		jobFile = f
		in = f
	}
	j, err := job.Parse(in)
	if jobFile != nil {
		_ = jobFile.Close()
	}
	if err != nil {
		return err
	}
	if *jobPath != "-" {
		// started by "start": remove its run directory once the job file and
		// the pidfile are gone (deferred first, so it runs last)
		if dir := filepath.Dir(*jobPath); filepath.Dir(dir) == filepath.Join(stateDir, "runs") {
			defer os.Remove(dir)
		}
		// the job holds the token: always remove it even if startup fails
		defer os.Remove(*jobPath)
	}
	pack, err := rules.Load(*rdir)
	if err != nil {
		return err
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
	client := report.NewClient(j.CallbackURL, j.Token, j.InsecureTLS)
	f := runner.RunWithRules(ctx, j, pack, client, logger)
	// done: a late stop request (a second cancel) must not interrupt the
	// clean up of the job, the pidfile and the run directory
	stop()
	signal.Ignore(syscall.SIGTERM, syscall.SIGINT)
	logger.Printf("finished: status=%s hosts_up=%d/%d in %ds %s", f.Status, f.HostsUp, f.HostsTotal, f.DurationS, f.Error)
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
		if unitActive(*id) {
			// queued or starting: systemd stops it (SIGTERM, it reports "canceled")
			if out, err := systemctl("stop", unitName(*id)); err != nil {
				return fmt.Errorf("cannot stop %s: %v: %s", unitName(*id), err, strings.TrimSpace(string(out)))
			}
			printJSON(map[string]any{"ok": true, "canceled": true, "run_id": *id})
			return nil
		}
		// nothing to stop: the webui can close the run right away
		printJSON(map[string]any{"ok": true, "canceled": false, "running": false, "run_id": *id})
		return nil
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		// a unit running as another user: systemd can stop it
		if !useSystemd() {
			return err
		}
		if out, serr := systemctl("stop", unitName(*id)); serr != nil {
			return fmt.Errorf("cannot stop run %d: %v; %v: %s", *id, err, serr, strings.TrimSpace(string(out)))
		}
	}
	// give it time to report "canceled" itself (CancelFlushTimeout is 15s), then force
	for i := 0; i < 100 && alive(pid); i++ {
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
	runs := []map[string]any{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		id, err := strconv.ParseInt(e.Name(), 10, 64)
		if err != nil {
			continue
		}
		pid := readPid(runDir(id))
		if pid > 0 && alive(pid) {
			runs = append(runs, map[string]any{"run_id": id, "pid": pid})
		} else if unitActive(id) {
			runs = append(runs, map[string]any{"run_id": id})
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
	return processAlive(pid, "/proc")
}

func processAlive(pid int, procRoot string) bool {
	if pid <= 0 {
		return false
	}
	killErr := syscall.Kill(pid, 0)
	if killErr != nil && !errors.Is(killErr, syscall.EPERM) {
		return false
	}
	pidDir := filepath.Join(procRoot, strconv.Itoa(pid))
	if stat, err := os.ReadFile(filepath.Join(pidDir, "stat")); err == nil && isZombieStat(string(stat)) {
		return false
	}
	// reused pid: make sure it is an rb-scanner run process
	cmdline, err := os.ReadFile(filepath.Join(pidDir, "cmdline"))
	if err != nil {
		return errors.Is(err, os.ErrPermission) && errors.Is(killErr, syscall.EPERM)
	}
	return isScannerCmdline(cmdline)
}

func isZombieStat(statContent string) bool {
	idx := strings.LastIndexByte(statContent, ')')
	if idx < 0 {
		return false
	}
	rest := strings.TrimSpace(statContent[idx+1:])
	if len(rest) == 0 {
		return false
	}
	return rest[0] == 'Z' || rest[0] == 'X' || rest[0] == 'x'
}

func isScannerCmdline(cmdline []byte) bool {
	trimmed := bytes.TrimRight(cmdline, "\x00")
	if len(trimmed) == 0 {
		return false
	}
	parts := bytes.Split(trimmed, []byte{0})
	return len(parts) >= 2 && filepath.Base(string(parts[0])) == "rb-scanner" && string(parts[1]) == "run"
}
