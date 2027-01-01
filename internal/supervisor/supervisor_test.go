package supervisor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/serve"
	"github.com/mmini-bot/agentstatus/internal/socketauth"
)

var (
	supTestBin    string
	supFailHelper string
)

func privateFileCheck(path string) error {
	if runtime.GOOS == "windows" {
		return socketauth.VerifyPrivateFile(path)
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Mode().Perm() != 0o600 {
		return fmt.Errorf("mode = %04o, want 0600", info.Mode().Perm())
	}
	return nil
}

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "agentstatus-supervisor-bin-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "temp bin dir: %v\n", err)
		os.Exit(1)
	}
	bin := filepath.Join(dir, "agentstatus")
	cmd := exec.Command("go", "build", "-o", bin, "../../cmd/agentstatus")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build agentstatus: %v\n%s\n", err, out)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	supTestBin = bin
	helperSrc := filepath.Join(dir, "failhelper.go")
	src := `package main

import (
	"os"
	"strconv"
	"time"
)

func main() {
	if p := os.Getenv("AGENTSTATUS_FAIL_LOG"); p != "" {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err == nil {
			_, _ = f.WriteString(strconv.FormatInt(time.Now().UnixNano(), 10) + "\n")
			_ = f.Close()
		}
	}
	os.Exit(1)
}
`
	if err := os.WriteFile(helperSrc, []byte(src), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write fail helper: %v\n", err)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	helperBin := filepath.Join(dir, "failhelper")
	cmd = exec.Command("go", "build", "-o", helperBin, helperSrc)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build fail helper: %v\n%s\n", err, out)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	supFailHelper = helperBin
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func freePortRange(t *testing.T, n int) (int, int) {
	t.Helper()
	for base := 32000; base < 60000; base += n + 7 {
		var lns []net.Listener
		ok := true
		for i := 0; i < n; i++ {
			ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", base+i))
			if err != nil {
				ok = false
				break
			}
			lns = append(lns, ln)
		}
		for _, ln := range lns {
			_ = ln.Close()
		}
		if ok {
			return base, base + n - 1
		}
	}
	t.Fatal("no free port range found")
	return 0, 0
}

func waitUntil(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func startRun(t *testing.T, s *Supervisor) (context.CancelFunc, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- s.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-errCh:
		case <-time.After(3 * time.Second):
		}
	})
	return cancel, errCh
}

func writeStaticConfig(t *testing.T, dir string, reg map[string]any) {
	t.Helper()
	data, err := json.MarshalIndent(reg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("%s.json", reg["agent_id"])
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func killEndpointGroup(pid int) {
	if pid > 0 {
		_ = testKill(-pid, syscall.SIGKILL)
		_ = testKill(pid, syscall.SIGKILL)
	}
}

func TestSupervisorStaticRegistrationsAllocationAndIndex(t *testing.T) {
	configDir := t.TempDir()
	runtimeDir := shortRuntimeDir(t)
	portMin, portMax := freePortRange(t, 5)
	writeStaticConfig(t, configDir, map[string]any{
		"agent_id":  "agent-a",
		"harness":   "generic-wrapper",
		"retention": "1h",
	})
	writeStaticConfig(t, configDir, map[string]any{
		"agent_id":  "agent-b",
		"harness":   "generic-wrapper",
		"retention": "1h",
	})
	opts := Options{
		ConfigDir:        configDir,
		RuntimeDir:       runtimeDir,
		PortMin:          portMin,
		PortMax:          portMax,
		ServeBinary:      supTestBin,
		BackoffBase:      50 * time.Millisecond,
		BackoffMax:       200 * time.Millisecond,
		FailureWindow:    2 * time.Second,
		FailureThreshold: 3,
		ReadyTimeout:     3 * time.Second,
	}
	s, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	cancel, _ := startRun(t, s)
	waitUntil(t, 6*time.Second, "both static endpoints running", func() bool {
		idx := s.Index()
		if len(idx) != 2 {
			return false
		}
		for _, e := range idx {
			if e.Status != StatusRunning || e.Address == "" {
				return false
			}
		}
		return true
	})
	idx := s.Index()
	a, b := idx["agent-a"], idx["agent-b"]
	if a.Address == "" || b.Address == "" || a.Address == b.Address {
		t.Fatalf("allocated addresses = %q, %q", a.Address, b.Address)
	}
	for _, e := range []IndexEntry{a, b} {
		host, portStr, err := net.SplitHostPort(e.Address)
		if err != nil {
			t.Fatalf("bad address %q: %v", e.Address, err)
		}
		if host != "127.0.0.1" {
			t.Errorf("host = %q, want loopback", host)
		}
		var p int
		fmt.Sscanf(portStr, "%d", &p)
		if p < portMin || p > portMax {
			t.Errorf("port %d outside range %d-%d", p, portMin, portMax)
		}
	}
	indexPath := filepath.Join(runtimeDir, "index.json")
	if err := privateFileCheck(indexPath); err != nil {
		t.Errorf("index file: %v", err)
	}
	data, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	var fileIdx map[string]IndexEntry
	if err := json.Unmarshal(data, &fileIdx); err != nil {
		t.Fatalf("index JSON: %v\n%s", err, data)
	}
	if fileIdx["agent-a"].Address != a.Address || fileIdx["agent-b"].Address != b.Address {
		t.Errorf("index file mismatch: %+v", fileIdx)
	}

	// Capture endpoint identities, then stop the supervisor and verify the
	// endpoints keep running.
	layoutA := serve.LayoutFor(runtimeDir, "agent-a")
	pidA, startA := readPIDFiles(layoutA.PidFile, layoutA.PidStartFile)
	if pidA <= 0 || startA == "" || !adapter.ProcessAlive(pidA, startA) {
		t.Fatalf("endpoint A identity invalid: pid=%d start=%q", pidA, startA)
	}
	layoutB := serve.LayoutFor(runtimeDir, "agent-b")
	pidB, startB := readPIDFiles(layoutB.PidFile, layoutB.PidStartFile)
	t.Cleanup(func() {
		killEndpointGroup(pidA)
		killEndpointGroup(pidB)
	})
	cancel()
	waitUntil(t, 3*time.Second, "supervisor stop", func() bool {
		// supervisor Run closes control socket on cancel
		_, err := os.Stat(filepath.Join(runtimeDir, "control.sock"))
		return os.IsNotExist(err)
	})
	if !adapter.ProcessAlive(pidA, startA) {
		t.Errorf("endpoint A died when supervisor stopped")
	}
	if !adapter.ProcessAlive(pidB, startB) {
		t.Errorf("endpoint B died when supervisor stopped")
	}
}

func TestSupervisorDynamicRegistrationAndRetireAfterRetention(t *testing.T) {
	runtimeDir := shortRuntimeDir(t)
	configDir := t.TempDir()
	opts := Options{
		ConfigDir:        configDir,
		RuntimeDir:       runtimeDir,
		ServeBinary:      supTestBin,
		BackoffBase:      50 * time.Millisecond,
		BackoffMax:       200 * time.Millisecond,
		FailureWindow:    2 * time.Second,
		FailureThreshold: 3,
		ReadyTimeout:     4 * time.Second,
	}
	s, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	startRun(t, s)

	child := exec.Command("sleep", "30")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = child.Process.Kill()
		_, _ = child.Process.Wait()
	})
	start, err := adapter.ProcessStartTime(child.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	// The control socket is owner-only.
	controlPath := filepath.Join(runtimeDir, "control.sock")
	waitUntil(t, 3*time.Second, "control socket", func() bool {
		return privateFileCheck(controlPath) == nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := Client(ctx, controlPath, RegisterRequest{
		AgentID:    "agent-dyn",
		AgentPID:   child.Process.Pid,
		AgentStart: start,
		Harness:    "generic-wrapper",
		Retention:  serve.Duration(300 * time.Millisecond),
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if !resp.OK || resp.Address == "" || resp.AdapterSocket == "" {
		t.Fatalf("register response = %+v", resp)
	}
	if _, err := os.Stat(resp.AdapterSocket); err != nil {
		t.Errorf("adapter socket missing: %v", err)
	}
	waitUntil(t, 3*time.Second, "dynamic index entry", func() bool {
		e, ok := s.Index()["agent-dyn"]
		return ok && e.Status == StatusRunning && e.Address == resp.Address
	})
	layout := serve.LayoutFor(runtimeDir, "agent-dyn")
	endpointPID, endpointStart := readPIDFiles(layout.PidFile, layout.PidStartFile)
	if endpointPID <= 0 || !adapter.ProcessAlive(endpointPID, endpointStart) {
		t.Fatalf("dynamic endpoint not running: pid=%d start=%q", endpointPID, endpointStart)
	}

	// Connect an adapter and report busy, then kill the agent.
	client := adapter.NewClient(adapter.ClientConfig{
		SocketPath: resp.AdapterSocket,
		Hello: adapter.Hello{
			Adapter:    "test",
			Signals:    []string{adapter.SignalHeartbeat, adapter.SignalRuntime},
			AgentPID:   child.Process.Pid,
			AgentStart: start,
		},
	})
	if err := client.Connect(); err != nil {
		t.Fatalf("adapter connect: %v", err)
	}
	if err := client.SendHeartbeat("busy"); err != nil {
		t.Fatalf("adapter heartbeat: %v", err)
	}
	client.Close()

	_ = child.Process.Kill()
	_, _ = child.Process.Wait()
	waitUntil(t, 8*time.Second, "retirement after gone retention", func() bool {
		_, ok := s.Index()["agent-dyn"]
		if ok {
			return false
		}
		_, err := os.Stat(layout.AgentDir)
		return os.IsNotExist(err)
	})
	if adapter.ProcessAlive(endpointPID, endpointStart) {
		t.Errorf("endpoint process still alive after retirement")
	}
	if _, err := os.Stat(layout.AdapterSocket); !os.IsNotExist(err) {
		t.Errorf("adapter socket still present after retirement: %v", err)
	}
	if _, err := os.Stat(layout.AgentDir); !os.IsNotExist(err) {
		t.Errorf("agent runtime dir still present after retirement: %v", err)
	}
}

func TestSupervisorRestartBackoffAndFailureMark(t *testing.T) {
	configDir := t.TempDir()
	runtimeDir := shortRuntimeDir(t)
	failLog := filepath.Join(t.TempDir(), "attempts.log")
	script := supFailHelper
	t.Setenv("AGENTSTATUS_FAIL_LOG", failLog)
	writeStaticConfig(t, configDir, map[string]any{
		"agent_id":  "agent-fail",
		"harness":   "generic-wrapper",
		"retention": "1h",
	})
	var logBuf safeLogBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	opts := Options{
		ConfigDir:        configDir,
		RuntimeDir:       runtimeDir,
		ServeBinary:      script,
		BackoffBase:      30 * time.Millisecond,
		BackoffMax:       120 * time.Millisecond,
		FailureWindow:    2 * time.Second,
		FailureThreshold: 4,
		ReadyTimeout:     500 * time.Millisecond,
		Logger:           logger,
	}
	s, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	startRun(t, s)
	waitUntil(t, 4*time.Second, "registration marked failed", func() bool {
		e, ok := s.Index()["agent-fail"]
		return ok && e.Status == StatusFailed && e.Reason != ""
	})
	e := s.Index()["agent-fail"]
	if !strings.Contains(e.Reason, "failures") {
		t.Errorf("failure reason = %q", e.Reason)
	}
	waitUntil(t, 2*time.Second, "supervisor log has the failure reason", func() bool {
		return strings.Contains(logBuf.String(), "registration failed")
	})
	time.Sleep(150 * time.Millisecond)
	data, err := os.ReadFile(failLog)
	if err != nil {
		t.Fatalf("attempt log: %v", err)
	}
	lines := strings.Fields(strings.TrimSpace(string(data)))
	if len(lines) != 4 {
		t.Fatalf("spawn attempts = %d, want 4: %q", len(lines), string(data))
	}
	var times []int64
	for _, l := range lines {
		var v int64
		if _, err := fmt.Sscanf(l, "%d", &v); err != nil {
			t.Fatalf("bad timestamp %q", l)
		}
		times = append(times, v)
	}
	minGaps := []time.Duration{25 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond}
	for i, minGap := range minGaps {
		gap := time.Duration(times[i+1]-times[i]) * time.Nanosecond
		if gap < minGap {
			t.Errorf("backoff gap %d = %v, want >= %v", i, gap, minGap)
		}
	}
}

type safeLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}
func (b *safeLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestSupervisorReAdoptsEndpointsAfterRestart(t *testing.T) {
	configDir := t.TempDir()
	runtimeDir := shortRuntimeDir(t)
	portMin, portMax := freePortRange(t, 4)
	writeStaticConfig(t, configDir, map[string]any{
		"agent_id":  "agent-readopt",
		"harness":   "generic-wrapper",
		"retention": "1h",
	})
	opts := Options{
		ConfigDir:        configDir,
		RuntimeDir:       runtimeDir,
		PortMin:          portMin,
		PortMax:          portMax,
		ServeBinary:      supTestBin,
		BackoffBase:      50 * time.Millisecond,
		BackoffMax:       200 * time.Millisecond,
		FailureWindow:    2 * time.Second,
		FailureThreshold: 3,
		ReadyTimeout:     3 * time.Second,
	}
	s1, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	ctx1, cancel1 := context.WithCancel(context.Background())
	errCh1 := make(chan error, 1)
	go func() { errCh1 <- s1.Run(ctx1) }()
	waitUntil(t, 6*time.Second, "first supervisor endpoint running", func() bool {
		e, ok := s1.Index()["agent-readopt"]
		return ok && e.Status == StatusRunning && e.Address != ""
	})
	addr1 := s1.Index()["agent-readopt"].Address
	layout := serve.LayoutFor(runtimeDir, "agent-readopt")
	pid, start := readPIDFiles(layout.PidFile, layout.PidStartFile)
	if pid <= 0 || start == "" {
		t.Fatalf("endpoint pid files missing: pid=%d start=%q", pid, start)
	}
	t.Cleanup(func() { killEndpointGroup(pid) })

	cancel1()
	select {
	case <-errCh1:
	case <-time.After(3 * time.Second):
		t.Fatal("first supervisor did not stop")
	}
	if !adapter.ProcessAlive(pid, start) {
		t.Fatal("endpoint died when first supervisor stopped")
	}

	s2, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	errCh2 := make(chan error, 1)
	go func() { errCh2 <- s2.Run(ctx2) }()
	t.Cleanup(func() {
		cancel2()
		select {
		case <-errCh2:
		case <-time.After(3 * time.Second):
		}
	})
	waitUntil(t, 4*time.Second, "second supervisor re-adopts endpoint", func() bool {
		e, ok := s2.Index()["agent-readopt"]
		return ok && e.Status == StatusRunning && e.PID == pid
	})
	idx := s2.Index()["agent-readopt"]
	if idx.PID != pid {
		t.Errorf("re-adopted pid = %d, want original %d", idx.PID, pid)
	}
	if idx.Address != addr1 {
		t.Errorf("re-adopted address = %q, want %q", idx.Address, addr1)
	}
	pid2, start2 := readPIDFiles(layout.PidFile, layout.PidStartFile)
	if pid2 != pid || start2 != start {
		t.Errorf("pid files changed on re-adoption: %d/%q vs %d/%q", pid2, start2, pid, start)
	}
	if !adapter.ProcessAlive(pid, start) {
		t.Errorf("re-adopted endpoint not alive")
	}
}

func TestSupervisorLongAgentIDBindsAdapterSocket(t *testing.T) {
	configDir := t.TempDir()
	// Force the shortened agent directory mapping on both Linux and macOS.
	runtimeDir := filepath.Join(shortRuntimeDir(t), strings.Repeat("r", 20))
	agentID := "agent-long-" + strings.Repeat("x", 49)
	if len(agentID) != 60 {
		t.Fatalf("test agent id length = %d, want 60", len(agentID))
	}
	portMin, portMax := freePortRange(t, 1)
	writeStaticConfig(t, configDir, map[string]any{
		"agent_id":  agentID,
		"harness":   "generic-wrapper",
		"retention": "1h",
	})
	opts := Options{
		ConfigDir:        configDir,
		RuntimeDir:       runtimeDir,
		PortMin:          portMin,
		PortMax:          portMax,
		ServeBinary:      supTestBin,
		BackoffBase:      50 * time.Millisecond,
		BackoffMax:       200 * time.Millisecond,
		FailureWindow:    2 * time.Second,
		FailureThreshold: 3,
		ReadyTimeout:     4 * time.Second,
	}
	s, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	startRun(t, s)
	waitUntil(t, 6*time.Second, "long-id endpoint running", func() bool {
		e, ok := s.Index()[agentID]
		return ok && e.Status == StatusRunning && e.Address != ""
	})
	layout := serve.LayoutFor(runtimeDir, agentID)
	if filepath.Base(layout.AgentDir) == agentID {
		t.Fatalf("long agent directory was not shortened: %s", layout.AgentDir)
	}
	pid, _ := readPIDFiles(layout.PidFile, layout.PidStartFile)
	if pid > 0 {
		t.Cleanup(func() { killEndpointGroup(pid) })
	}
	conn, err := net.DialTimeout("unix", layout.AdapterSocket, time.Second)
	if err != nil {
		t.Fatalf("dial long-id adapter socket %s: %v", layout.AdapterSocket, err)
	}
	_ = conn.Close()
	if _, err := os.Stat(layout.StatusSocket); err != nil {
		t.Errorf("long-id status socket missing: %v", err)
	}
}

func shortRuntimeDir(t *testing.T) string {
	t.Helper()
	base := ""
	if runtime.GOOS == "darwin" {
		// macOS TMPDIR is long and Unix socket paths are limited to 104 bytes.
		base = "/tmp"
	}
	dir, err := os.MkdirTemp(base, "assup-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

type supHandle struct {
	cancel context.CancelFunc
	done   chan struct{}
	mu     sync.Mutex
	err    error
}

func startSupervisor(t *testing.T, s *Supervisor) *supHandle {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	h := &supHandle{cancel: cancel, done: make(chan struct{})}
	go func() {
		err := s.Run(ctx)
		h.mu.Lock()
		h.err = err
		h.mu.Unlock()
		close(h.done)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-h.done:
		case <-time.After(3 * time.Second):
		}
	})
	return h
}

func (h *supHandle) stop() {
	h.cancel()
	<-h.done
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func waitControlSocket(t *testing.T, runtimeDir string) string {
	t.Helper()
	controlPath := filepath.Join(runtimeDir, "control.sock")
	waitUntil(t, 3*time.Second, "control socket", func() bool {
		return privateFileCheck(controlPath) == nil
	})
	return controlPath
}

func registerRequest(t *testing.T, controlPath string, req RegisterRequest) RegisterResponse {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := Client(ctx, controlPath, req)
	if err != nil {
		t.Fatalf("register %s: %v", req.AgentID, err)
	}
	return resp
}

func startSleepChild(t *testing.T) *exec.Cmd {
	t.Helper()
	child := exec.Command("sleep", "30")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = child.Process.Kill()
		_, _ = child.Process.Wait()
	})
	return child
}

func readStatusSnapshot(t *testing.T, layout serve.Layout) endpoint.Snapshot {
	t.Helper()
	conn, err := net.DialTimeout("unix", layout.StatusSocket, time.Second)
	if err != nil {
		t.Fatalf("dial status socket: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("snapshot\n")); err != nil {
		t.Fatalf("write status request: %v", err)
	}
	data, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read status snapshot: %v", err)
	}
	var snap endpoint.Snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		t.Fatalf("decode status snapshot %q: %v", data, err)
	}
	return snap
}

func TestSupervisorRestartsKilledReadyEndpointAndRestoresSnapshot(t *testing.T) {
	configDir := t.TempDir()
	runtimeDir := shortRuntimeDir(t)
	opts := Options{
		ConfigDir:        configDir,
		RuntimeDir:       runtimeDir,
		ServeBinary:      supTestBin,
		BackoffBase:      100 * time.Millisecond,
		BackoffMax:       400 * time.Millisecond,
		FailureWindow:    5 * time.Second,
		FailureThreshold: 10,
		ReadyTimeout:     4 * time.Second,
	}
	s, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	startSupervisor(t, s)
	controlPath := waitControlSocket(t, runtimeDir)
	child := startSleepChild(t)
	start, err := adapter.ProcessStartTime(child.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	resp := registerRequest(t, controlPath, RegisterRequest{
		AgentID:    "agent-kill-ready",
		AgentPID:   child.Process.Pid,
		AgentStart: start,
		Harness:    "generic-wrapper",
		Retention:  serve.Duration(time.Hour),
	})
	if !resp.OK {
		t.Fatalf("register response = %+v", resp)
	}
	waitUntil(t, 4*time.Second, "initial endpoint running", func() bool {
		e, ok := s.Index()["agent-kill-ready"]
		return ok && e.Status == StatusRunning && e.PID > 0
	})
	layout := serve.LayoutFor(runtimeDir, "agent-kill-ready")
	oldPID, oldStart := readPIDFiles(layout.PidFile, layout.PidStartFile)
	if oldPID <= 0 || oldStart == "" || !adapter.ProcessAlive(oldPID, oldStart) {
		t.Fatalf("old endpoint not ready: pid=%d start=%q", oldPID, oldStart)
	}
	t.Cleanup(func() { killEndpointGroup(oldPID) })

	client := adapter.NewClient(adapter.ClientConfig{
		SocketPath: layout.AdapterSocket,
		Hello: adapter.Hello{
			Adapter:    "kill-test",
			Signals:    []string{adapter.SignalHeartbeat, adapter.SignalProcess, adapter.SignalProgress, adapter.SignalRuntime},
			AgentPID:   child.Process.Pid,
			AgentStart: start,
		},
	})
	if err := client.Connect(); err != nil {
		t.Fatalf("adapter connect: %v", err)
	}
	step := int64(7)
	total := int64(9)
	if err := client.SendRuntime(adapter.Runtime{Model: "restored-model"}); err != nil {
		t.Fatalf("send runtime: %v", err)
	}
	if err := client.SendProgress(adapter.Progress{Phase: "restoring", Step: &step, StepsTotal: &total}); err != nil {
		t.Fatalf("send progress: %v", err)
	}
	if err := client.SendHeartbeat("busy"); err != nil {
		t.Fatalf("send heartbeat: %v", err)
	}
	client.Close()
	waitUntil(t, 8*time.Second, "state persisted", func() bool {
		data, err := os.ReadFile(layout.StateFile)
		if err != nil {
			return false
		}
		text := string(data)
		return strings.Contains(text, "restored-model") && strings.Contains(text, "restoring")
	})

	// Kill the real already-ready endpoint with SIGKILL.
	killEndpointGroup(oldPID)
	waitUntil(t, 5*time.Second, "old endpoint dead", func() bool {
		return !adapter.ProcessAlive(oldPID, oldStart)
	})
	waitUntil(t, 8*time.Second, "replacement endpoint running", func() bool {
		e, ok := s.Index()["agent-kill-ready"]
		return ok && e.Status == StatusRunning && e.PID > 0 && e.PID != oldPID
	})
	idx := s.Index()["agent-kill-ready"]
	if idx.Status != StatusRunning || idx.PID == oldPID {
		t.Fatalf("replacement index entry = %+v", idx)
	}
	newPID, newStart := readPIDFiles(layout.PidFile, layout.PidStartFile)
	if newPID != idx.PID || newPID <= 0 || !adapter.ProcessAlive(newPID, newStart) {
		t.Fatalf("replacement endpoint identity invalid: pid=%d start=%q idx=%+v", newPID, newStart, idx)
	}
	t.Cleanup(func() { killEndpointGroup(newPID) })
	var snap endpoint.Snapshot
	waitUntil(t, 4*time.Second, "restored snapshot served", func() bool {
		conn, err := net.DialTimeout("unix", layout.StatusSocket, 200*time.Millisecond)
		if err != nil {
			return false
		}
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		_, _ = conn.Write([]byte("snapshot\n"))
		data, _ := io.ReadAll(conn)
		_ = conn.Close()
		if json.Unmarshal(data, &snap) != nil {
			return false
		}
		return snap.Progress.Phase == "restoring" && snap.Runtime.Model == "restored-model"
	})
	if snap.Progress.Step == nil || *snap.Progress.Step != 7 {
		t.Fatalf("restored snapshot progress = %+v", snap.Progress)
	}
}

func TestSupervisorRestartsEndpointAfterNormalShutdown(t *testing.T) {
	runtimeDir := shortRuntimeDir(t)
	opts := Options{
		ConfigDir:        t.TempDir(),
		RuntimeDir:       runtimeDir,
		ServeBinary:      supTestBin,
		BackoffBase:      100 * time.Millisecond,
		BackoffMax:       400 * time.Millisecond,
		FailureWindow:    5 * time.Second,
		FailureThreshold: 10,
		ReadyTimeout:     4 * time.Second,
	}
	s, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	startSupervisor(t, s)
	controlPath := waitControlSocket(t, runtimeDir)
	child := startSleepChild(t)
	start, err := adapter.ProcessStartTime(child.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	resp := registerRequest(t, controlPath, RegisterRequest{
		AgentID:    "agent-normal-exit",
		AgentPID:   child.Process.Pid,
		AgentStart: start,
		Retention:  serve.Duration(time.Hour),
	})
	if !resp.OK {
		t.Fatalf("register response = %+v", resp)
	}
	waitUntil(t, 4*time.Second, "endpoint running", func() bool {
		e, ok := s.Index()["agent-normal-exit"]
		return ok && e.Status == StatusRunning && e.PID > 0
	})
	layout := serve.LayoutFor(runtimeDir, "agent-normal-exit")
	oldPID, oldStart := readPIDFiles(layout.PidFile, layout.PidStartFile)
	t.Cleanup(func() { killEndpointGroup(oldPID) })
	// SIGTERM is a normal successful shutdown for the endpoint process, not
	// retention expiry; the supervisor must restart the endpoint.
	if err := testKill(oldPID, syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM endpoint: %v", err)
	}
	waitUntil(t, 6*time.Second, "endpoint restarted", func() bool {
		e, ok := s.Index()["agent-normal-exit"]
		return ok && e.Status == StatusRunning && e.PID > 0 && e.PID != oldPID
	})
	idx := s.Index()["agent-normal-exit"]
	newPID, newStart := readPIDFiles(layout.PidFile, layout.PidStartFile)
	if newPID != idx.PID || !adapter.ProcessAlive(newPID, newStart) {
		t.Fatalf("replacement not alive: old=(%d,%s) new=(%d,%s) idx=%+v", oldPID, oldStart, newPID, newStart, idx)
	}
	t.Cleanup(func() { killEndpointGroup(newPID) })
}

func TestSupervisorAdoptedEndpointSIGTERMRestartsNotRetires(t *testing.T) {
	configDir := t.TempDir()
	runtimeDir := shortRuntimeDir(t)
	portMin, portMax := freePortRange(t, 3)
	writeStaticConfig(t, configDir, map[string]any{
		"agent_id":  "agent-adopt-term",
		"harness":   "generic-wrapper",
		"retention": "1h",
	})
	opts := Options{
		ConfigDir:        configDir,
		RuntimeDir:       runtimeDir,
		PortMin:          portMin,
		PortMax:          portMax,
		ServeBinary:      supTestBin,
		BackoffBase:      100 * time.Millisecond,
		BackoffMax:       400 * time.Millisecond,
		FailureWindow:    5 * time.Second,
		FailureThreshold: 10,
		ReadyTimeout:     4 * time.Second,
	}
	s1, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	h1 := startSupervisor(t, s1)
	waitUntil(t, 5*time.Second, "first endpoint running", func() bool {
		e, ok := s1.Index()["agent-adopt-term"]
		return ok && e.Status == StatusRunning && e.PID > 0
	})
	layout := serve.LayoutFor(runtimeDir, "agent-adopt-term")
	oldPID, oldStart := readPIDFiles(layout.PidFile, layout.PidStartFile)
	t.Cleanup(func() { killEndpointGroup(oldPID) })
	h1.stop()
	if !adapter.ProcessAlive(oldPID, oldStart) {
		t.Fatal("endpoint died with first supervisor")
	}
	s2, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	startSupervisor(t, s2)
	waitUntil(t, 4*time.Second, "second supervisor adopts endpoint", func() bool {
		e, ok := s2.Index()["agent-adopt-term"]
		return ok && e.Status == StatusRunning && e.PID == oldPID
	})
	if err := testKill(oldPID, syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM adopted endpoint: %v", err)
	}
	waitUntil(t, 6*time.Second, "adopted endpoint replaced", func() bool {
		e, ok := s2.Index()["agent-adopt-term"]
		return ok && e.Status == StatusRunning && e.PID > 0 && e.PID != oldPID
	})
	idx := s2.Index()["agent-adopt-term"]
	newPID, newStart := readPIDFiles(layout.PidFile, layout.PidStartFile)
	if newPID != idx.PID || !adapter.ProcessAlive(newPID, newStart) {
		t.Fatalf("replacement invalid: new=(%d,%s) idx=%+v", newPID, newStart, idx)
	}
	t.Cleanup(func() { killEndpointGroup(newPID) })
}

func TestSupervisorExclusiveSingletonOwnership(t *testing.T) {
	runtimeDir := shortRuntimeDir(t)
	opts := Options{
		ConfigDir:   t.TempDir(),
		RuntimeDir:  runtimeDir,
		ServeBinary: supTestBin,
	}
	s1, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	startSupervisor(t, s1)
	controlPath := waitControlSocket(t, runtimeDir)
	s2, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- s2.Run(ctx) }()
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("second supervisor started while first was running")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second supervisor did not fail promptly")
	}
	if _, err := os.Stat(controlPath); err != nil {
		t.Fatalf("first supervisor control socket removed: %v", err)
	}
	if _, ok := s1.Index()["none"]; ok {
		t.Fatal("unexpected index entry")
	}
}

func TestSupervisorStaticAddressCollisionAndReadinessTimeout(t *testing.T) {
	configDir := t.TempDir()
	runtimeDir := shortRuntimeDir(t)
	port := freePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for _, id := range []string{"agent-col-a", "agent-col-b"} {
		writeStaticConfig(t, configDir, map[string]any{
			"agent_id":  id,
			"harness":   "generic-wrapper",
			"listen":    addr,
			"retention": "1h",
		})
	}
	opts := Options{
		ConfigDir:        configDir,
		RuntimeDir:       runtimeDir,
		ServeBinary:      supTestBin,
		BackoffBase:      50 * time.Millisecond,
		BackoffMax:       200 * time.Millisecond,
		ReadyTimeout:     2 * time.Second,
		FailureWindow:    5 * time.Second,
		FailureThreshold: 5,
	}
	s, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	startSupervisor(t, s)
	waitUntil(t, 5*time.Second, "one colliding static endpoint running", func() bool {
		count := 0
		for _, e := range s.Index() {
			if e.Status == StatusRunning && e.Address == addr {
				count++
			}
		}
		return count == 1
	})
	time.Sleep(300 * time.Millisecond)
	count := 0
	for id, e := range s.Index() {
		if e.Status == StatusRunning {
			if e.Address != addr {
				t.Errorf("%s running on unexpected address %q", id, e.Address)
			}
			count++
		}
	}
	if count != 1 {
		t.Fatalf("running endpoints at colliding address = %d, want 1: %+v", count, s.Index())
	}

	// Readiness timeout must fail the registration instead of returning OK.
	fakeDir := t.TempDir()
	fakeServe := filepath.Join(fakeDir, "fake-serve.sh")
	if err := os.WriteFile(fakeServe, []byte("#!/bin/sh\nsleep 30\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	runtimeDir2 := shortRuntimeDir(t)
	opts2 := Options{
		ConfigDir:        t.TempDir(),
		RuntimeDir:       runtimeDir2,
		ServeBinary:      fakeServe,
		BackoffBase:      50 * time.Millisecond,
		BackoffMax:       100 * time.Millisecond,
		FailureWindow:    5 * time.Second,
		FailureThreshold: 10,
		ReadyTimeout:     150 * time.Millisecond,
	}
	s2, err := New(opts2)
	if err != nil {
		t.Fatal(err)
	}
	startSupervisor(t, s2)
	controlPath := waitControlSocket(t, runtimeDir2)
	child := startSleepChild(t)
	start, err := adapter.ProcessStartTime(child.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := Client(ctx, controlPath, RegisterRequest{
		AgentID:    "agent-not-ready",
		AgentPID:   child.Process.Pid,
		AgentStart: start,
		Retention:  serve.Duration(time.Hour),
	})
	if err != nil {
		t.Fatalf("register request: %v", err)
	}
	if resp.OK {
		t.Fatalf("readiness timeout returned success: %+v", resp)
	}
	if resp.Reason == "" {
		t.Fatal("readiness failure missing reason")
	}
	waitUntil(t, 2*time.Second, "failed ready registration not advertised", func() bool {
		e, ok := s2.Index()["agent-not-ready"]
		return !ok || e.Status != StatusRunning
	})
}

func TestSupervisorReconcilesChangedStaticAddress(t *testing.T) {
	configDir := t.TempDir()
	runtimeDir := shortRuntimeDir(t)
	port1 := freePort(t)
	port2 := freePort(t)
	for port2 == port1 {
		port2 = freePort(t)
	}
	addr1 := fmt.Sprintf("127.0.0.1:%d", port1)
	addr2 := fmt.Sprintf("127.0.0.1:%d", port2)
	writeStaticConfig(t, configDir, map[string]any{
		"agent_id":  "agent-readdr",
		"harness":   "generic-wrapper",
		"listen":    addr1,
		"retention": "1h",
	})
	opts := Options{
		ConfigDir:        configDir,
		RuntimeDir:       runtimeDir,
		ServeBinary:      supTestBin,
		BackoffBase:      100 * time.Millisecond,
		BackoffMax:       400 * time.Millisecond,
		FailureWindow:    5 * time.Second,
		FailureThreshold: 10,
		ReadyTimeout:     4 * time.Second,
	}
	s1, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	h1 := startSupervisor(t, s1)
	waitUntil(t, 5*time.Second, "endpoint on first address", func() bool {
		e, ok := s1.Index()["agent-readdr"]
		return ok && e.Status == StatusRunning && e.Address == addr1
	})
	layout := serve.LayoutFor(runtimeDir, "agent-readdr")
	oldPID, oldStart := readPIDFiles(layout.PidFile, layout.PidStartFile)
	t.Cleanup(func() { killEndpointGroup(oldPID) })
	h1.stop()
	// Change the static registration address while the old endpoint survives.
	writeStaticConfig(t, configDir, map[string]any{
		"agent_id":  "agent-readdr",
		"harness":   "generic-wrapper",
		"listen":    addr2,
		"retention": "1h",
	})
	s2, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	startSupervisor(t, s2)
	waitUntil(t, 6*time.Second, "endpoint reconciled to second address", func() bool {
		e, ok := s2.Index()["agent-readdr"]
		return ok && e.Status == StatusRunning && e.Address == addr2 && e.PID > 0 && e.PID != oldPID
	})
	idx := s2.Index()["agent-readdr"]
	newPID, newStart := readPIDFiles(layout.PidFile, layout.PidStartFile)
	if newPID != idx.PID || newPID <= 0 || !adapter.ProcessAlive(newPID, newStart) {
		t.Fatalf("reconciled endpoint invalid: new=(%d,%s) idx=%+v", newPID, newStart, idx)
	}
	t.Cleanup(func() { killEndpointGroup(newPID) })
	if adapter.ProcessAlive(oldPID, oldStart) {
		t.Fatal("old endpoint still alive after static address change")
	}
	identity, err := serve.ReadIdentityFile(layout)
	if err != nil {
		t.Fatal(err)
	}
	if identity.Address != addr2 || identity.PID != newPID {
		t.Fatalf("identity after reconcile = %+v", identity)
	}
	if conn, err := net.DialTimeout("tcp", addr1, 300*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatal("old address still accepts connections")
	}
	if conn, err := net.DialTimeout("tcp", addr2, 300*time.Millisecond); err != nil {
		t.Fatalf("new address does not accept connections: %v", err)
	} else {
		_ = conn.Close()
	}
}

func TestSystemdServicePreservesRuntimeDirAcrossRestart(t *testing.T) {
	unitPath := filepath.Join("..", "..", "contrib", "agentstatus-supervisor.service")
	data, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatal(err)
	}
	unit := string(data)
	for _, want := range []string{"KillMode=process", "RuntimeDirectory=agentstatus", "RuntimeDirectoryPreserve=yes"} {
		if !strings.Contains(unit, want) {
			t.Errorf("systemd unit missing %q:\n%s", want, unit)
		}
	}
	configDir := t.TempDir()
	runtimeDir := shortRuntimeDir(t)
	writeStaticConfig(t, configDir, map[string]any{
		"agent_id":  "agent-service",
		"harness":   "generic-wrapper",
		"retention": "1h",
	})
	opts := Options{
		ConfigDir:    configDir,
		RuntimeDir:   runtimeDir,
		ServeBinary:  supTestBin,
		BackoffBase:  100 * time.Millisecond,
		BackoffMax:   400 * time.Millisecond,
		ReadyTimeout: 4 * time.Second,
	}
	s1, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	h1 := startSupervisor(t, s1)
	waitUntil(t, 5*time.Second, "service endpoint running", func() bool {
		e, ok := s1.Index()["agent-service"]
		return ok && e.Status == StatusRunning && e.PID > 0
	})
	layout := serve.LayoutFor(runtimeDir, "agent-service")
	pid, start := readPIDFiles(layout.PidFile, layout.PidStartFile)
	t.Cleanup(func() { killEndpointGroup(pid) })
	h1.stop()
	if !adapter.ProcessAlive(pid, start) {
		t.Fatal("endpoint died when supervisor restarted")
	}
	// Simulate systemd restarting the supervisor with the runtime directory
	// preserved: the surviving endpoint is adopted with the same identity.
	s2, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	startSupervisor(t, s2)
	waitUntil(t, 4*time.Second, "service endpoint re-adopted", func() bool {
		e, ok := s2.Index()["agent-service"]
		return ok && e.Status == StatusRunning && e.PID == pid
	})
	if !adapter.ProcessAlive(pid, start) {
		t.Fatal("re-adopted endpoint is not alive")
	}
}

func TestSupervisorConcurrentStartupRetireAndReregister(t *testing.T) {
	runtimeDir := shortRuntimeDir(t)
	opts := Options{
		ConfigDir:        t.TempDir(),
		RuntimeDir:       runtimeDir,
		ServeBinary:      supTestBin,
		BackoffBase:      50 * time.Millisecond,
		BackoffMax:       200 * time.Millisecond,
		FailureWindow:    5 * time.Second,
		FailureThreshold: 10,
		ReadyTimeout:     4 * time.Second,
	}
	s, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	startSupervisor(t, s)
	controlPath := waitControlSocket(t, runtimeDir)

	// Concurrent startup of several registrations.
	type regResult struct {
		resp RegisterResponse
		err  error
	}
	const agents = 4
	results := make(chan regResult, agents)
	children := make([]*exec.Cmd, agents)
	starts := make([]string, agents)
	for i := 0; i < agents; i++ {
		children[i] = startSleepChild(t)
		st, err := adapter.ProcessStartTime(children[i].Process.Pid)
		if err != nil {
			t.Fatal(err)
		}
		starts[i] = st
		id := fmt.Sprintf("race-start-%d", i)
		go func(i int, id string) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			resp, err := Client(ctx, controlPath, RegisterRequest{
				AgentID:    id,
				AgentPID:   children[i].Process.Pid,
				AgentStart: starts[i],
				Retention:  serve.Duration(150 * time.Millisecond),
			})
			results <- regResult{resp: resp, err: err}
		}(i, id)
	}
	for i := 0; i < agents; i++ {
		r := <-results
		if r.err != nil || !r.resp.OK {
			t.Fatalf("concurrent startup registration failed: resp=%+v err=%v", r.resp, r.err)
		}
	}
	waitUntil(t, 5*time.Second, "concurrent registrations running", func() bool {
		idx := s.Index()
		for i := 0; i < agents; i++ {
			if e, ok := idx[fmt.Sprintf("race-start-%d", i)]; !ok || e.Status != StatusRunning {
				return false
			}
		}
		return true
	})
	for _, child := range children {
		_ = child.Process.Kill()
		_, _ = child.Process.Wait()
	}
	waitUntil(t, 8*time.Second, "concurrent registrations retired", func() bool {
		return len(s.Index()) == 0
	})

	// Retirement and replacement/re-registration of the same ID concurrently.
	child1 := startSleepChild(t)
	start1, err := adapter.ProcessStartTime(child1.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	resp := registerRequest(t, controlPath, RegisterRequest{
		AgentID:    "race-rereg",
		AgentPID:   child1.Process.Pid,
		AgentStart: start1,
		Retention:  serve.Duration(150 * time.Millisecond),
	})
	if !resp.OK {
		t.Fatalf("initial race-rereg registration = %+v", resp)
	}
	waitUntil(t, 4*time.Second, "race-rereg running", func() bool {
		e, ok := s.Index()["race-rereg"]
		return ok && e.Status == StatusRunning && e.PID > 0
	})
	layout := serve.LayoutFor(runtimeDir, "race-rereg")
	oldPID, _ := readPIDFiles(layout.PidFile, layout.PidStartFile)
	t.Cleanup(func() { killEndpointGroup(oldPID) })
	child2 := startSleepChild(t)
	start2, err := adapter.ProcessStartTime(child2.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	_ = child1.Process.Kill()
	_, _ = child1.Process.Wait()
	successCh := make(chan RegisterResponse, 1)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			deadline := time.Now().Add(4 * time.Second)
			for time.Now().Before(deadline) {
				select {
				case <-stop:
					return
				default:
				}
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				resp, err := Client(ctx, controlPath, RegisterRequest{
					AgentID:    "race-rereg",
					AgentPID:   child2.Process.Pid,
					AgentStart: start2,
					Retention:  serve.Duration(150 * time.Millisecond),
				})
				cancel()
				if err == nil && resp.OK {
					select {
					case successCh <- resp:
					default:
					}
					return
				}
				time.Sleep(25 * time.Millisecond)
			}
		}()
	}
	select {
	case resp := <-successCh:
		if !resp.OK {
			t.Fatalf("re-registration failed: %+v", resp)
		}
	case <-time.After(6 * time.Second):
		close(stop)
		wg.Wait()
		t.Fatal("timed out re-registering after retirement")
	}
	close(stop)
	wg.Wait()
	waitUntil(t, 4*time.Second, "re-registered endpoint running", func() bool {
		e, ok := s.Index()["race-rereg"]
		return ok && e.Status == StatusRunning && e.PID > 0 && e.PID != oldPID
	})
	idx := s.Index()["race-rereg"]
	newPID, newStart := readPIDFiles(layout.PidFile, layout.PidStartFile)
	if newPID != idx.PID || !adapter.ProcessAlive(newPID, newStart) {
		t.Fatalf("re-registered endpoint invalid: new=(%d,%s) idx=%+v", newPID, newStart, idx)
	}
	if _, err := os.Stat(layout.AdapterSocket); err != nil {
		t.Fatalf("new endpoint socket missing after replacement: %v", err)
	}
	t.Cleanup(func() { killEndpointGroup(newPID) })
}

func TestConcurrentFailedRegistrationReplacementPreservesReplacementDir(t *testing.T) {
	runtimeDir := shortRuntimeDir(t)
	opts := Options{
		ConfigDir:        t.TempDir(),
		RuntimeDir:       runtimeDir,
		ServeBinary:      supTestBin,
		BackoffBase:      50 * time.Millisecond,
		BackoffMax:       200 * time.Millisecond,
		FailureWindow:    5 * time.Second,
		FailureThreshold: 10,
		ReadyTimeout:     4 * time.Second,
	}
	s, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	startSupervisor(t, s)
	controlPath := waitControlSocket(t, runtimeDir)

	const agentID = "agent-fail-replace"
	layout := serve.LayoutFor(runtimeDir, agentID)
	abortEntered := make(chan struct{})
	releaseAbort := make(chan struct{})
	oldSt := s.newState(Registration{AgentID: agentID, Dynamic: true}, layout)
	oldSt.status = StatusFailed
	oldSt.cancel = func() {
		close(abortEntered)
		<-releaseAbort
	}
	close(oldSt.done)
	s.mu.Lock()
	s.agents[agentID] = oldSt
	s.mu.Unlock()

	abortDone := make(chan struct{})
	go func() {
		s.abortAgent(oldSt)
		close(abortDone)
	}()
	<-abortEntered

	child := startSleepChild(t)
	start, err := adapter.ProcessStartTime(child.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := Client(ctx, controlPath, RegisterRequest{
		AgentID:    agentID,
		AgentPID:   child.Process.Pid,
		AgentStart: start,
		Retention:  serve.Duration(time.Hour),
	})
	if err != nil {
		t.Fatalf("replacement register: %v", err)
	}
	if !resp.OK {
		t.Fatalf("replacement register response = %+v", resp)
	}
	identity, err := serve.ReadIdentityFile(layout)
	if err != nil {
		t.Fatalf("replacement identity before stale abort: %v", err)
	}
	t.Cleanup(func() { killEndpointGroup(identity.PID) })

	close(releaseAbort)
	select {
	case <-abortDone:
	case <-time.After(3 * time.Second):
		t.Fatal("stale abort did not finish")
	}

	if _, err := os.Stat(layout.AgentDir); err != nil {
		t.Fatalf("stale abort removed replacement runtime dir: %v", err)
	}
	after, err := serve.ReadIdentityFile(layout)
	if err != nil {
		t.Fatalf("replacement identity after stale abort: %v", err)
	}
	if after.PID != identity.PID || !adapter.ProcessAlive(after.PID, after.Start) {
		t.Fatalf("replacement endpoint identity changed or died: before=%+v after=%+v", identity, after)
	}
	if e, ok := s.Index()[agentID]; !ok || e.Status != StatusRunning || e.PID != identity.PID {
		t.Fatalf("replacement index entry = %+v, want running pid %d", e, identity.PID)
	}
	if _, err := os.Stat(layout.AdapterSocket); err != nil {
		t.Fatalf("replacement adapter socket missing after stale abort: %v", err)
	}
}

func TestSupervisorReplacesGoneStaticProcessIdentity(t *testing.T) {
	configDir := t.TempDir()
	runtimeDir := shortRuntimeDir(t)
	oldChild := startSleepChild(t)
	oldStart, err := adapter.ProcessStartTime(oldChild.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	const agentID = "agent-static-replace"
	writeStaticConfig(t, configDir, map[string]any{
		"agent_id":    agentID,
		"harness":     "generic-wrapper",
		"retention":   "1h",
		"agent_pid":   oldChild.Process.Pid,
		"agent_start": oldStart,
	})
	opts := Options{
		ConfigDir:        configDir,
		RuntimeDir:       runtimeDir,
		ServeBinary:      supTestBin,
		BackoffBase:      50 * time.Millisecond,
		BackoffMax:       200 * time.Millisecond,
		FailureWindow:    5 * time.Second,
		FailureThreshold: 10,
		ReadyTimeout:     4 * time.Second,
	}
	s1, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	h1 := startSupervisor(t, s1)
	waitUntil(t, 5*time.Second, "old static endpoint running", func() bool {
		e, ok := s1.Index()[agentID]
		return ok && e.Status == StatusRunning && e.PID > 0
	})
	layout := serve.LayoutFor(runtimeDir, agentID)
	oldEndpointPID, oldEndpointStart := readPIDFiles(layout.PidFile, layout.PidStartFile)
	t.Cleanup(func() { killEndpointGroup(oldEndpointPID) })

	_ = oldChild.Process.Kill()
	_, _ = oldChild.Process.Wait()
	waitUntil(t, 6*time.Second, "old static agent gone and persisted", func() bool {
		data, err := os.ReadFile(layout.StateFile)
		if err != nil || !strings.Contains(string(data), `"gone": true`) {
			return false
		}
		conn, err := net.DialTimeout("unix", layout.StatusSocket, 200*time.Millisecond)
		if err != nil {
			return false
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		_, _ = conn.Write([]byte("snapshot\n"))
		raw, _ := io.ReadAll(conn)
		var snap endpoint.Snapshot
		return json.Unmarshal(raw, &snap) == nil && snap.Availability.Effective == endpoint.StateGone
	})
	h1.stop()
	if !adapter.ProcessAlive(oldEndpointPID, oldEndpointStart) {
		t.Fatal("old endpoint died before replacement supervisor started")
	}

	newChild := startSleepChild(t)
	newStart, err := adapter.ProcessStartTime(newChild.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	writeStaticConfig(t, configDir, map[string]any{
		"agent_id":    agentID,
		"harness":     "generic-wrapper",
		"retention":   "250ms",
		"agent_pid":   newChild.Process.Pid,
		"agent_start": newStart,
	})
	s2, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	startSupervisor(t, s2)
	waitUntil(t, 6*time.Second, "replacement static endpoint running", func() bool {
		e, ok := s2.Index()[agentID]
		return ok && e.Status == StatusRunning && e.PID > 0 && e.PID != oldEndpointPID
	})
	idx := s2.Index()[agentID]
	t.Cleanup(func() { killEndpointGroup(idx.PID) })
	// The replacement must not inherit the old process's gone state and
	// retire after the short retention period.
	time.Sleep(800 * time.Millisecond)
	if e, ok := s2.Index()[agentID]; !ok || e.Status != StatusRunning || e.PID != idx.PID {
		t.Fatalf("replacement endpoint retired or changed: %+v (ok=%v)", e, ok)
	}
	snap := readStatusSnapshot(t, layout)
	if snap.Availability.Effective == endpoint.StateGone || snap.Availability.Process == endpoint.ProcessGone {
		t.Fatalf("replacement inherited terminal state: %+v", snap.Availability)
	}
	if snap.Runtime.PID != newChild.Process.Pid {
		t.Fatalf("replacement runtime pid = %d, want %d", snap.Runtime.PID, newChild.Process.Pid)
	}
	if !adapter.ProcessAlive(idx.PID, mustReadEndpointStart(t, layout)) {
		t.Fatalf("replacement endpoint not alive: pid=%d", idx.PID)
	}
}

func mustReadEndpointStart(t *testing.T, layout serve.Layout) string {
	t.Helper()
	pid, start := readPIDFiles(layout.PidFile, layout.PidStartFile)
	if pid <= 0 || start == "" {
		t.Fatalf("missing endpoint pid files: pid=%d start=%q", pid, start)
	}
	return start
}

func TestSupervisorShortLivedChildRecordsGoneExitCode(t *testing.T) {
	runtimeDir := shortRuntimeDir(t)
	opts := Options{
		ConfigDir:        t.TempDir(),
		RuntimeDir:       runtimeDir,
		ServeBinary:      supTestBin,
		BackoffBase:      50 * time.Millisecond,
		BackoffMax:       200 * time.Millisecond,
		FailureWindow:    5 * time.Second,
		FailureThreshold: 10,
		ReadyTimeout:     4 * time.Second,
	}
	s, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	startSupervisor(t, s)
	controlPath := waitControlSocket(t, runtimeDir)

	const agentID = "agent-short-lived-supervised"
	cmd := exec.Command(supTestBin, "run",
		"--agent-id", agentID,
		"--register",
		"--supervisor-socket", controlPath,
		"--retention", "1h",
		"--heartbeat-interval", "20ms",
		"--", "sh", "-c", "exit 7")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err = cmd.Run()
	if err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 7 {
		t.Fatalf("supervised short-lived run exit = %v state=%+v stderr=%s", err, cmd.ProcessState, stderr.String())
	}
	waitUntil(t, 5*time.Second, "supervised agent registered", func() bool {
		e, ok := s.Index()[agentID]
		return ok && e.Status == StatusRunning && e.PID > 0
	})
	idx := s.Index()[agentID]
	t.Cleanup(func() { killEndpointGroup(idx.PID) })
	layout := serve.LayoutFor(runtimeDir, agentID)
	waitUntil(t, 5*time.Second, "supervised gone exit metadata", func() bool {
		conn, err := net.DialTimeout("unix", layout.StatusSocket, 200*time.Millisecond)
		if err != nil {
			return false
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		if _, err := conn.Write([]byte("snapshot\n")); err != nil {
			return false
		}
		raw, err := io.ReadAll(conn)
		if err != nil {
			return false
		}
		var snap endpoint.Snapshot
		if json.Unmarshal(raw, &snap) != nil {
			return false
		}
		return snap.Availability.Effective == endpoint.StateGone &&
			snap.Availability.Process == endpoint.ProcessGone &&
			snap.Runtime.ExitCode != nil && *snap.Runtime.ExitCode == 7
	})
}
