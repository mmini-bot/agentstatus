package serve

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/socketauth"
)

func shortRuntimeDir(t *testing.T) string {
	t.Helper()
	base := ""
	if runtime.GOOS == "darwin" {
		// macOS TMPDIR is long and Unix socket paths are limited to 104 bytes.
		base = "/tmp"
	}
	dir, err := os.MkdirTemp(base, "asrt-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func assertPrivateFile(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		if err := socketauth.VerifyPrivateFile(path); err != nil {
			t.Fatalf("%s lacks owner-only Windows ACL: %v", path, err)
		}
		return
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("%s mode = %04o, want 0600", path, info.Mode().Perm())
	}
}

func assertPrivateDir(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		if err := socketauth.VerifyPrivateDir(path); err != nil {
			t.Fatalf("%s lacks owner-only Windows directory ACL: %v", path, err)
		}
		return
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	if !info.IsDir() {
		t.Fatalf("%s is not a directory", path)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("%s mode = %04o, want 0700", path, info.Mode().Perm())
	}
}

func TestDefaultRuntimeDirShortOnDarwin(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin-specific default runtime directory")
	}
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("TMPDIR", "/var/folders/"+strings.Repeat("x", 80)+"/T/")
	got := DefaultRuntimeDir()
	want := filepath.Join("/tmp", "agentstatus-"+strconv.Itoa(os.Getuid()))
	if got != want {
		t.Fatalf("DefaultRuntimeDir() = %q, want %q", got, want)
	}
}

func TestLayoutForShortensLongAgentIDsDeterministically(t *testing.T) {
	runtimeDir := filepath.Join("/tmp", strings.Repeat("r", 60))
	idA := strings.Repeat("a", 60)
	idB := strings.Repeat("a", 8) + strings.Repeat("b", 52)

	layoutA1 := LayoutFor(runtimeDir, idA)
	layoutA2 := LayoutFor(runtimeDir, idA)
	layoutB := LayoutFor(runtimeDir, idB)
	if layoutA1 != layoutA2 {
		t.Fatalf("LayoutFor is not deterministic for %q:\n%#v\n%#v", idA, layoutA1, layoutA2)
	}
	if filepath.Base(layoutA1.AgentDir) == idA {
		t.Fatalf("long agent id was not shortened: %s", layoutA1.AgentDir)
	}
	if layoutA1.AgentDir == layoutB.AgentDir {
		t.Fatalf("distinct long agent ids mapped to the same directory: %s", layoutA1.AgentDir)
	}
	if got := len(layoutA1.AdapterSocket); got > unixSocketPathLimit() {
		t.Errorf("shortened adapter socket length = %d, want <= %d", got, unixSocketPathLimit())
	}
	if got := len(layoutB.AdapterSocket); got > unixSocketPathLimit() {
		t.Errorf("shortened adapter socket length = %d, want <= %d", got, unixSocketPathLimit())
	}
}

func TestServeLongAgentIDBindsAdapterSocket(t *testing.T) {
	// Add a nested component so the unshortened 60-byte id would exceed the
	// Unix socket path limit on both Linux and macOS.
	runtimeDir := filepath.Join(shortRuntimeDir(t), strings.Repeat("r", 20))
	agentID := "agent-long-" + strings.Repeat("x", 49)
	if len(agentID) != 60 {
		t.Fatalf("test agent id length = %d, want 60", len(agentID))
	}
	cfg := Config{
		AgentID:              agentID,
		Listen:               "127.0.0.1:0",
		RuntimeDir:           runtimeDir,
		Retention:            Duration(time.Hour),
		ProcessCheckInterval: Duration(50 * time.Millisecond),
		PersistInterval:      Duration(50 * time.Millisecond),
	}
	ep, err := Start(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("start endpoint with long agent id: %v", err)
	}
	defer func() {
		ep.Stop()
		_ = ep.Wait()
	}()
	layout := LayoutFor(runtimeDir, agentID)
	if filepath.Base(layout.AgentDir) == agentID {
		t.Fatalf("long agent directory was not shortened: %s", layout.AgentDir)
	}
	if got := len(layout.AdapterSocket); got > unixSocketPathLimit() {
		t.Fatalf("adapter socket path length = %d, want <= %d", got, unixSocketPathLimit())
	}
	assertPrivateFile(t, layout.AdapterSocket)
	conn, err := net.DialTimeout("unix", layout.AdapterSocket, time.Second)
	if err != nil {
		t.Fatalf("dial adapter socket: %v", err)
	}
	_ = conn.Close()
	for _, dir := range []string{runtimeDir, layout.AgentDir} {
		assertPrivateDir(t, dir)
	}
}

func startSleep(t *testing.T, duration string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("sleep", duration)
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting sleep: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_, _ = cmd.Process.Wait()
	})
	return cmd
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("condition not met before timeout")
}

func TestServePersistenceReloadAndNoSensitiveDataOnDisk(t *testing.T) {
	runtimeDir := shortRuntimeDir(t)
	agent := startSleep(t, "30")
	startToken, err := adapter.ProcessStartTime(agent.Process.Pid)
	if err != nil {
		t.Fatalf("process start time: %v", err)
	}
	cfg := Config{
		AgentID:              "agent-persist",
		Harness:              "generic-wrapper",
		Listen:               "127.0.0.1:0",
		RuntimeDir:           runtimeDir,
		Retention:            Duration(time.Hour),
		PersistInterval:      Duration(50 * time.Millisecond),
		ProcessCheckInterval: Duration(50 * time.Millisecond),
	}
	ep, err := Start(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("start endpoint: %v", err)
	}
	layout := LayoutFor(runtimeDir, cfg.AgentID)

	startedAt := endpoint.FormatTime(time.Now().Add(-time.Minute))
	client := adapter.NewClient(adapter.ClientConfig{
		SocketPath: layout.AdapterSocket,
		Hello: adapter.Hello{
			Adapter:        "test-adapter",
			Version:        "1.0",
			Signals:        []string{adapter.SignalHeartbeat, adapter.SignalProcess, adapter.SignalProgress, adapter.SignalRuntime, adapter.SignalSummary, adapter.SignalWorkItems, adapter.SignalOperator},
			AgentPID:       agent.Process.Pid,
			AgentStart:     startToken,
			AgentStartedAt: startedAt,
		},
	})
	defer client.Close()
	if err := client.Connect(); err != nil {
		t.Fatalf("adapter connect: %v", err)
	}
	step := int64(14)
	total := int64(20)
	if err := client.SendRuntime(adapter.Runtime{
		Harness:        "generic-wrapper",
		HarnessVersion: "1.0",
		Model:          "example-model",
		Host:           "test-host",
		PID:            agent.Process.Pid,
		StartedAt:      startedAt,
		RSSBytes:       123456,
	}); err != nil {
		t.Fatalf("send runtime: %v", err)
	}
	if err := client.SendProgress(adapter.Progress{Phase: "testing", Step: &step, StepsTotal: &total}); err != nil {
		t.Fatalf("send progress: %v", err)
	}
	if err := client.SendSummary("SECRET_SENTINEL_MUST_NOT_REACH_DISK"); err != nil {
		t.Fatalf("send summary: %v", err)
	}
	if err := client.SendWorkItems([]string{"issue#123"}); err != nil {
		t.Fatalf("send work_items: %v", err)
	}
	if err := client.SendOperator("SECRET_OPERATOR"); err != nil {
		t.Fatalf("send operator: %v", err)
	}
	if err := client.SendHeartbeat("busy"); err != nil {
		t.Fatalf("send heartbeat: %v", err)
	}

	waitFor(t, 3*time.Second, func() bool {
		data, err := os.ReadFile(layout.StateFile)
		return err == nil && strings.Contains(string(data), `"phase": "testing"`)
	})

	// Adapter PID is the peer (this test process), separate from the agent PID.
	if got := ep.Store().AdapterPID(); got != os.Getpid() {
		t.Errorf("adapter pid = %d, want test process %d", got, os.Getpid())
	}
	if pid, _ := ep.Store().ProcessIdentity(); pid != agent.Process.Pid {
		t.Errorf("agent pid = %d, want %d", pid, agent.Process.Pid)
	}
	snap := ep.Store().Snapshot()
	if snap.Availability.Effective != endpoint.StateBusy {
		t.Errorf("effective = %q, want busy", snap.Availability.Effective)
	}
	if snap.Runtime.Model != "example-model" || snap.Progress.Phase != "testing" {
		t.Errorf("snapshot before restart = %+v / %+v", snap.Runtime, snap.Progress)
	}

	assertPrivateFile(t, layout.StateFile)
	assertPrivateDir(t, layout.AgentDir)
	raw, err := os.ReadFile(layout.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, forbidden := range []string{"SECRET_SENTINEL", "SECRET_OPERATOR", "sensitive", "conversation_summary"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("state file contains %q: %s", forbidden, text)
		}
	}
	// Ensure JSON is valid and the snapshot has no sensitive block.
	var ps endpoint.PersistedState
	if err := json.Unmarshal(raw, &ps); err != nil {
		t.Fatalf("persisted state JSON: %v", err)
	}
	if strings.Contains(string(raw), `"sensitive"`) {
		t.Errorf("persisted snapshot has sensitive block")
	}

	ep.Stop()
	if err := ep.Wait(); err != nil {
		t.Fatalf("endpoint wait: %v", err)
	}

	// Restart on the same runtime directory and verify non-sensitive state
	// was reloaded.
	ep2, err := Start(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("restart endpoint: %v", err)
	}
	defer func() {
		ep2.Stop()
		_ = ep2.Wait()
	}()
	reloaded := ep2.Store().Snapshot()
	if reloaded.Runtime.Model != "example-model" || reloaded.Runtime.Harness != "generic-wrapper" {
		t.Errorf("reloaded runtime = %+v", reloaded.Runtime)
	}
	if reloaded.Progress.Phase != "testing" || reloaded.Progress.Step == nil || *reloaded.Progress.Step != 14 {
		t.Errorf("reloaded progress = %+v", reloaded.Progress)
	}
	if reloaded.Sensitive != nil {
		t.Errorf("reloaded snapshot has sensitive block")
	}
}

func TestServeExitsAfterGoneAndRetention(t *testing.T) {
	runtimeDir := shortRuntimeDir(t)
	cmd := exec.Command("sh", "-c", "exit 0")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	start, err := adapter.ProcessStartTime(pid)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = cmd.Wait() }()
	cfg := Config{
		AgentID:              "agent-retire",
		Listen:               "127.0.0.1:0",
		RuntimeDir:           runtimeDir,
		Retention:            Duration(200 * time.Millisecond),
		ProcessCheckInterval: Duration(50 * time.Millisecond),
		AgentPID:             pid,
		AgentStart:           start,
	}
	ep, err := Start(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("start endpoint: %v", err)
	}
	addr := ep.Addr()
	done := make(chan error, 1)
	go func() { done <- ep.Wait() }()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("retention wait returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		ep.Stop()
		t.Fatal("endpoint did not exit after gone retention period")
	}
	if conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Errorf("HTTP listener still accepts connections after retention")
	}
	if _, err := os.Stat(LayoutFor(runtimeDir, cfg.AgentID).AdapterSocket); !errors.Is(err, os.ErrNotExist) {
		// Socket should have been removed on clean exit.
		if err == nil {
			t.Errorf("adapter socket still exists after retention exit")
		}
	}
	if _, err := os.Stat(filepath.Join(runtimeDir, "agents", cfg.AgentID, "endpoint.pid")); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			t.Errorf("pid file still exists after retention exit")
		}
	}
}

func TestEndpointExclusiveOwnershipAndIdentityRecord(t *testing.T) {
	runtimeDir := shortRuntimeDir(t)
	cfg := Config{
		AgentID:              "agent-owned",
		Listen:               "127.0.0.1:0",
		RuntimeDir:           runtimeDir,
		Retention:            Duration(time.Hour),
		ProcessCheckInterval: Duration(50 * time.Millisecond),
		PersistInterval:      Duration(50 * time.Millisecond),
	}
	ep, err := Start(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("start endpoint: %v", err)
	}
	layout := LayoutFor(runtimeDir, cfg.AgentID)
	identity, err := ReadIdentityFile(layout)
	if err != nil {
		t.Fatalf("read identity: %v", err)
	}
	startToken, err := adapter.ProcessStartTime(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if identity.AgentID != cfg.AgentID || identity.PID != os.Getpid() || identity.Start != startToken || identity.Address != ep.Addr() {
		t.Fatalf("identity = %+v, want agent=%s pid=%d start=%s addr=%s", identity, cfg.AgentID, os.Getpid(), startToken, ep.Addr())
	}
	assertPrivateFile(t, layout.IdentityFile)
	// A second endpoint for the same agent must fail without disturbing the
	// first endpoint's sockets or listener.
	if ep2, err := Start(context.Background(), cfg, nil); err == nil {
		ep2.Stop()
		_ = ep2.Wait()
		t.Fatal("second endpoint for same agent started")
	}
	if _, err := ReadIdentityFile(layout); err != nil {
		t.Fatalf("first endpoint identity disturbed: %v", err)
	}
	if conn, err := net.DialTimeout("tcp", ep.Addr(), 300*time.Millisecond); err != nil {
		t.Fatalf("first endpoint listener disturbed: %v", err)
	} else {
		_ = conn.Close()
	}
	ep.Stop()
	if err := ep.Wait(); err != nil {
		t.Fatalf("endpoint wait: %v", err)
	}
	ep3, err := Start(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("restart endpoint after stop: %v", err)
	}
	ep3.Stop()
	_ = ep3.Wait()
}

func TestEndpointReconnectRequiresFreshHeartbeat(t *testing.T) {
	runtimeDir := shortRuntimeDir(t)
	agent := startSleep(t, "30")
	startToken, err := adapter.ProcessStartTime(agent.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	ep, err := Start(context.Background(), Config{
		AgentID:              "agent-heartbeat-reconnect",
		Listen:               "127.0.0.1:0",
		RuntimeDir:           runtimeDir,
		Retention:            Duration(time.Hour),
		HangAfter:            Duration(100 * time.Millisecond),
		StaleAfter:           Duration(10 * time.Second),
		LostAfter:            Duration(20 * time.Second),
		ProcessCheckInterval: Duration(30 * time.Millisecond),
		AgentPID:             agent.Process.Pid,
		AgentStart:           startToken,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { ep.Stop(); _ = ep.Wait() }()
	layout := LayoutFor(runtimeDir, "agent-heartbeat-reconnect")
	hello := adapter.Hello{
		Adapter:    "heartbeat-only",
		Signals:    []string{adapter.SignalHeartbeat},
		AgentPID:   agent.Process.Pid,
		AgentStart: startToken,
	}
	c1 := adapter.NewClient(adapter.ClientConfig{SocketPath: layout.AdapterSocket, Hello: hello})
	if err := c1.Connect(); err != nil {
		t.Fatalf("connect c1: %v", err)
	}
	if err := c1.SendHeartbeat("busy"); err != nil {
		t.Fatalf("heartbeat c1: %v", err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return ep.Store().Snapshot().Availability.Effective == endpoint.StateBusy
	})
	// A heartbeat-only busy adapter must never acquire a fabricated hang.
	time.Sleep(350 * time.Millisecond)
	snap := ep.Store().Snapshot()
	if snap.Availability.Effective != endpoint.StateBusy || snap.Availability.HangSuspected {
		t.Fatalf("heartbeat-only after hang window = %+v, want busy without hang", snap.Availability)
	}
	c1.Close()
	c2 := adapter.NewClient(adapter.ClientConfig{SocketPath: layout.AdapterSocket, Hello: hello})
	defer c2.Close()
	if err := c2.Connect(); err != nil {
		t.Fatalf("connect c2: %v", err)
	}
	// The new connection must not reuse the old connection's heartbeat.
	if got := ep.Store().Snapshot().Availability.Effective; got == endpoint.StateBusy || got == endpoint.StateAvailable {
		t.Fatalf("new connection before heartbeat yielded %q", got)
	}
	if err := c2.SendHeartbeat("idle"); err != nil {
		t.Fatalf("heartbeat c2: %v", err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return ep.Store().Snapshot().Availability.Effective == endpoint.StateAvailable
	})
}

func TestSocketReporterCarriesGenericActivityEvidence(t *testing.T) {
	runtimeDir := shortRuntimeDir(t)
	agent := startSleep(t, "30")
	startToken, err := adapter.ProcessStartTime(agent.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	ep, err := Start(context.Background(), Config{
		AgentID:              "agent-report-activity",
		Listen:               "127.0.0.1:0",
		RuntimeDir:           runtimeDir,
		Retention:            Duration(time.Hour),
		HangAfter:            Duration(300 * time.Millisecond),
		StaleAfter:           Duration(5 * time.Second),
		LostAfter:            Duration(10 * time.Second),
		ProcessCheckInterval: Duration(30 * time.Millisecond),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { ep.Stop(); _ = ep.Wait() }()
	layout := LayoutFor(runtimeDir, "agent-report-activity")
	reporter := adapter.NewSocketReporter(adapter.SocketReporterConfig{
		SocketPath: layout.AdapterSocket,
		Signals:    []string{adapter.SignalHeartbeat, adapter.SignalProcess, adapter.SignalRuntime, adapter.SignalActivity},
	})
	// Keep the reporter (and its client connection) reachable until the test
	// finishes; otherwise the GC finalizer can close the socket mid-sleep.
	defer runtime.KeepAlive(reporter)
	startedAt := time.Now()
	if err := reporter.SetProcess(agent.Process.Pid, startToken, startedAt); err != nil {
		t.Fatalf("reporter SetProcess: %v", err)
	}
	deadline := time.Now().Add(900 * time.Millisecond)
	for time.Now().Before(deadline) {
		now := time.Now()
		if err := reporter.Heartbeat(endpoint.Heartbeat{
			At:              now,
			State:           endpoint.ReportedBusy,
			LastOutputAt:    now,
			LastCPUChangeAt: now,
		}); err != nil {
			t.Fatalf("heartbeat: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	snap := ep.Store().Snapshot()
	if snap.Availability.Effective != endpoint.StateBusy || snap.Availability.HangSuspected {
		t.Fatalf("busy generic wrapper with fresh activity = %+v, want busy", snap.Availability)
	}
	// Stop reporting activity while still busy; hang detection must fire.
	time.Sleep(650 * time.Millisecond)
	if snap := ep.Store().Snapshot(); snap.Availability.Effective != endpoint.StateStalled || !snap.Availability.HangSuspected {
		t.Fatalf("busy generic wrapper with stale activity = %+v, want stalled", snap.Availability)
	}
}

func TestAdapterRuntimeIdentityConflictRejectedAndReconnectCannotChangeProcess(t *testing.T) {
	runtimeDir := shortRuntimeDir(t)
	agent := startSleep(t, "30")
	other := startSleep(t, "30")
	startToken, err := adapter.ProcessStartTime(agent.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	ep, err := Start(context.Background(), Config{
		AgentID:              "agent-runtime-conflict",
		Listen:               "127.0.0.1:0",
		RuntimeDir:           runtimeDir,
		Retention:            Duration(time.Hour),
		ProcessCheckInterval: Duration(30 * time.Millisecond),
		AgentPID:             agent.Process.Pid,
		AgentStart:           startToken,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { ep.Stop(); _ = ep.Wait() }()
	layout := LayoutFor(runtimeDir, "agent-runtime-conflict")
	client := adapter.NewClient(adapter.ClientConfig{
		SocketPath: layout.AdapterSocket,
		Hello: adapter.Hello{
			Adapter:    "test",
			Signals:    []string{adapter.SignalHeartbeat, adapter.SignalRuntime},
			AgentPID:   agent.Process.Pid,
			AgentStart: startToken,
		},
	})
	defer client.Close()
	if err := client.Connect(); err != nil {
		t.Fatalf("connect: %v", err)
	}
	expectedStart := ep.Store().Snapshot().Runtime.StartedAt
	if err := client.SendRuntime(adapter.Runtime{PID: other.Process.Pid}); err == nil {
		t.Fatal("runtime message with conflicting PID was accepted")
	} else if _, ok := err.(*adapter.RejectError); !ok {
		t.Fatalf("conflicting PID error type = %T %v", err, err)
	}
	if err := client.SendRuntime(adapter.Runtime{StartedAt: "2001-01-01T00:00:00Z"}); err == nil {
		t.Fatal("runtime message with conflicting start time was accepted")
	} else if _, ok := err.(*adapter.RejectError); !ok {
		t.Fatalf("conflicting start error type = %T %v", err, err)
	}
	if err := client.SendRuntime(adapter.Runtime{PID: agent.Process.Pid, StartedAt: expectedStart, Model: "accepted"}); err != nil {
		t.Fatalf("matching runtime message rejected: %v", err)
	}
	snap := ep.Store().Snapshot()
	if snap.Runtime.PID != agent.Process.Pid || snap.Runtime.StartedAt != expectedStart || snap.Runtime.Model != "accepted" {
		t.Fatalf("runtime after valid message = %+v", snap.Runtime)
	}
	// A reconnect cannot silently change the monitored process.
	bad := adapter.NewClient(adapter.ClientConfig{
		SocketPath: layout.AdapterSocket,
		Hello: adapter.Hello{
			Adapter:    "test",
			Signals:    []string{adapter.SignalHeartbeat},
			AgentPID:   other.Process.Pid,
			AgentStart: mustStart(t, other.Process.Pid),
		},
	})
	if err := bad.Connect(); err == nil {
		bad.Close()
		t.Fatal("reconnect with different monitored process accepted")
	}
	pid, start := ep.Store().ProcessIdentity()
	if pid != agent.Process.Pid || start != startToken {
		t.Fatalf("monitored identity changed: %d/%s", pid, start)
	}
}

func mustStart(t *testing.T, pid int) string {
	t.Helper()
	s, err := adapter.ProcessStartTime(pid)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func startBlockedExitChild(t *testing.T, script string) (*exec.Cmd, func()) {
	t.Helper()
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", script)
	cmd.Stdin = stdinR
	if err := cmd.Start(); err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		t.Fatal(err)
	}
	_ = stdinR.Close()
	release := func() {
		_ = stdinW.Close()
	}
	t.Cleanup(func() {
		_ = stdinW.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	})
	return cmd, release
}

func TestAdapterHelloDeclaredIdentityAlreadyGoneConvergesGone(t *testing.T) {
	runtimeDir := shortRuntimeDir(t)
	cfg := Config{
		AgentID:              "agent-hello-gone",
		Listen:               "127.0.0.1:0",
		RuntimeDir:           runtimeDir,
		Retention:            Duration(time.Hour),
		ProcessCheckInterval: Duration(time.Hour),
	}
	ep, err := Start(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("start endpoint: %v", err)
	}
	defer func() { ep.Stop(); _ = ep.Wait() }()

	child, release := startBlockedExitChild(t, "read line; exit 7")
	pid := child.Process.Pid
	start := mustStart(t, pid)
	release()
	if err := child.Wait(); err != nil {
		if _, ok := err.(*exec.ExitError); !ok {
			t.Fatalf("wait child: %v", err)
		}
	}
	// The child is gone and reaped before hello, and before any periodic
	// process poll has had a chance to observe it.
	layout := LayoutFor(runtimeDir, cfg.AgentID)
	startedAt := time.Now().Add(-time.Second)
	client := adapter.NewClient(adapter.ClientConfig{
		SocketPath: layout.AdapterSocket,
		Hello: adapter.Hello{
			Adapter:        "test",
			Version:        "1",
			Signals:        []string{adapter.SignalHeartbeat, adapter.SignalRuntime},
			AgentPID:       pid,
			AgentStart:     start,
			AgentStartedAt: endpoint.FormatTime(startedAt),
		},
	})
	defer client.Close()
	if err := client.Connect(); err != nil {
		t.Fatalf("hello for already-gone declared identity: %v", err)
	}
	snap := ep.Store().Snapshot()
	if snap.Availability.Effective != endpoint.StateGone || snap.Availability.Process != endpoint.ProcessGone {
		t.Fatalf("declared identity already gone: availability = %+v, want gone", snap.Availability)
	}
	if gotPID, gotStart := ep.Store().ProcessIdentity(); gotPID != pid || gotStart != start {
		t.Fatalf("recorded identity = %d/%q, want %d/%q", gotPID, gotStart, pid, start)
	}
	code := 7
	if err := client.SendRuntime(adapter.Runtime{ExitCode: &code}); err != nil {
		t.Fatalf("send exit metadata after gone: %v", err)
	}
	snap = ep.Store().Snapshot()
	if snap.Availability.Effective != endpoint.StateGone {
		t.Fatalf("availability after exit metadata = %+v, want gone", snap.Availability)
	}
	if snap.Runtime.ExitCode == nil || *snap.Runtime.ExitCode != 7 {
		t.Fatalf("gone runtime exit code = %v, want 7", snap.Runtime.ExitCode)
	}
}

func TestAdapterChildExitsImmediatelyBeforeFirstProcessPoll(t *testing.T) {
	runtimeDir := shortRuntimeDir(t)
	cfg := Config{
		AgentID:              "agent-poll-gone",
		Listen:               "127.0.0.1:0",
		RuntimeDir:           runtimeDir,
		Retention:            Duration(time.Hour),
		ProcessCheckInterval: Duration(time.Hour),
	}
	ep, err := Start(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("start endpoint: %v", err)
	}
	defer func() { ep.Stop(); _ = ep.Wait() }()

	child, release := startBlockedExitChild(t, "read line; exit 7")
	pid := child.Process.Pid
	start := mustStart(t, pid)
	layout := LayoutFor(runtimeDir, cfg.AgentID)
	startedAt := time.Now().Add(-time.Second)
	client := adapter.NewClient(adapter.ClientConfig{
		SocketPath: layout.AdapterSocket,
		Hello: adapter.Hello{
			Adapter:        "test",
			Version:        "1",
			Signals:        []string{adapter.SignalHeartbeat, adapter.SignalRuntime},
			AgentPID:       pid,
			AgentStart:     start,
			AgentStartedAt: endpoint.FormatTime(startedAt),
		},
	})
	defer client.Close()
	if err := client.Connect(); err != nil {
		t.Fatalf("connect while child alive: %v", err)
	}
	snap := ep.Store().Snapshot()
	if snap.Availability.Process != endpoint.ProcessRunning {
		t.Fatalf("verified live process availability = %+v, want process running", snap.Availability)
	}
	if snap.Availability.Effective == endpoint.StateAvailable || snap.Availability.Effective == endpoint.StateBusy {
		t.Fatalf("identity with no heartbeat yielded healthy: %+v", snap.Availability)
	}

	// The child exits immediately before the endpoint's first process poll.
	release()
	if err := child.Wait(); err != nil {
		if _, ok := err.(*exec.ExitError); !ok {
			t.Fatalf("wait child: %v", err)
		}
	}
	code := 7
	if err := client.SendRuntime(adapter.Runtime{ExitCode: &code}); err != nil {
		t.Fatalf("send exit metadata before first poll: %v", err)
	}
	if snap := ep.Store().Snapshot(); snap.Availability.Effective == endpoint.StateGone {
		t.Fatalf("gone before process poll: %+v", snap.Availability)
	}
	ep.checkProcess(time.Now())
	snap = ep.Store().Snapshot()
	if snap.Availability.Effective != endpoint.StateGone || snap.Availability.Process != endpoint.ProcessGone {
		t.Fatalf("after first process poll = %+v, want gone", snap.Availability)
	}
	if snap.Runtime.ExitCode == nil || *snap.Runtime.ExitCode != 7 {
		t.Fatalf("gone exit code = %v, want 7", snap.Runtime.ExitCode)
	}
}

func TestAdapterIdentityLessHelloRejectedInTerminalState(t *testing.T) {
	t.Run("no monitored identity", func(t *testing.T) {
		runtimeDir := shortRuntimeDir(t)
		cfg := Config{
			AgentID:              "agent-terminal-no-identity",
			Listen:               "127.0.0.1:0",
			RuntimeDir:           runtimeDir,
			Retention:            Duration(time.Hour),
			ProcessCheckInterval: Duration(time.Hour),
		}
		ep, err := Start(context.Background(), cfg, nil)
		if err != nil {
			t.Fatalf("start endpoint: %v", err)
		}
		defer func() { ep.Stop(); _ = ep.Wait() }()
		code := 7
		ep.Store().MarkGone(time.Now(), &code, nil)

		layout := LayoutFor(runtimeDir, cfg.AgentID)
		client := adapter.NewClient(adapter.ClientConfig{
			SocketPath: layout.AdapterSocket,
			Hello: adapter.Hello{
				Adapter: "identity-less",
				Signals: []string{adapter.SignalHeartbeat, adapter.SignalRuntime},
			},
		})
		defer client.Close()
		err = client.Connect()
		var rej *adapter.RejectError
		if !errors.As(err, &rej) {
			t.Fatalf("identity-less terminal hello error = %v, want RejectError", err)
		}
		if !strings.Contains(rej.Error(), "agent_pid") {
			t.Fatalf("identity-less terminal hello rejection = %v, want agent_pid reason", rej)
		}
		snap := ep.Store().Snapshot()
		if snap.Availability.Effective != endpoint.StateGone {
			t.Fatalf("terminal state changed after rejected hello: %+v", snap.Availability)
		}
		if snap.Runtime.ExitCode == nil || *snap.Runtime.ExitCode != 7 {
			t.Fatalf("terminal exit code changed after rejected hello: %v", snap.Runtime.ExitCode)
		}
	})

	t.Run("monitored identity", func(t *testing.T) {
		runtimeDir := shortRuntimeDir(t)
		child, release := startBlockedExitChild(t, "read line; exit 7")
		pid := child.Process.Pid
		start := mustStart(t, pid)
		release()
		if err := child.Wait(); err != nil {
			if _, ok := err.(*exec.ExitError); !ok {
				t.Fatalf("wait child: %v", err)
			}
		}
		cfg := Config{
			AgentID:              "agent-terminal-monitored-identity",
			Listen:               "127.0.0.1:0",
			RuntimeDir:           runtimeDir,
			Retention:            Duration(time.Hour),
			ProcessCheckInterval: Duration(time.Hour),
			AgentPID:             pid,
			AgentStart:           start,
		}
		ep, err := Start(context.Background(), cfg, nil)
		if err != nil {
			t.Fatalf("start endpoint: %v", err)
		}
		defer func() { ep.Stop(); _ = ep.Wait() }()
		if gone, _ := ep.Store().IsGone(); !gone {
			t.Fatal("endpoint with already-exited configured agent is not gone")
		}

		layout := LayoutFor(runtimeDir, cfg.AgentID)
		for _, tc := range []struct {
			name   string
			pid    int
			hold   string
			reason string
		}{
			{"identity-less", 0, "", "agent_pid"},
			{"omitted start", pid, "", "agent_start"},
			{"mismatched start", pid, "different-start-token", "agent_start"},
		} {
			client := adapter.NewClient(adapter.ClientConfig{
				SocketPath: layout.AdapterSocket,
				Hello: adapter.Hello{
					Adapter:    "terminal-reconnect",
					Signals:    []string{adapter.SignalHeartbeat, adapter.SignalRuntime},
					AgentPID:   tc.pid,
					AgentStart: tc.hold,
				},
			})
			err := client.Connect()
			client.Close()
			var rej *adapter.RejectError
			if !errors.As(err, &rej) {
				t.Fatalf("%s terminal hello error = %v, want RejectError", tc.name, err)
			}
			if !strings.Contains(rej.Error(), tc.reason) {
				t.Fatalf("%s terminal hello rejection = %v, want %s reason", tc.name, rej, tc.reason)
			}
		}
	})
}

func TestAdapterConflictingExitMetadataRejected(t *testing.T) {
	runtimeDir := shortRuntimeDir(t)
	child, release := startBlockedExitChild(t, "read line; exit 7")
	pid := child.Process.Pid
	start := mustStart(t, pid)
	release()
	if err := child.Wait(); err != nil {
		if _, ok := err.(*exec.ExitError); !ok {
			t.Fatalf("wait child: %v", err)
		}
	}
	cfg := Config{
		AgentID:              "agent-conflicting-exit-metadata",
		Listen:               "127.0.0.1:0",
		RuntimeDir:           runtimeDir,
		Retention:            Duration(time.Hour),
		ProcessCheckInterval: Duration(time.Hour),
		AgentPID:             pid,
		AgentStart:           start,
	}
	ep, err := Start(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("start endpoint: %v", err)
	}
	defer func() { ep.Stop(); _ = ep.Wait() }()
	if gone, _ := ep.Store().IsGone(); !gone {
		t.Fatal("endpoint with already-exited configured agent is not gone")
	}

	layout := LayoutFor(runtimeDir, cfg.AgentID)
	client := adapter.NewClient(adapter.ClientConfig{
		SocketPath: layout.AdapterSocket,
		Hello: adapter.Hello{
			Adapter:    "terminal-runtime",
			Signals:    []string{adapter.SignalHeartbeat, adapter.SignalRuntime},
			AgentPID:   pid,
			AgentStart: start,
		},
	})
	defer client.Close()
	if err := client.Connect(); err != nil {
		t.Fatalf("matching terminal hello: %v", err)
	}

	exit7 := 7
	if err := client.SendRuntime(adapter.Runtime{ExitCode: &exit7}); err != nil {
		t.Fatalf("send initial exit code: %v", err)
	}
	exit9 := 9
	err = client.SendRuntime(adapter.Runtime{ExitCode: &exit9})
	var rej *adapter.RejectError
	if !errors.As(err, &rej) {
		t.Fatalf("conflicting exit code error = %v, want RejectError", err)
	}
	if len(rej.Rejected) == 0 || rej.Rejected[0] != "runtime.exit_code" {
		t.Fatalf("conflicting exit code rejected fields = %v, want runtime.exit_code", rej.Rejected)
	}
	snap := ep.Store().Snapshot()
	if snap.Runtime.ExitCode == nil || *snap.Runtime.ExitCode != 7 {
		t.Fatalf("exit code after conflicting replacement = %v, want 7", snap.Runtime.ExitCode)
	}

	signal15 := 15
	if err := client.SendRuntime(adapter.Runtime{Signal: &signal15}); err != nil {
		t.Fatalf("send initial signal: %v", err)
	}
	signal9 := 9
	err = client.SendRuntime(adapter.Runtime{Signal: &signal9})
	rej = nil
	if !errors.As(err, &rej) {
		t.Fatalf("conflicting signal error = %v, want RejectError", err)
	}
	if len(rej.Rejected) == 0 || rej.Rejected[0] != "runtime.signal" {
		t.Fatalf("conflicting signal rejected fields = %v, want runtime.signal", rej.Rejected)
	}
	snap = ep.Store().Snapshot()
	if snap.Runtime.ExitCode == nil || *snap.Runtime.ExitCode != 7 {
		t.Fatalf("exit code after conflicting signal = %v, want 7", snap.Runtime.ExitCode)
	}
	if snap.Runtime.Signal == nil || *snap.Runtime.Signal != 15 {
		t.Fatalf("signal after conflicting replacement = %v, want 15", snap.Runtime.Signal)
	}
}

func TestPersistStateThrottleImmediateCoalesceFinalAndRetry(t *testing.T) {
	base := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	clock := base
	store := endpoint.NewStore(endpoint.Config{AgentID: "agent-persist-throttle", Now: func() time.Time { return clock }})
	store.SetProcess(42, "start-42", base)
	store.ObserveProcess(endpoint.ProcessObservationAlive, "start-42", base)
	store.Heartbeat(endpoint.Heartbeat{At: base, State: endpoint.ReportedBusy, LastOutputAt: base, LastCPUChangeAt: base})
	statePath := filepath.Join(t.TempDir(), "state.json")
	e := &Endpoint{
		cfg:    Config{StateFile: statePath},
		store:  store,
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		now:    func() time.Time { return clock },
	}
	read := func() string {
		data, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatalf("read state file: %v", err)
		}
		return string(data)
	}
	// The first write happens immediately, even before any future change.
	e.persistState(5*time.Second, false)
	if !strings.Contains(read(), `"agent_id": "agent-persist-throttle"`) {
		t.Fatalf("initial state was not persisted immediately: %s", read())
	}
	// Changes inside the throttle interval are coalesced.
	store.SetProgress(endpoint.Progress{Phase: "first"})
	clock = base.Add(time.Second)
	e.persistState(5*time.Second, false)
	if strings.Contains(read(), `"phase": "first"`) {
		t.Fatal("write bypassed throttle interval")
	}
	store.SetProgress(endpoint.Progress{Phase: "second"})
	clock = base.Add(2 * time.Second)
	e.persistState(5*time.Second, false)
	if strings.Contains(read(), `"phase": "second"`) {
		t.Fatal("second write bypassed throttle interval")
	}
	clock = base.Add(6 * time.Second)
	e.persistState(5*time.Second, false)
	if !strings.Contains(read(), `"phase": "second"`) {
		t.Fatalf("coalesced latest state not written after interval: %s", read())
	}
	// Shutdown inside the interval also honors the throttle.
	store.SetProgress(endpoint.Progress{Phase: "final-inside"})
	clock = base.Add(7 * time.Second)
	e.persistState(5*time.Second, true)
	if strings.Contains(read(), `"final-inside"`) {
		t.Fatal("final write bypassed throttle interval")
	}
	clock = base.Add(11 * time.Second)
	e.persistState(5*time.Second, true)
	if !strings.Contains(read(), `"phase": "final-inside"`) {
		t.Fatal("final write after interval did not persist latest state")
	}

	// A failed write is not recorded as persisted, so the next attempt retries
	// immediately without waiting for the interval.
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	store2 := endpoint.NewStore(endpoint.Config{AgentID: "agent-retry", Now: func() time.Time { return base }})
	e2 := &Endpoint{
		cfg:    Config{StateFile: filepath.Join(blocker, "state.json")},
		store:  store2,
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		now:    func() time.Time { return base },
	}
	e2.persistState(5*time.Second, false)
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(blocker, 0o700); err != nil {
		t.Fatal(err)
	}
	e2.persistState(5*time.Second, false)
	if data, err := os.ReadFile(filepath.Join(blocker, "state.json")); err != nil || !strings.Contains(string(data), "agent-retry") {
		t.Fatalf("failed write was not retried immediately: err=%v data=%s", err, data)
	}
}

func TestRemoteStoreConcurrentSnapshotNoTimeoutMutation(t *testing.T) {
	runtimeDir := shortRuntimeDir(t)
	ep, err := Start(context.Background(), Config{
		AgentID:              "agent-remote-concurrent",
		Listen:               "127.0.0.1:0",
		RuntimeDir:           runtimeDir,
		Retention:            Duration(time.Hour),
		ProcessCheckInterval: Duration(50 * time.Millisecond),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { ep.Stop(); _ = ep.Wait() }()
	layout := LayoutFor(runtimeDir, "agent-remote-concurrent")
	r := &remoteStore{agentID: "agent-remote-concurrent", socket: layout.StatusSocket}
	var wg sync.WaitGroup
	errCh := make(chan string, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			snap := r.Snapshot()
			if snap.AgentID != "agent-remote-concurrent" {
				errCh <- snap.AgentID
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for id := range errCh {
		t.Fatalf("unexpected snapshot agent id %q", id)
	}
}
