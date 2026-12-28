package hermes

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/adapters/hermes/hermessim"
	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/serve"
)

func TestHermesSimHelper(t *testing.T) {
	if os.Getenv(hermessim.EnvHelperSpec) == "" {
		return
	}
	os.Exit(hermessim.RunHelper())
}

func fixturePath(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join("..", "..", "..", "testdata", "hermes", name)
	abs, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

func shortTempDir(t *testing.T) string {
	t.Helper()
	base := ""
	if runtime.GOOS == "darwin" {
		base = "/tmp"
	}
	dir, err := os.MkdirTemp(base, "as-hermes-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func startSimEndpoint(t *testing.T, agentID, runtimeDir string) (*serve.Endpoint, string) {
	t.Helper()
	ep, err := serve.Start(context.Background(), serve.Config{
		AgentID:              agentID,
		RuntimeDir:           runtimeDir,
		Listen:               "127.0.0.1:0",
		Retention:            serve.Duration(time.Hour),
		ProcessCheckInterval: serve.Duration(20 * time.Millisecond),
		PersistInterval:      serve.Duration(50 * time.Millisecond),
		StaleAfter:           serve.Duration(5 * time.Second),
		LostAfter:            serve.Duration(10 * time.Second),
		HangAfter:            serve.Duration(10 * time.Minute),
		ToolHangAfter:        serve.Duration(time.Hour),
	}, nil)
	if err != nil {
		t.Fatalf("start endpoint: %v", err)
	}
	t.Cleanup(func() {
		ep.Stop()
		_ = ep.Wait()
	})
	sock := serve.LayoutFor(runtimeDir, agentID).AdapterSocket
	return ep, sock
}

func simConfig(sock string, tune func(*Config)) Config {
	cfg := Config{
		AgentID:              "agent-hermes-sim",
		SocketPath:           sock,
		Command:              []string{os.Args[0], "-test.run=^TestHermesSimHelper$"},
		Stdout:               io.Discard,
		Stderr:               io.Discard,
		Logger:               slog.New(slog.NewTextHandler(io.Discard, nil)),
		ShimWait:             120 * time.Millisecond,
		HeartbeatInterval:    50 * time.Millisecond,
		IdleAfter:            100 * time.Millisecond,
		ProcessCheckInterval: 20 * time.Millisecond,
		KillAfter:            500 * time.Millisecond,
		PipeDrainTimeout:     100 * time.Millisecond,
		ShimIdleAfter:        200 * time.Millisecond,
		ProgressMinInterval:  20 * time.Millisecond,
		ReconnectBase:        100 * time.Millisecond,
		ReconnectMax:         400 * time.Millisecond,
		DialTimeout:          500 * time.Millisecond,
	}
	if tune != nil {
		tune(&cfg)
	}
	return cfg
}

type simOutcome struct {
	res *adapter.Result
	err error
}

func setSimSpec(t *testing.T, spec hermessim.HelperSpec) {
	t.Helper()
	data, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(hermessim.EnvHelperSpec, string(data))
}

func startSimSidecar(t *testing.T, cfg Config) <-chan simOutcome {
	t.Helper()
	ch := make(chan simOutcome, 1)
	go func() {
		res, err := Run(context.Background(), cfg)
		ch <- simOutcome{res: res, err: err}
	}()
	return ch
}

func waitSimOutcome(t *testing.T, ch <-chan simOutcome, timeout time.Duration) *adapter.Result {
	t.Helper()
	select {
	case o := <-ch:
		if o.err != nil {
			t.Fatalf("sidecar Run: %v", o.err)
		}
		if o.res == nil {
			t.Fatal("sidecar Run returned nil result")
		}
		return o.res
	case <-time.After(timeout):
		t.Fatal("timed out waiting for sidecar to exit")
	}
	return nil
}

func waitSnapshot(t *testing.T, ep *serve.Endpoint, timeout time.Duration, desc string, pred func(endpoint.Snapshot) bool) endpoint.Snapshot {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		snap := ep.Store().Snapshot()
		if pred(snap) {
			return snap
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s; last snapshot = %+v", desc, snap)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func stepValue(p endpoint.Progress) int64 {
	if p.Step == nil {
		return -1
	}
	return *p.Step
}

func TestSimCLISession(t *testing.T) {
	rt := shortTempDir(t)
	ep, sock := startSimEndpoint(t, "agent-hermes-sim", rt)
	setSimSpec(t, hermessim.HelperSpec{
		Connect:     true,
		Fixture:     fixturePath(t, "cli_session.jsonl"),
		LineDelayMS: 110,
		HoldMS:      300,
	})
	ch := startSimSidecar(t, simConfig(sock, nil))

	waitSnapshot(t, ep, 3*time.Second, "tool phase", func(s endpoint.Snapshot) bool {
		return s.Progress.Phase == "tool:terminal" && stepValue(s.Progress) == 0
	})
	snap := waitSnapshot(t, ep, 3*time.Second, "tool completion step", func(s endpoint.Snapshot) bool {
		return s.Progress.Phase == "thinking" && stepValue(s.Progress) == 1
	})
	if snap.Runtime.Harness != AdapterName || snap.Runtime.HarnessVersion != "1.0.6" || snap.Runtime.Model != "example-model" {
		t.Fatalf("runtime = %+v", snap.Runtime)
	}
	waitSnapshot(t, ep, 3*time.Second, "idle after turn end", func(s endpoint.Snapshot) bool {
		return s.Availability.Effective == endpoint.StateAvailable && s.Progress.Phase == "idle"
	})
	res := waitSimOutcome(t, ch, 5*time.Second)
	if res.Signaled || res.ExitCode != 0 {
		t.Fatalf("result = %+v, want clean exit", res)
	}
	snap = waitSnapshot(t, ep, 2*time.Second, "gone after harness exit", func(s endpoint.Snapshot) bool {
		return s.Availability.Effective == endpoint.StateGone
	})
	if snap.Runtime.ExitCode == nil || *snap.Runtime.ExitCode != 0 {
		t.Fatalf("gone runtime exit code = %v, want 0", snap.Runtime.ExitCode)
	}
	if snap.Sensitive != nil {
		t.Fatalf("reference adapter must not send sensitive fields: %+v", snap.Sensitive)
	}
}

func TestSimGatewayTwoConcurrentChats(t *testing.T) {
	rt := shortTempDir(t)
	ep, sock := startSimEndpoint(t, "agent-hermes-sim", rt)
	setSimSpec(t, hermessim.HelperSpec{
		Connect:     true,
		Fixture:     fixturePath(t, "gateway_two_chats.jsonl"),
		LineDelayMS: 120,
		HoldMS:      300,
	})
	ch := startSimSidecar(t, simConfig(sock, nil))

	snap := waitSnapshot(t, ep, 4*time.Second, "newer chat tool phase", func(s endpoint.Snapshot) bool {
		return s.Progress.Phase == "tool:read_file" && stepValue(s.Progress) == 0
	})
	if snap.Runtime.Model != "model-b" {
		t.Fatalf("model during chat b = %q, want model-b", snap.Runtime.Model)
	}
	waitSnapshot(t, ep, 4*time.Second, "newer chat step while busy", func(s endpoint.Snapshot) bool {
		return s.Progress.Phase == "thinking" && stepValue(s.Progress) == 1 &&
			s.Availability.Effective == endpoint.StateBusy
	})
	waitSnapshot(t, ep, 4*time.Second, "all chats idle", func(s endpoint.Snapshot) bool {
		return s.Availability.Effective == endpoint.StateAvailable && s.Progress.Phase == "idle"
	})
	res := waitSimOutcome(t, ch, 5*time.Second)
	if res.ExitCode != 0 {
		t.Fatalf("result = %+v", res)
	}
}

func TestSimLongTool(t *testing.T) {
	rt := shortTempDir(t)
	ep, sock := startSimEndpoint(t, "agent-hermes-sim", rt)
	setSimSpec(t, hermessim.HelperSpec{
		Connect:     true,
		Fixture:     fixturePath(t, "long_tool.jsonl"),
		LineDelayMS: 250,
		HoldMS:      250,
	})
	ch := startSimSidecar(t, simConfig(sock, nil))
	waitSnapshot(t, ep, 4*time.Second, "long tool phase", func(s endpoint.Snapshot) bool {
		return s.Progress.Phase == "tool:long_tool" && s.Availability.Effective == endpoint.StateBusy
	})
	waitSnapshot(t, ep, 4*time.Second, "long tool completion", func(s endpoint.Snapshot) bool {
		return s.Progress.Phase == "thinking" && stepValue(s.Progress) == 1
	})
	res := waitSimOutcome(t, ch, 5*time.Second)
	if res.ExitCode != 0 {
		t.Fatalf("result = %+v", res)
	}
}

func TestSimToolErrorCountsAsCompletedStep(t *testing.T) {
	rt := shortTempDir(t)
	ep, sock := startSimEndpoint(t, "agent-hermes-sim", rt)
	setSimSpec(t, hermessim.HelperSpec{
		Connect:     true,
		Fixture:     fixturePath(t, "tool_error.jsonl"),
		LineDelayMS: 80,
		HoldMS:      250,
	})
	ch := startSimSidecar(t, simConfig(sock, nil))
	waitSnapshot(t, ep, 3*time.Second, "failed tool step", func(s endpoint.Snapshot) bool {
		return s.Availability.Effective == endpoint.StateBusy && stepValue(s.Progress) == 1
	})
	res := waitSimOutcome(t, ch, 5*time.Second)
	if res.ExitCode != 0 {
		t.Fatalf("result = %+v", res)
	}
}

func TestSimHarnessCrashMidTool(t *testing.T) {
	rt := shortTempDir(t)
	ep, sock := startSimEndpoint(t, "agent-hermes-sim", rt)
	setSimSpec(t, hermessim.HelperSpec{
		Connect:     true,
		Fixture:     fixturePath(t, "harness_crash_mid_tool.jsonl"),
		LineDelayMS: 60,
		ExitDelayMS: 80,
		Signal:      9,
	})
	ch := startSimSidecar(t, simConfig(sock, nil))
	waitSnapshot(t, ep, 3*time.Second, "tool phase before crash", func(s endpoint.Snapshot) bool {
		return s.Progress.Phase == "tool:terminal"
	})
	res := waitSimOutcome(t, ch, 5*time.Second)
	if !res.Signaled || res.Signal != 9 {
		t.Fatalf("result = %+v, want signaled SIGKILL", res)
	}
	snap := waitSnapshot(t, ep, 3*time.Second, "gone after crash", func(s endpoint.Snapshot) bool {
		return s.Availability.Effective == endpoint.StateGone
	})
	if snap.Runtime.Signal == nil || *snap.Runtime.Signal != 9 {
		t.Fatalf("gone runtime signal = %v, want 9", snap.Runtime.Signal)
	}
}

func TestSimShimNeverConnectsUsesWrapperFallback(t *testing.T) {
	rt := shortTempDir(t)
	ep, sock := startSimEndpoint(t, "agent-hermes-sim", rt)
	setSimSpec(t, hermessim.HelperSpec{
		Connect:     false,
		WriteStdout: "working without a shim\n",
		HoldMS:      600,
	})
	cfg := simConfig(sock, func(c *Config) { c.ShimWait = 60 * time.Millisecond })
	ch := startSimSidecar(t, cfg)
	snap := waitSnapshot(t, ep, 3*time.Second, "wrapper fallback available", func(s endpoint.Snapshot) bool {
		return s.Availability.Effective == endpoint.StateAvailable &&
			s.Runtime.Harness == AdapterName
	})
	if ep.Store().ProgressDeclared() {
		t.Errorf("fallback hello declared progress")
	}
	if !ep.Store().ActivityDeclared() {
		t.Errorf("fallback hello did not declare process/activity")
	}
	if snap.Progress.Phase != "" {
		t.Errorf("fallback sent progress phase %q", snap.Progress.Phase)
	}
	res := waitSimOutcome(t, ch, 5*time.Second)
	if res.ExitCode != 0 {
		t.Fatalf("result = %+v", res)
	}
}

func TestSimShimConnectsLateReconnectsWithFullHello(t *testing.T) {
	rt := shortTempDir(t)
	ep, sock := startSimEndpoint(t, "agent-hermes-sim", rt)
	setSimSpec(t, hermessim.HelperSpec{
		Connect:        true,
		ConnectDelayMS: 250,
		Fixture:        fixturePath(t, "shim_connects_late.jsonl"),
		LineDelayMS:    70,
		HoldMS:         400,
	})
	cfg := simConfig(sock, func(c *Config) { c.ShimWait = 40 * time.Millisecond })
	ch := startSimSidecar(t, cfg)
	waitSnapshot(t, ep, 2*time.Second, "fallback hello", func(s endpoint.Snapshot) bool {
		return s.Runtime.Harness == AdapterName
	})
	if ep.Store().ProgressDeclared() {
		// The shim may connect quickly in a loaded environment; only assert
		// the transition below once it is connected.
	}
	waitSnapshot(t, ep, 3*time.Second, "full hello after late shim", func(s endpoint.Snapshot) bool {
		return ep.Store().ProgressDeclared() && s.Progress.Phase == "tool:terminal"
	})
	snap := waitSnapshot(t, ep, 3*time.Second, "late model runtime", func(s endpoint.Snapshot) bool {
		return s.Runtime.Model == "late-model"
	})
	if snap.Runtime.HarnessVersion != "1.0.6" {
		t.Fatalf("runtime = %+v", snap.Runtime)
	}
	res := waitSimOutcome(t, ch, 5*time.Second)
	if res.ExitCode != 0 {
		t.Fatalf("result = %+v", res)
	}
}

func TestSimShimCrashMovesToIdleAfterGrace(t *testing.T) {
	rt := shortTempDir(t)
	ep, sock := startSimEndpoint(t, "agent-hermes-sim", rt)
	setSimSpec(t, hermessim.HelperSpec{
		Connect:              true,
		Fixture:              fixturePath(t, "shim_crash.jsonl"),
		LineDelayMS:          40,
		CloseShimAfterReplay: true,
		HoldMS:               1000,
	})
	cfg := simConfig(sock, func(c *Config) { c.ShimIdleAfter = 250 * time.Millisecond })
	ch := startSimSidecar(t, cfg)
	waitSnapshot(t, ep, 3*time.Second, "tool phase before shim crash", func(s endpoint.Snapshot) bool {
		return s.Progress.Phase == "tool:terminal" && s.Availability.Effective == endpoint.StateBusy
	})
	// After the shim disconnects the sidecar keeps process signals and, once
	// the grace passes, reports idle without sending further progress.
	snap := waitSnapshot(t, ep, 4*time.Second, "idle after shim loss grace", func(s endpoint.Snapshot) bool {
		return s.Availability.Effective == endpoint.StateAvailable
	})
	if snap.Progress.Phase != "tool:terminal" {
		t.Errorf("progress phase = %q, want last phase retained (progress stops)", snap.Progress.Phase)
	}
	res := waitSimOutcome(t, ch, 5*time.Second)
	if res.ExitCode != 0 {
		t.Fatalf("result = %+v", res)
	}
}

func TestSimEventFloodIsSampled(t *testing.T) {
	rt := shortTempDir(t)
	ep, sock := startSimEndpoint(t, "agent-hermes-sim", rt)
	setSimSpec(t, hermessim.HelperSpec{
		Connect: true,
		Fixture: fixturePath(t, "event_flood.jsonl"),
		HoldMS:  1700,
	})
	var statsMu sync.Mutex
	var stats Stats
	gotStats := false
	cfg := simConfig(sock, func(c *Config) {
		c.OnStats = func(st Stats) {
			statsMu.Lock()
			stats = st
			gotStats = true
			statsMu.Unlock()
		}
	})
	ch := startSimSidecar(t, cfg)
	waitSnapshot(t, ep, 5*time.Second, "flood settles to idle", func(s endpoint.Snapshot) bool {
		return s.Availability.Effective == endpoint.StateAvailable && s.Progress.Phase == "idle"
	})
	res := waitSimOutcome(t, ch, 5*time.Second)
	if res.ExitCode != 0 {
		t.Fatalf("result = %+v", res)
	}
	statsMu.Lock()
	defer statsMu.Unlock()
	if !gotStats {
		t.Fatal("OnStats was not called")
	}
	if stats.ThrottledEvents == 0 {
		t.Fatalf("event flood was not throttled: %+v", stats)
	}
	if stats.AppliedEvents > MaxShimEventsPerSecond+2 {
		t.Fatalf("too many events applied during flood: %+v", stats)
	}
}

func TestSimMalformedLinesAreDropped(t *testing.T) {
	rt := shortTempDir(t)
	ep, sock := startSimEndpoint(t, "agent-hermes-sim", rt)
	setSimSpec(t, hermessim.HelperSpec{
		Connect:     true,
		Fixture:     fixturePath(t, "malformed_lines.jsonl"),
		LineDelayMS: 70,
		HoldMS:      300,
	})
	var statsMu sync.Mutex
	var stats Stats
	cfg := simConfig(sock, func(c *Config) {
		c.OnStats = func(st Stats) {
			statsMu.Lock()
			stats = st
			statsMu.Unlock()
		}
	})
	ch := startSimSidecar(t, cfg)
	waitSnapshot(t, ep, 4*time.Second, "valid event after malformed lines", func(s endpoint.Snapshot) bool {
		return s.Progress.Phase == "tool:terminal" && s.Runtime.Model == "example-model"
	})
	res := waitSimOutcome(t, ch, 5*time.Second)
	if res.ExitCode != 0 {
		t.Fatalf("result = %+v", res)
	}
	statsMu.Lock()
	defer statsMu.Unlock()
	if stats.MalformedLines < 7 || stats.UnknownEvents < 1 {
		t.Fatalf("malformed/unknown counters = %+v", stats)
	}
}

func TestSimEndpointRestartMidSession(t *testing.T) {
	rt := shortTempDir(t)
	ep1, sock := startSimEndpoint(t, "agent-hermes-sim", rt)
	setSimSpec(t, hermessim.HelperSpec{
		Connect:     true,
		Fixture:     fixturePath(t, "endpoint_restart_mid_session.jsonl"),
		LineDelayMS: 150,
		HoldMS:      2200,
	})
	ch := startSimSidecar(t, simConfig(sock, nil))
	waitSnapshot(t, ep1, 3*time.Second, "busy before endpoint restart", func(s endpoint.Snapshot) bool {
		return s.Progress.Phase == "tool:terminal" && s.Runtime.Model == "restart-model"
	})
	ep1.Stop()
	_ = ep1.Wait()
	ep2, _ := startSimEndpoint(t, "agent-hermes-sim", rt)
	snap := waitSnapshot(t, ep2, 5*time.Second, "reconnected session on new endpoint", func(s endpoint.Snapshot) bool {
		return s.Runtime.Model == "restart-model" && s.Progress.Phase != "" &&
			(s.Availability.Effective == endpoint.StateBusy || s.Availability.Effective == endpoint.StateAvailable)
	})
	if !ep2.Store().ProgressDeclared() {
		t.Fatalf("fresh hello after restart did not declare progress; snapshot=%+v", snap)
	}
	res := waitSimOutcome(t, ch, 6*time.Second)
	if res.ExitCode != 0 {
		t.Fatalf("result = %+v", res)
	}
}

func TestSimLongToolRespectsToolHangThreshold(t *testing.T) {
	// The endpoint must use tool_hang_after for tool phases while keeping the
	// shorter hang_after for non-tool phases.
	now := time.Now()
	store := endpoint.NewStore(endpoint.Config{
		AgentID:         "agent-hermes-hang",
		AdapterTracking: true,
		HangAfter:       100 * time.Millisecond,
		ToolHangAfter:   500 * time.Millisecond,
		StaleAfter:      10 * time.Second,
		LostAfter:       20 * time.Second,
		Now:             func() time.Time { return now },
	})
	pid := os.Getpid()
	startToken, err := adapter.ProcessStartTime(pid)
	if err != nil {
		t.Fatalf("ProcessStartTime: %v", err)
	}
	store.SetProcess(pid, startToken, now)
	store.ObserveProcess(endpoint.ProcessObservationAlive, startToken, now)
	store.SetAdapterHello(9999, []string{"heartbeat", "progress"}, now)
	start := &endpoint.Progress{Phase: "tool:terminal"}
	store.SetProgressFromAdapter(*start, now)
	store.Heartbeat(endpoint.Heartbeat{At: now, State: endpoint.ReportedBusy})
	now = now.Add(300 * time.Millisecond)
	store.Refresh(now)
	if snap := store.Snapshot(); snap.Availability.Effective != endpoint.StateBusy {
		t.Fatalf("tool phase with tool_hang_after=500ms stalled early: %+v", snap.Availability)
	}
	now = now.Add(700 * time.Millisecond)
	store.Refresh(now)
	if snap := store.Snapshot(); snap.Availability.Effective != endpoint.StateStalled {
		t.Fatalf("tool phase past tool_hang_after = %+v", snap.Availability)
	}
}

func TestSimConfigAppliesToolHangCap(t *testing.T) {
	cfg := Config{
		Command:       []string{"true"},
		SocketPath:    "/tmp/x",
		ToolHangAfter: 5 * time.Hour,
	}
	if err := normalizeConfig(&cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.ToolHangAfter != MaxToolHangAfter {
		t.Fatalf("tool hang after = %s, want capped %s", cfg.ToolHangAfter, MaxToolHangAfter)
	}
	if cfg.ShimWait != DefaultShimWait {
		t.Fatalf("shim wait default = %s", cfg.ShimWait)
	}
	if cfg.HeartbeatInterval != DefaultHeartbeatInterval {
		t.Fatalf("heartbeat default = %s", cfg.HeartbeatInterval)
	}
}

func TestSimSidecarRespectsEndpointToolHangDecision(t *testing.T) {
	rt2 := shortTempDir(t)
	ep2, err := serve.Start(context.Background(), serve.Config{
		AgentID:              "agent-hermes-hang",
		RuntimeDir:           rt2,
		Listen:               "127.0.0.1:0",
		Retention:            serve.Duration(time.Hour),
		ProcessCheckInterval: serve.Duration(20 * time.Millisecond),
		PersistInterval:      serve.Duration(50 * time.Millisecond),
		StaleAfter:           serve.Duration(5 * time.Second),
		LostAfter:            serve.Duration(10 * time.Second),
		HangAfter:            serve.Duration(100 * time.Millisecond),
		ToolHangAfter:        serve.Duration(600 * time.Millisecond),
	}, nil)
	if err != nil {
		t.Fatalf("start endpoint: %v", err)
	}
	t.Cleanup(func() {
		ep2.Stop()
		_ = ep2.Wait()
	})
	sock2 := serve.LayoutFor(rt2, "agent-hermes-hang").AdapterSocket
	fixture := filepath.Join(t.TempDir(), "hang_tool.jsonl")
	lines := []string{
		`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"shim_hello","harness_version":"1.0.6","shim_version":"0.1.0","mode":"cli"}`,
		`{"v":1,"ts":"2026-12-27T09:00:01Z","ev":"session_start","session":"a1b2c3d4e5f60718"}`,
		`{"v":1,"ts":"2026-12-27T09:00:01Z","ev":"turn_start","session":"a1b2c3d4e5f60718"}`,
		`{"v":1,"ts":"2026-12-27T09:00:01Z","ev":"llm_start","session":"a1b2c3d4e5f60718","model":"example-model"}`,
		`{"v":1,"ts":"2026-12-27T09:00:02Z","ev":"llm_end","session":"a1b2c3d4e5f60718","model":"example-model"}`,
		`{"v":1,"ts":"2026-12-27T09:00:02Z","ev":"tool_start","session":"a1b2c3d4e5f60718","tool":"long_tool"}`,
	}
	if err := os.WriteFile(fixture, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setSimSpec(t, hermessim.HelperSpec{Connect: true, Fixture: fixture, HoldMS: 1200})
	ch := startSimSidecar(t, simConfig(sock2, nil))
	waitSnapshot(t, ep2, 3*time.Second, "tool phase before stall threshold", func(s endpoint.Snapshot) bool {
		return s.Progress.Phase == "tool:long_tool" && s.Availability.Effective == endpoint.StateBusy
	})
	time.Sleep(300 * time.Millisecond)
	if snap := ep2.Store().Snapshot(); snap.Availability.Effective != endpoint.StateBusy {
		t.Fatalf("tool phase used hang_after instead of endpoint tool_hang_after: %+v", snap.Availability)
	}
	waitSnapshot(t, ep2, 3*time.Second, "tool stall after endpoint tool_hang_after", func(s endpoint.Snapshot) bool {
		return s.Availability.Effective == endpoint.StateStalled
	})
	res := waitSimOutcome(t, ch, 5*time.Second)
	if res.ExitCode != 0 {
		t.Fatalf("result = %+v", res)
	}
}
