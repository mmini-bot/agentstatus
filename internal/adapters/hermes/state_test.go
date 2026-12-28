package hermes

import (
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"
)

func newTestSidecar() *Sidecar {
	cfg := Config{
		ShimWait:             time.Millisecond,
		HeartbeatInterval:    time.Second,
		IdleAfter:            5 * time.Second,
		ProcessCheckInterval: time.Second,
		ShimIdleAfter:        30 * time.Second,
		ReconnectBase:        time.Second,
		ReconnectMax:         30 * time.Second,
	}
	_ = normalizeConfig(&cfg)
	if cfg.SocketPath == "" && cfg.Register == nil {
		cfg.SocketPath = "/tmp/unused"
	}
	cfg.Command = []string{"true"}
	_ = normalizeConfig(&cfg)
	return &Sidecar{
		cfg:      cfg,
		log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		activity: newActivityTracker(time.Time{}),
		sessions: make(map[string]*sessionState),
		rejLog:   make(map[string]time.Time),
		wakeCh:   make(chan struct{}, 1),
	}
}

func TestEventTableMappingAndProgress(t *testing.T) {
	s := newTestSidecar()
	now := time.Unix(1000, 0)
	events := []Event{
		{Ev: EvShimHello, HarnessVersion: "1.0.6", ShimVersion: "0.1.0", Mode: "cli"},
		{Ev: EvSessionStart, Session: "s1"},
		{Ev: EvLLMStart, Session: "s1", Model: "model-a"},
	}
	for _, ev := range events {
		s.mu.Lock()
		s.applyEventLocked(ev)
		p := s.progressSnapshotLocked()
		s.mu.Unlock()
		if ev.Ev == EvSessionStart && p.State != "busy" {
			t.Fatalf("session_start state = %q, want busy", p.State)
		}
		if ev.Ev == EvLLMStart && p.Phase != "thinking" {
			t.Fatalf("llm_start phase = %q, want thinking", p.Phase)
		}
	}
	s.mu.Lock()
	s.applyEventLocked(Event{Ev: EvToolStart, Session: "s1", Tool: "Terminal"})
	if p := s.progressSnapshotLocked(); p.Phase != "tool:terminal" || p.Step != 0 {
		t.Fatalf("tool_start progress = %+v", p)
	}
	s.applyEventLocked(Event{Ev: EvToolEnd, Session: "s1", Tool: "Terminal"})
	if p := s.progressSnapshotLocked(); p.Phase != "thinking" || p.Step != 1 {
		t.Fatalf("tool_end progress = %+v", p)
	}
	s.applyEventLocked(Event{Ev: EvTurnEnd, Session: "s1"})
	if p := s.progressSnapshotLocked(); p.Phase != "idle" || p.State != "idle" || p.Step != 0 {
		t.Fatalf("turn_end progress = %+v", p)
	}
	hv, model, mode := s.harnessVersion, s.model, s.mode
	s.mu.Unlock()
	if hv != "1.0.6" || model != "model-a" || mode != "cli" {
		t.Fatalf("runtime snapshot = %q %q %q", hv, model, mode)
	}
	if got := s.heartbeatState(now); got != "idle" {
		t.Fatalf("idle heartbeat state = %q", got)
	}
}

func TestGatewayMultiTurnProgressDescribesMostRecentOpenTurn(t *testing.T) {
	s := newTestSidecar()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ev := range []Event{
		{Ev: EvSessionStart, Session: "a"},
		{Ev: EvTurnStart, Session: "a"},
		{Ev: EvLLMStart, Session: "a", Model: "model-a"},
		{Ev: EvSessionStart, Session: "b"},
		{Ev: EvTurnStart, Session: "b"},
		{Ev: EvLLMStart, Session: "b", Model: "model-b"},
	} {
		s.applyEventLocked(ev)
	}
	if p := s.progressSnapshotLocked(); p.Phase != "thinking" || p.State != "busy" {
		t.Fatalf("two open turns progress = %+v", p)
	}
	// A tool in the older turn must not replace the newer turn's progress.
	s.applyEventLocked(Event{Ev: EvToolStart, Session: "a", Tool: "terminal"})
	if p := s.progressSnapshotLocked(); p.Phase != "thinking" {
		t.Fatalf("older turn tool changed progress: %+v", p)
	}
	s.applyEventLocked(Event{Ev: EvToolEnd, Session: "a", Tool: "terminal"})
	s.applyEventLocked(Event{Ev: EvToolStart, Session: "b", Tool: "read_file"})
	if p := s.progressSnapshotLocked(); p.Phase != "tool:read_file" || p.Step != 0 {
		t.Fatalf("newer turn tool progress = %+v", p)
	}
	s.applyEventLocked(Event{Ev: EvToolEnd, Session: "b", Tool: "read_file"})
	if p := s.progressSnapshotLocked(); p.Step != 1 {
		t.Fatalf("newer turn step = %+v", p)
	}
	s.applyEventLocked(Event{Ev: EvTurnEnd, Session: "b"})
	// Turn a is now the most recent open turn; it completed one tool.
	if p := s.progressSnapshotLocked(); p.Phase != "thinking" || p.Step != 1 || p.State != "busy" {
		t.Fatalf("after b closed progress = %+v", p)
	}
	s.applyEventLocked(Event{Ev: EvTurnEnd, Session: "a"})
	if p := s.progressSnapshotLocked(); p.Phase != "idle" || p.State != "idle" {
		t.Fatalf("all turns closed progress = %+v", p)
	}
}

func TestHeartbeatStateWithoutShimUsesWrapperHeuristic(t *testing.T) {
	s := newTestSidecar()
	s.activity = newActivityTracker(time.Unix(100, 0))
	// Recent output keeps the wrapper busy.
	s.activity.recordOutput(1, time.Unix(104, 0))
	if got := s.heartbeatState(time.Unix(105, 0)); got != "busy" {
		t.Fatalf("recent output state = %q, want busy", got)
	}
	if got := s.heartbeatState(time.Unix(111, 0)); got != "idle" {
		t.Fatalf("quiet state = %q, want idle", got)
	}
}

func TestShimLossGraceMovesStateToIdle(t *testing.T) {
	s := newTestSidecar()
	s.activity = newActivityTracker(time.Unix(100, 0))
	s.cfg.ShimIdleAfter = 30 * time.Second
	s.onShimConnect()
	s.mu.Lock()
	s.applyEventLocked(Event{Ev: EvSessionStart, Session: "s"})
	s.applyEventLocked(Event{Ev: EvToolStart, Session: "s", Tool: "terminal"})
	s.mu.Unlock()
	if got := s.heartbeatState(time.Unix(101, 0)); got != "busy" {
		t.Fatalf("connected state = %q", got)
	}
	s.mu.Lock()
	s.shimConnected = false
	s.lastShimDisconnected = time.Unix(101, 0)
	s.mu.Unlock()
	if got := s.heartbeatState(time.Unix(110, 0)); got != "busy" {
		t.Fatalf("during shim grace state = %q, want busy", got)
	}
	s.expireShimLoss(time.Unix(120, 0))
	if got := s.heartbeatState(time.Unix(120, 0)); got != "busy" {
		t.Fatalf("before grace expiry state = %q, want busy", got)
	}
	s.expireShimLoss(time.Unix(132, 0))
	if got := s.heartbeatState(time.Unix(132, 0)); got != "idle" {
		t.Fatalf("after shim loss grace state = %q, want idle", got)
	}
	if p := s.progressSnapshot(); p.Phase != "idle" {
		t.Fatalf("after shim loss grace progress = %+v", p)
	}
}

func TestShimFloodSamplingAndMalformedCounters(t *testing.T) {
	s := newTestSidecar()
	base := time.Now()
	s.ingestLine([]byte(`not json`), base)
	s.ingestLine([]byte(`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"unknown"}`), base)
	for i := 0; i < 500; i++ {
		ev := Event{Ev: EvToolStart, Session: "s", Tool: "terminal"}
		s.mu.Lock()
		s.stats.ShimEvents++
		s.offerEventLocked(ev, base.Add(time.Duration(i)*time.Millisecond))
		s.mu.Unlock()
	}
	// The latest event (turn_end) must be retained while middle events are throttled.
	s.mu.Lock()
	s.offerEventLocked(Event{Ev: EvTurnEnd, Session: "s"}, base.Add(600*time.Millisecond))
	stats := s.stats
	pending := s.pendingEvent
	s.mu.Unlock()
	if stats.MalformedLines != 1 || stats.UnknownEvents != 1 {
		t.Fatalf("counters = %+v", stats)
	}
	if stats.ThrottledEvents == 0 || stats.AppliedEvents > MaxShimEventsPerSecond+2 {
		t.Fatalf("flood was not throttled: %+v", stats)
	}
	if pending == nil || pending.Ev != EvTurnEnd {
		t.Fatalf("pending latest event = %+v", pending)
	}
	// Flushing the pending event applies the latest state.
	s.flushPending(0)
	if p := s.progressSnapshot(); p.Phase != "idle" {
		t.Fatalf("state after pending flush = %+v", p)
	}
}

func TestHelloSignalsWithAndWithoutOperator(t *testing.T) {
	s := newTestSidecar()
	s.mu.Lock()
	s.pid = 123
	s.startedAt = time.Now()
	s.mu.Unlock()
	h := s.buildHello(false)
	wantNoShim := []string{"heartbeat", "process", "runtime"}
	if len(h.Signals) != len(wantNoShim) {
		t.Fatalf("fallback signals = %v", h.Signals)
	}
	for i := range wantNoShim {
		if h.Signals[i] != wantNoShim[i] {
			t.Fatalf("fallback signals = %v", h.Signals)
		}
	}
	s.cfg.Operator = "on-call"
	h = s.buildHello(true)
	wantFull := []string{"heartbeat", "process", "progress", "runtime", "operator"}
	if len(h.Signals) != len(wantFull) {
		t.Fatalf("full signals = %v", h.Signals)
	}
	for i := range wantFull {
		if h.Signals[i] != wantFull[i] {
			t.Fatalf("full signals = %v", h.Signals)
		}
	}
	s.cfg.Operator = ""
	h = s.buildHello(true)
	if len(h.Signals) != 4 || h.Signals[3] != "runtime" {
		t.Fatalf("full signals without operator = %v", h.Signals)
	}
}

func TestMixedRunningAndBlockedParallelToolEndPreservesRunningTool(t *testing.T) {
	s := newTestSidecar()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.applyEventLocked(Event{Ev: EvSessionStart, Session: "s1"})
	s.applyEventLocked(Event{Ev: EvTurnStart, Session: "s1"})
	s.applyEventLocked(Event{Ev: EvLLMStart, Session: "s1", Model: "model-a"})
	s.applyEventLocked(Event{Ev: EvToolStart, Session: "s1", Tool: "terminal"})
	ok := false
	s.applyEventLocked(Event{Ev: EvToolEnd, Session: "s1", Tool: "read_file", OK: &ok, Blocked: true})
	turn := s.sessions["s1"].turn
	if len(turn.activeTools) != 1 || turn.activeTools[0] != "terminal" {
		t.Fatalf("active tools after blocked finish = %v, want [terminal]", turn.activeTools)
	}
	if p := s.progressSnapshotLocked(); p.Phase != "tool:terminal" || p.State != "busy" {
		t.Fatalf("progress after blocked finish = %+v", p)
	}
	s.applyEventLocked(Event{Ev: EvToolEnd, Session: "s1", Tool: "terminal", OK: &ok})
	if len(turn.activeTools) != 0 {
		t.Fatalf("active tools after running finish = %v, want empty", turn.activeTools)
	}
	if p := s.progressSnapshotLocked(); p.Phase != "thinking" || p.State != "busy" {
		t.Fatalf("progress after running finish = %+v", p)
	}
}

func TestSameNameBlockedParallelToolEndPreservesRunningTool(t *testing.T) {
	s := newTestSidecar()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.applyEventLocked(Event{Ev: EvSessionStart, Session: "s1"})
	s.applyEventLocked(Event{Ev: EvTurnStart, Session: "s1"})
	s.applyEventLocked(Event{Ev: EvLLMStart, Session: "s1", Model: "model-a"})
	s.applyEventLocked(Event{Ev: EvToolStart, Session: "s1", Tool: "terminal"})
	ok := false
	s.applyEventLocked(Event{
		Ev: EvToolEnd, Session: "s1", Tool: "terminal", OK: &ok, Blocked: true,
	})
	turn := s.sessions["s1"].turn
	if len(turn.activeTools) != 1 || turn.activeTools[0] != "terminal" {
		t.Fatalf("active tools after same-name blocked finish = %v, want [terminal]", turn.activeTools)
	}
	if p := s.progressSnapshotLocked(); p.Phase != "tool:terminal" || p.State != "busy" {
		t.Fatalf("progress after same-name blocked finish = %+v", p)
	}
	done := true
	s.applyEventLocked(Event{Ev: EvToolEnd, Session: "s1", Tool: "terminal", OK: &done})
	if len(turn.activeTools) != 0 {
		t.Fatalf("active tools after running finish = %v, want empty", turn.activeTools)
	}
	if p := s.progressSnapshotLocked(); p.Phase != "thinking" || p.State != "busy" {
		t.Fatalf("progress after running finish = %+v", p)
	}
}

func TestLostCompletionEventsBoundSessionAndToolState(t *testing.T) {
	s := newTestSidecar()
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := 0; i < MaxRetainedSessions+25; i++ {
		s.applyEventLocked(Event{Ev: EvSessionStart, Session: fmt.Sprintf("session-%d", i)})
	}
	if len(s.sessions) > MaxRetainedSessions {
		t.Fatalf("retained sessions = %d, want at most %d", len(s.sessions), MaxRetainedSessions)
	}
	s.applyEventLocked(Event{Ev: EvSessionStart, Session: "tool-session"})
	for i := 0; i < MaxActiveToolsPerTurn+20; i++ {
		s.applyEventLocked(Event{Ev: EvToolStart, Session: "tool-session", Tool: fmt.Sprintf("tool-%d", i)})
	}
	turn := s.sessions["tool-session"].turn
	if len(turn.activeTools) > MaxActiveToolsPerTurn {
		t.Fatalf("active tools = %d, want at most %d", len(turn.activeTools), MaxActiveToolsPerTurn)
	}
}

func TestIngestCountsMalformedEventMembers(t *testing.T) {
	s := newTestSidecar()
	now := time.Unix(1000, 0)
	lines := []string{
		`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"session_start","session":"unhashed-session"}`,
		`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"tool_start","session":"a1b2c3d4e5f60718"}`,
		`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"tool_end","session":"a1b2c3d4e5f60718","tool":"terminal"}`,
		`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"llm_start","session":"a1b2c3d4e5f60718","model":"/tmp/path"}`,
	}
	for _, line := range lines {
		s.ingestLine([]byte(line), now)
	}
	if got := s.StatsSnapshot().MalformedLines; got != uint64(len(lines)) {
		t.Fatalf("malformed lines = %d, want %d", got, len(lines))
	}
}
