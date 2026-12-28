package endpoint

import (
	"testing"
	"time"
)

func m2BaseInputs(now time.Time) Inputs {
	return Inputs{
		Now:                  now,
		PID:                  4242,
		ExpectedStart:        "start-1",
		ObservedStart:        "start-1",
		Process:              ProcessObservationAlive,
		HeartbeatAt:          now,
		ReportedState:        ReportedBusy,
		StartedAt:            now.Add(-time.Hour),
		LastOutputAt:         now,
		LastCPUChangeAt:      now,
		StaleAfter:           15 * time.Second,
		LostAfter:            60 * time.Second,
		HangAfter:            10 * time.Minute,
		AdapterTracking:      true,
		Hello:                true,
		AdapterAlive:         true,
		ProgressDeclared:     false,
		LastProgressChangeAt: now,
	}
}

func TestEvaluateM2UnresponsiveWhenAdapterAliveHeartbeatLost(t *testing.T) {
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	for _, reported := range []string{ReportedBusy, ReportedIdle} {
		in := m2BaseInputs(now)
		in.ReportedState = reported
		in.HeartbeatAt = now.Add(-61 * time.Second)
		got := Evaluate(in)
		if got.Effective != StateUnresponsive {
			t.Errorf("reported=%s: got %q, want unresponsive", reported, got.Effective)
		}
		if got.Process != ProcessRunning {
			t.Errorf("reported=%s: process=%q, want running", reported, got.Process)
		}
		if got.HangSuspected {
			t.Errorf("reported=%s: unresponsive must not set hang_suspected", reported)
		}
	}
}

func TestEvaluateM2UnobservedWhenAdapterDeadOrDisconnected(t *testing.T) {
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	for _, reported := range []string{ReportedBusy, ReportedIdle} {
		in := m2BaseInputs(now)
		in.ReportedState = reported
		in.AdapterAlive = false
		got := Evaluate(in)
		if got.Effective != StateUnobserved {
			t.Errorf("reported=%s: got %q, want unobserved", reported, got.Effective)
		}
		if got.Process != ProcessRunning {
			t.Errorf("reported=%s: process=%q, want running", reported, got.Process)
		}
	}
}

func TestEvaluateM2StalledFromProgressDeclaration(t *testing.T) {
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	in := m2BaseInputs(now)
	in.ProgressDeclared = true
	in.ReportedState = ReportedBusy
	in.LastProgressChangeAt = now.Add(-11 * time.Minute)
	got := Evaluate(in)
	if got.Effective != StateStalled || !got.HangSuspected {
		t.Fatalf("no progress change while busy for > hang_after: got %+v, want stalled", got)
	}
	in.LastProgressChangeAt = now.Add(-time.Minute)
	if got := Evaluate(in); got.Effective != StateBusy || got.HangSuspected {
		t.Errorf("recent progress change: got %+v, want busy", got)
	}
	in.ReportedState = ReportedIdle
	in.LastProgressChangeAt = now.Add(-11 * time.Minute)
	if got := Evaluate(in); got.Effective != StateAvailable || got.HangSuspected {
		t.Errorf("idle with declared progress: got %+v, want available", got)
	}
}

func TestEvaluateM2NoStaleCombinationYieldsAvailableOrBusy(t *testing.T) {
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	mutations := []struct {
		name string
		fn   func(*Inputs)
	}{
		{"no hello", func(in *Inputs) { in.Hello = false }},
		{"adapter disconnected", func(in *Inputs) { in.AdapterAlive = false }},
		{"no heartbeat", func(in *Inputs) { in.HeartbeatAt = time.Time{} }},
		{"stale heartbeat 16s", func(in *Inputs) { in.HeartbeatAt = now.Add(-16 * time.Second) }},
		{"stale heartbeat 30s", func(in *Inputs) { in.HeartbeatAt = now.Add(-30 * time.Second) }},
		{"lost heartbeat 61s", func(in *Inputs) { in.HeartbeatAt = now.Add(-61 * time.Second) }},
		{"lost heartbeat 1h", func(in *Inputs) { in.HeartbeatAt = now.Add(-time.Hour) }},
		{"process unknown", func(in *Inputs) { in.Process = ProcessObservationUnknown }},
		{"process gone", func(in *Inputs) { in.Process = ProcessObservationGone }},
		{"pid start mismatch", func(in *Inputs) { in.ObservedStart = "other" }},
		{"no pid", func(in *Inputs) { in.PID = 0 }},
		{"stale and busy with old progress", func(in *Inputs) {
			in.ProgressDeclared = true
			in.ReportedState = ReportedBusy
			in.LastProgressChangeAt = now.Add(-time.Hour)
			in.HeartbeatAt = now.Add(-time.Hour)
		}},
	}
	for _, m := range mutations {
		for _, reported := range []string{ReportedBusy, ReportedIdle} {
			in := m2BaseInputs(now)
			in.ReportedState = reported
			m.fn(&in)
			got := Evaluate(in)
			if got.Effective == StateAvailable || got.Effective == StateBusy {
				t.Errorf("%s reported=%s: stale combination yielded %q", m.name, reported, got.Effective)
			}
		}
	}
	// Fresh inputs in the same mode are healthy.
	for _, reported := range []string{ReportedBusy, ReportedIdle} {
		in := m2BaseInputs(now)
		in.ReportedState = reported
		got := Evaluate(in)
		want := StateBusy
		if reported == ReportedIdle {
			want = StateAvailable
		}
		if got.Effective != want {
			t.Errorf("fresh reported=%s: got %q, want %q", reported, got.Effective, want)
		}
	}
}

func TestStoreRecordsAdapterPIDSeparatelyAndTransitions(t *testing.T) {
	start := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	now := start
	store := NewStore(Config{
		AgentID:         "agent-m2-store",
		StaleAfter:      15 * time.Second,
		LostAfter:       60 * time.Second,
		HangAfter:       10 * time.Minute,
		Now:             func() time.Time { return now },
		AdapterTracking: true,
	})
	store.SetProcess(1111, "agent-start", start)
	store.ObserveProcess(ProcessObservationAlive, "agent-start", start)
	store.SetAdapterHello(2222, []string{"heartbeat", SignalProgress}, start)
	store.Heartbeat(Heartbeat{At: start, State: ReportedBusy})
	if store.AdapterPID() != 2222 {
		t.Fatalf("adapter pid = %d, want 2222", store.AdapterPID())
	}
	if pid, startToken := store.ProcessIdentity(); pid != 1111 || startToken != "agent-start" {
		t.Fatalf("agent identity = %d/%q, want 1111/agent-start", pid, startToken)
	}
	if snap := store.Snapshot(); snap.Availability.Effective != StateBusy {
		t.Fatalf("fresh busy = %q, want busy", snap.Availability.Effective)
	}
	now = start.Add(61 * time.Second)
	store.Refresh(now)
	if snap := store.Snapshot(); snap.Availability.Effective != StateUnresponsive {
		t.Fatalf("lost heartbeat with adapter alive = %q, want unresponsive", snap.Availability.Effective)
	}
	now = start.Add(62 * time.Second)
	store.SetAdapterDisconnected(now)
	if snap := store.Snapshot(); snap.Availability.Effective != StateUnobserved {
		t.Fatalf("adapter disconnect with agent alive = %q, want unobserved", snap.Availability.Effective)
	}
	now = start.Add(63 * time.Second)
	store.ObserveProcess(ProcessObservationGone, "", now)
	if snap := store.Snapshot(); snap.Availability.Effective != StateGone {
		t.Fatalf("agent gone = %q, want gone", snap.Availability.Effective)
	}
}

func TestProgressHangTimerStartsAtBusyInterval(t *testing.T) {
	start := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	now := start
	store := NewStore(Config{
		AgentID:         "agent-progress-idle",
		StaleAfter:      time.Hour,
		LostAfter:       2 * time.Hour,
		HangAfter:       5 * time.Minute,
		Now:             func() time.Time { return now },
		AdapterTracking: true,
	})
	store.SetProcess(123, "start-123", start)
	store.ObserveProcess(ProcessObservationAlive, "start-123", start)
	store.SetAdapterHello(200, []string{"heartbeat", SignalProgress}, start)
	// Stay idle for ten minutes before starting work.
	now = start.Add(10 * time.Minute)
	store.Heartbeat(Heartbeat{At: now, State: ReportedIdle})
	if snap := store.Snapshot(); snap.Availability.Effective != StateAvailable {
		t.Fatalf("idle after hello = %q, want available", snap.Availability.Effective)
	}
	// Enter busy now; the hang timer must start here, not at hello.
	now = start.Add(10 * time.Minute)
	store.Heartbeat(Heartbeat{At: now, State: ReportedBusy})
	now = start.Add(14 * time.Minute)
	store.Heartbeat(Heartbeat{At: now, State: ReportedBusy})
	if snap := store.Snapshot(); snap.Availability.Effective != StateBusy || snap.Availability.HangSuspected {
		t.Fatalf("busy 4m after idle period = %+v, want busy", snap.Availability)
	}
	// Repeated busy heartbeats must not reset the timer.
	now = start.Add(15*time.Minute + time.Second)
	store.Heartbeat(Heartbeat{At: now, State: ReportedBusy})
	if snap := store.Snapshot(); snap.Availability.Effective != StateStalled || !snap.Availability.HangSuspected {
		t.Fatalf("busy 5m without progress = %+v, want stalled", snap.Availability)
	}
	// An actual progress change resets the timer.
	step := int64(1)
	now = start.Add(16 * time.Minute)
	store.SetProgressFromAdapter(Progress{Phase: "work", Step: &step}, now)
	now = start.Add(20 * time.Minute)
	store.Heartbeat(Heartbeat{At: now, State: ReportedBusy})
	if snap := store.Snapshot(); snap.Availability.Effective != StateBusy || snap.Availability.HangSuspected {
		t.Fatalf("busy 4m after real progress = %+v, want busy", snap.Availability)
	}
	now = start.Add(22 * time.Minute)
	store.Heartbeat(Heartbeat{At: now, State: ReportedBusy})
	if snap := store.Snapshot(); snap.Availability.Effective != StateStalled || !snap.Availability.HangSuspected {
		t.Fatalf("busy 6m after real progress = %+v, want stalled", snap.Availability)
	}
}

func TestHeartbeatOnlyAdapterAndIdleBusyPeriodNeverFabricateHang(t *testing.T) {
	start := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	now := start
	store := NewStore(Config{
		AgentID:         "agent-heartbeat-only",
		StaleAfter:      10 * time.Second,
		LostAfter:       20 * time.Second,
		HangAfter:       100 * time.Millisecond,
		Now:             func() time.Time { return now },
		AdapterTracking: true,
	})
	store.SetProcess(321, "start-321", start)
	store.ObserveProcess(ProcessObservationAlive, "start-321", start)
	store.SetAdapterHello(400, []string{"heartbeat"}, start)
	store.Heartbeat(Heartbeat{
		At:              start,
		State:           ReportedBusy,
		LastOutputAt:    start,
		LastCPUChangeAt: start,
	})
	now = start.Add(time.Second)
	if snap := store.Snapshot(); snap.Availability.Effective != StateBusy || snap.Availability.HangSuspected {
		t.Fatalf("heartbeat-only busy adapter = %+v, must not be stalled", snap.Availability)
	}
	// Even with activity evidence timestamps supplied, only declared signals
	// count for a heartbeat-only adapter.
	now = start.Add(2 * time.Second)
	store.Heartbeat(Heartbeat{
		At:              now,
		State:           ReportedBusy,
		LastOutputAt:    start,
		LastCPUChangeAt: start,
	})
	if snap := store.Snapshot(); snap.Availability.Effective != StateBusy || snap.Availability.HangSuspected {
		t.Fatalf("heartbeat-only adapter acquired fabricated hang: %+v", snap.Availability)
	}
	// An idle adapter with declared activity never becomes stalled.
	store2 := NewStore(Config{
		AgentID:         "agent-idle-activity",
		StaleAfter:      time.Hour,
		LostAfter:       2 * time.Hour,
		HangAfter:       100 * time.Millisecond,
		Now:             func() time.Time { return now },
		AdapterTracking: true,
	})
	now = start
	store2.SetProcess(654, "start-654", start)
	store2.ObserveProcess(ProcessObservationAlive, "start-654", start)
	store2.SetAdapterHello(500, []string{"heartbeat", SignalActivity, SignalProgress}, start)
	store2.Heartbeat(Heartbeat{
		At:              start,
		State:           ReportedIdle,
		LastOutputAt:    start,
		LastCPUChangeAt: start,
	})
	now = start.Add(time.Second)
	if snap := store2.Snapshot(); snap.Availability.Effective != StateAvailable || snap.Availability.HangSuspected {
		t.Fatalf("idle adapter with old activity = %+v, want available", snap.Availability)
	}
}

func TestGenericActivityEvidenceControlsHang(t *testing.T) {
	start := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	now := start
	store := NewStore(Config{
		AgentID:         "agent-generic-activity",
		StaleAfter:      time.Hour,
		LostAfter:       2 * time.Hour,
		HangAfter:       500 * time.Millisecond,
		Now:             func() time.Time { return now },
		AdapterTracking: true,
	})
	store.SetProcess(777, "start-777", start)
	store.ObserveProcess(ProcessObservationAlive, "start-777", start)
	store.SetAdapterHello(600, []string{"heartbeat", SignalActivity}, start)
	store.Heartbeat(Heartbeat{
		At:              start,
		State:           ReportedBusy,
		LastOutputAt:    start,
		LastCPUChangeAt: start,
	})
	now = start.Add(400 * time.Millisecond)
	if snap := store.Snapshot(); snap.Availability.Effective != StateBusy {
		t.Fatalf("within hang_after = %+v, want busy", snap.Availability)
	}
	// Fresh activity evidence resets the hang timer.
	now = start.Add(900 * time.Millisecond)
	store.Heartbeat(Heartbeat{
		At:              now,
		State:           ReportedBusy,
		LastOutputAt:    start.Add(800 * time.Millisecond),
		LastCPUChangeAt: start.Add(800 * time.Millisecond),
	})
	now = start.Add(1100 * time.Millisecond)
	store.Heartbeat(Heartbeat{
		At:              now,
		State:           ReportedBusy,
		LastOutputAt:    start.Add(800 * time.Millisecond),
		LastCPUChangeAt: start.Add(800 * time.Millisecond),
	})
	if snap := store.Snapshot(); snap.Availability.Effective != StateBusy {
		t.Fatalf("recent activity = %+v, want busy", snap.Availability)
	}
	// No activity change for longer than hang_after stalls a busy wrapper.
	now = start.Add(1500 * time.Millisecond)
	store.Heartbeat(Heartbeat{
		At:              now,
		State:           ReportedBusy,
		LastOutputAt:    start.Add(800 * time.Millisecond),
		LastCPUChangeAt: start.Add(800 * time.Millisecond),
	})
	if snap := store.Snapshot(); snap.Availability.Effective != StateStalled || !snap.Availability.HangSuspected {
		t.Fatalf("stale activity while busy = %+v, want stalled", snap.Availability)
	}
}

func TestRestoreInvalidatesLiveObservationsAndReconnectHeartbeat(t *testing.T) {
	start := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	now := start
	cfg := Config{
		AgentID:         "agent-restore-live",
		StaleAfter:      time.Hour,
		LostAfter:       2 * time.Hour,
		HangAfter:       10 * time.Minute,
		Now:             func() time.Time { return now },
		AdapterTracking: true,
	}
	store := NewStore(cfg)
	store.SetProcess(888, "start-888", start)
	store.ObserveProcess(ProcessObservationAlive, "start-888", start)
	store.SetAdapterHello(700, []string{"heartbeat", SignalProgress}, start)
	store.Heartbeat(Heartbeat{At: start, State: ReportedBusy})
	if snap := store.Snapshot(); snap.Availability.Effective != StateBusy {
		t.Fatalf("pre-export = %q, want busy", snap.Availability.Effective)
	}
	ps := store.ExportPersisted()
	restored := NewStore(cfg)
	if !restored.RestorePersisted(ps) {
		t.Fatal("restore failed")
	}
	if snap := restored.Snapshot(); snap.Availability.Effective == StateBusy || snap.Availability.Effective == StateAvailable {
		t.Fatalf("restored live state = %+v, must not be healthy", snap.Availability)
	}
	if snap := restored.Snapshot(); snap.Availability.Process != ProcessUnknown {
		t.Fatalf("restored process = %q, want unknown", snap.Availability.Process)
	}
	restored.SetAdapterHello(701, []string{"heartbeat", SignalProgress}, start)
	// Old heartbeat/state must not be reused by the new connection.
	if snap := restored.Snapshot(); snap.Availability.Effective == StateBusy || snap.Availability.Effective == StateAvailable {
		t.Fatalf("hello before heartbeat yielded healthy: %+v", snap.Availability)
	}
	restored.Heartbeat(Heartbeat{At: start, State: ReportedBusy})
	restored.ObserveProcess(ProcessObservationAlive, "start-888", start)
	if snap := restored.Snapshot(); snap.Availability.Effective != StateBusy {
		t.Fatalf("after verified process and heartbeat = %+v, want busy", snap.Availability)
	}
	// A hello on a replacement connection resets heartbeat freshness again.
	restored.SetAdapterHello(702, []string{"heartbeat", SignalProgress}, start)
	if snap := restored.Snapshot(); snap.Availability.Effective == StateBusy || snap.Availability.Effective == StateAvailable {
		t.Fatalf("reconnect reused old heartbeat: %+v", snap.Availability)
	}
}

func TestSetRuntimeIdentityFieldsRespectVerifiedIdentityAndKeepExit(t *testing.T) {
	start := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	now := start
	store := NewStore(Config{AgentID: "agent-runtime-identity", Now: func() time.Time { return now }})
	store.SetProcess(999, "start-999", start)
	store.ObserveProcess(ProcessObservationAlive, "start-999", start)
	store.SetRuntimeInfo(Runtime{PID: 1234, StartedAt: "2001-01-01T00:00:00Z", Model: "ok"})
	snap := store.Snapshot()
	if snap.Runtime.PID != 999 {
		t.Fatalf("runtime pid overwritten: %d, want 999", snap.Runtime.PID)
	}
	if snap.Runtime.StartedAt != FormatTime(start) {
		t.Fatalf("runtime started_at overwritten: %q", snap.Runtime.StartedAt)
	}
	if snap.Runtime.Model != "ok" {
		t.Fatalf("model not updated: %+v", snap.Runtime)
	}
	store.ObserveProcess(ProcessObservationGone, "", now.Add(time.Second))
	code := 7
	store.SetRuntimeInfo(Runtime{ExitCode: &code})
	gone := store.Snapshot()
	if gone.Runtime.ExitCode == nil || *gone.Runtime.ExitCode != 7 {
		t.Fatalf("exit metadata lost after gone: %+v", gone.Runtime)
	}
}

func TestSetRuntimeInfoPreservesRecordedExitMetadata(t *testing.T) {
	start := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	now := start
	store := NewStore(Config{AgentID: "agent-runtime-exit-conflict", Now: func() time.Time { return now }})
	store.SetProcess(999, "start-999", start)
	store.ObserveProcess(ProcessObservationAlive, "start-999", start)
	store.ObserveProcess(ProcessObservationGone, "", start.Add(time.Second))

	code7 := 7
	store.SetRuntimeInfo(Runtime{ExitCode: &code7})
	code9 := 9
	if field := store.SetRuntimeInfoChecked(Runtime{ExitCode: &code9, Model: "must-not-apply"}); field != "runtime.exit_code" {
		t.Fatalf("conflicting exit code rejected field = %q, want runtime.exit_code", field)
	}
	// The non-conflicting SetRuntimeInfo entry point must preserve the
	// recorded terminal value as well.
	store.SetRuntimeInfo(Runtime{ExitCode: &code9})

	signal15 := 15
	if field := store.SetRuntimeInfoChecked(Runtime{Signal: &signal15}); field != "" {
		t.Fatalf("initial signal rejected: %q", field)
	}
	signal9 := 9
	if field := store.SetRuntimeInfoChecked(Runtime{Signal: &signal9}); field != "runtime.signal" {
		t.Fatalf("conflicting signal rejected field = %q, want runtime.signal", field)
	}
	store.SetRuntimeInfo(Runtime{Signal: &signal9})

	snap := store.Snapshot()
	if snap.Runtime.ExitCode == nil || *snap.Runtime.ExitCode != 7 {
		t.Fatalf("recorded exit code = %v, want 7", snap.Runtime.ExitCode)
	}
	if snap.Runtime.Signal == nil || *snap.Runtime.Signal != 15 {
		t.Fatalf("recorded signal = %v, want 15", snap.Runtime.Signal)
	}
}
