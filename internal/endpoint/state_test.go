package endpoint

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/policy"
)

func TestEvaluateStaleHeartbeatNeverAvailableOrBusy(t *testing.T) {
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	base := Inputs{
		Now:             now,
		PID:             4242,
		ExpectedStart:   "100",
		ObservedStart:   "100",
		Process:         ProcessObservationAlive,
		StartedAt:       now.Add(-time.Hour),
		LastOutputAt:    now.Add(-time.Hour),
		LastCPUChangeAt: now.Add(-time.Hour),
		StaleAfter:      15 * time.Second,
		LostAfter:       60 * time.Second,
		HangAfter:       10 * time.Minute,
	}
	for _, age := range []time.Duration{16 * time.Second, 61 * time.Second, 10 * time.Minute} {
		for _, reported := range []string{ReportedBusy, ReportedIdle} {
			in := base
			in.HeartbeatAt = now.Add(-age)
			in.ReportedState = reported
			got := Evaluate(in)
			if got.Effective == StateAvailable || got.Effective == StateBusy {
				t.Errorf("age=%s reported=%s: stale heartbeat yielded %q", age, reported, got.Effective)
			}
			if got.Effective != StateUnknown {
				t.Errorf("age=%s reported=%s: got %q, want unknown in M1", age, reported, got.Effective)
			}
			if got.HangSuspected {
				t.Errorf("age=%s reported=%s: stale heartbeat must not be hung", age, reported)
			}
		}
	}

	in := base
	in.HeartbeatAt = now
	in.LastOutputAt = now
	in.LastCPUChangeAt = now
	in.ReportedState = ReportedBusy
	if got := Evaluate(in); got.Effective != StateBusy {
		t.Errorf("fresh busy heartbeat: got %q, want busy", got.Effective)
	}
	in.ReportedState = ReportedIdle
	if got := Evaluate(in); got.Effective != StateAvailable {
		t.Errorf("fresh idle heartbeat: got %q, want available", got.Effective)
	}
}

func TestEvaluateNoPIDOrNoHeartbeatUnknown(t *testing.T) {
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	got := Evaluate(Inputs{Now: now})
	if got.Effective != StateUnknown || got.Process != ProcessUnknown {
		t.Errorf("no PID: got %+v", got)
	}
	got = Evaluate(Inputs{
		Now:           now,
		PID:           99,
		ExpectedStart: "s1",
		ObservedStart: "s1",
		Process:       ProcessObservationAlive,
		HeartbeatAt:   time.Time{},
	})
	if got.Effective != StateUnknown || got.Process != ProcessRunning {
		t.Errorf("no heartbeat: got %+v", got)
	}
}

func TestEvaluateUnverifiableProcessIsUnknownNotHealthyOrGone(t *testing.T) {
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	base := Inputs{
		Now:             now,
		PID:             4242,
		ExpectedStart:   "100",
		ObservedStart:   "100",
		Process:         ProcessObservationAlive,
		HeartbeatAt:     now,
		ReportedState:   ReportedBusy,
		StartedAt:       now.Add(-time.Minute),
		LastOutputAt:    now,
		LastCPUChangeAt: now,
	}
	unverifiable := base
	unverifiable.Process = ProcessObservationUnknown
	if got := Evaluate(unverifiable); got.Effective != StateUnknown || got.Process != ProcessUnknown {
		t.Fatalf("unknown sample: got %+v, want unknown (not available/busy/gone)", got)
	}
	noExpected := base
	noExpected.ExpectedStart = ""
	if got := Evaluate(noExpected); got.Effective != StateUnknown || got.Process != ProcessUnknown {
		t.Fatalf("missing expected start: got %+v, want unknown", got)
	}
	noObserved := base
	noObserved.ObservedStart = ""
	if got := Evaluate(noObserved); got.Effective != StateUnknown || got.Process != ProcessUnknown {
		t.Fatalf("missing observed start: got %+v, want unknown", got)
	}
	mismatch := base
	mismatch.ObservedStart = "999"
	if got := Evaluate(mismatch); got.Effective != StateGone || got.Process != ProcessGone {
		t.Fatalf("start mismatch: got %+v, want gone", got)
	}
}

func TestSetProcessWithoutStartTimeStaysUnknown(t *testing.T) {
	start := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	store := NewStore(Config{AgentID: "agent-noidentity", Now: func() time.Time { return start }})
	store.SetProcess(4242, "", start)
	store.Heartbeat(Heartbeat{At: start, State: ReportedBusy, LastOutputAt: start, LastCPUChangeAt: start})
	snap := store.Snapshot()
	if snap.Availability.Effective != StateUnknown || snap.Availability.Process != ProcessUnknown {
		t.Fatalf("unverified identity snapshot = %+v, want unknown", snap.Availability)
	}
}

func TestStoreUnknownSampleDoesNotMarkGone(t *testing.T) {
	start := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	now := start
	store := NewStore(Config{AgentID: "agent-unknown", Now: func() time.Time { return now }})
	store.SetProcess(4242, "start-1", start)
	store.ObserveProcess(ProcessObservationAlive, "start-1", start)
	store.Heartbeat(Heartbeat{At: start, State: ReportedBusy, LastOutputAt: start, LastCPUChangeAt: start})
	if snap := store.Snapshot(); snap.Availability.Effective != StateBusy {
		t.Fatalf("initial state = %q, want busy", snap.Availability.Effective)
	}
	now = start.Add(time.Second)
	store.ObserveProcess(ProcessObservationUnknown, "", now)
	snap := store.Snapshot()
	if snap.Availability.Effective != StateUnknown || snap.Availability.Process != ProcessUnknown {
		t.Fatalf("after unverifiable sample: %+v, want unknown", snap.Availability)
	}
	now = start.Add(2 * time.Second)
	store.Heartbeat(Heartbeat{At: now, State: ReportedBusy, LastOutputAt: now, LastCPUChangeAt: now})
	store.ObserveProcess(ProcessObservationAlive, "start-1", now)
	if snap := store.Snapshot(); snap.Availability.Effective != StateBusy {
		t.Fatalf("after verified sample: %q, want busy", snap.Availability.Effective)
	}
	now = start.Add(3 * time.Second)
	store.ObserveProcess(ProcessObservationGone, "", now)
	if snap := store.Snapshot(); snap.Availability.Effective != StateGone {
		t.Fatalf("after confirmed absence: %q, want gone", snap.Availability.Effective)
	}
}

func TestPIDReuseDetectionWithFabricatedStartTime(t *testing.T) {
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	got := Evaluate(Inputs{
		Now:             now,
		PID:             4242,
		ExpectedStart:   "123456789",
		ObservedStart:   "987654321",
		Process:         ProcessObservationAlive,
		HeartbeatAt:     now,
		ReportedState:   ReportedBusy,
		StartedAt:       now.Add(-time.Minute),
		LastOutputAt:    now,
		LastCPUChangeAt: now,
	})
	if got.Effective != StateGone || got.Process != ProcessGone {
		t.Fatalf("PID reuse mismatch: got %+v, want gone", got)
	}

	nowVar := now
	store := NewStore(Config{AgentID: "agent-reuse", Now: func() time.Time { return nowVar }})
	store.SetProcess(4242, "123456789", now)
	store.ObserveProcess(ProcessObservationAlive, "123456789", now)
	store.Heartbeat(Heartbeat{At: now, State: ReportedBusy, LastOutputAt: now, LastCPUChangeAt: now})
	if snap := store.Snapshot(); snap.Availability.Effective != StateBusy {
		t.Fatalf("before reuse: got %q, want busy", snap.Availability.Effective)
	}
	nowVar = now.Add(time.Second)
	store.ObserveProcess(ProcessObservationAlive, "987654321", nowVar)
	snap := store.Snapshot()
	if snap.Availability.Effective != StateGone || snap.Availability.Process != ProcessGone {
		t.Fatalf("after PID reuse: got %+v, want gone", snap.Availability)
	}
}

func TestStalledAfterHangAfterWhileBusy(t *testing.T) {
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	base := Inputs{
		Now:             now,
		PID:             77,
		ExpectedStart:   "42",
		ObservedStart:   "42",
		Process:         ProcessObservationAlive,
		HeartbeatAt:     now,
		ReportedState:   ReportedBusy,
		StartedAt:       now.Add(-2 * time.Minute),
		LastOutputAt:    now.Add(-2 * time.Minute),
		LastCPUChangeAt: now.Add(-2 * time.Minute),
		HangAfter:       time.Minute,
		StaleAfter:      time.Hour,
		LostAfter:       2 * time.Hour,
	}
	got := Evaluate(base)
	if got.Effective != StateStalled || !got.HangSuspected {
		t.Fatalf("no output and no CPU for hang_after: got %+v, want stalled", got)
	}
	withOutput := base
	withOutput.LastOutputAt = now.Add(-10 * time.Second)
	if got := Evaluate(withOutput); got.Effective != StateBusy || got.HangSuspected {
		t.Errorf("recent output: got %+v, want busy", got)
	}
	withCPU := base
	withCPU.LastCPUChangeAt = now.Add(-10 * time.Second)
	if got := Evaluate(withCPU); got.Effective != StateBusy || got.HangSuspected {
		t.Errorf("recent CPU change: got %+v, want busy", got)
	}
	idle := base
	idle.ReportedState = ReportedIdle
	if got := Evaluate(idle); got.Effective != StateStalled || !got.HangSuspected {
		t.Errorf("idle with sustained silence: got %+v, want stalled", got)
	}
	idleRecent := idle
	idleRecent.LastOutputAt = now.Add(-10 * time.Second)
	if got := Evaluate(idleRecent); got.Effective != StateAvailable || got.HangSuspected {
		t.Errorf("idle with recent output: got %+v, want available", got)
	}
}

func TestAvailableIsNotTerminalWhenSilenceExceedsHangAfter(t *testing.T) {
	start := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	now := start
	store := NewStore(Config{
		AgentID:   "agent-quiet",
		HangAfter: time.Second,
		Now:       func() time.Time { return now },
	})
	store.SetProcess(88, "start-88", start)
	store.ObserveProcess(ProcessObservationAlive, "start-88", start)
	store.Heartbeat(Heartbeat{At: start, State: ReportedIdle, LastOutputAt: start, LastCPUChangeAt: start})
	if snap := store.Snapshot(); snap.Availability.Effective != StateAvailable {
		t.Fatalf("initial idle state = %q, want available", snap.Availability.Effective)
	}
	now = start.Add(2 * time.Second)
	store.Heartbeat(Heartbeat{At: now, State: ReportedIdle, LastOutputAt: start, LastCPUChangeAt: start})
	snap := store.Snapshot()
	if snap.Availability.Effective != StateStalled || !snap.Availability.HangSuspected {
		t.Fatalf("sustained silence state = %+v, want stalled", snap.Availability)
	}
}

func TestStoreTransitionsStaleAndGoneFreeze(t *testing.T) {
	start := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	now := start
	store := NewStore(Config{
		AgentID:    "agent-7f3a",
		StaleAfter: 15 * time.Second,
		LostAfter:  60 * time.Second,
		HangAfter:  10 * time.Minute,
		Now:        func() time.Time { return now },
	})
	snap := store.Snapshot()
	if snap.Schema != 1 || snap.AgentID != "agent-7f3a" {
		t.Fatalf("initial snapshot metadata wrong: %+v", snap)
	}
	if snap.Availability.Effective != StateUnknown {
		t.Fatalf("initial state = %q, want unknown", snap.Availability.Effective)
	}
	v0 := store.Version()

	store.SetProcess(4242, "start-1", start)
	store.ObserveProcess(ProcessObservationAlive, "start-1", start)
	store.SetRuntimeInfo(Runtime{Harness: "generic-wrapper", HarnessVersion: "0.1.0", Host: "host-1"})
	snap = store.Snapshot()
	if snap.Availability.Effective != StateUnknown || snap.Availability.Process != ProcessRunning {
		t.Fatalf("after launch before heartbeat: %+v", snap.Availability)
	}
	if snap.Runtime.PID != 4242 || snap.Runtime.Harness != "generic-wrapper" {
		t.Fatalf("runtime not recorded: %+v", snap.Runtime)
	}

	store.Heartbeat(Heartbeat{At: start, State: ReportedBusy, LastOutputAt: start, LastCPUChangeAt: start})
	snap = store.Snapshot()
	if snap.Availability.Effective != StateBusy {
		t.Fatalf("after busy heartbeat: got %q", snap.Availability.Effective)
	}
	if snap.Availability.Since != FormatTime(start) {
		t.Errorf("since = %q, want %q", snap.Availability.Since, FormatTime(start))
	}
	if store.Version() <= v0 {
		t.Errorf("version did not advance on state change")
	}
	busySince := snap.Availability.Since

	// Fresh heartbeat keeps the same state and transition time.
	now = start.Add(time.Second)
	store.Heartbeat(Heartbeat{At: now, State: ReportedBusy, LastOutputAt: now, LastCPUChangeAt: now})
	snap = store.Snapshot()
	if snap.Availability.Effective != StateBusy || snap.Availability.Since != busySince {
		t.Fatalf("same-state heartbeat changed state/since: %+v", snap.Availability)
	}

	// Stale heartbeat must never look healthy.
	now = start.Add(30 * time.Second)
	store.Refresh(now)
	snap = store.Snapshot()
	if snap.Availability.Effective == StateAvailable || snap.Availability.Effective == StateBusy {
		t.Fatalf("stale heartbeat yielded %q", snap.Availability.Effective)
	}
	if snap.Availability.Effective != StateUnknown {
		t.Fatalf("stale heartbeat state = %q, want unknown", snap.Availability.Effective)
	}
	if snap.Availability.Since != FormatTime(now) {
		t.Errorf("unknown since = %q, want %q", snap.Availability.Since, FormatTime(now))
	}

	// Idle heartbeat becomes available.
	now = start.Add(31 * time.Second)
	store.Heartbeat(Heartbeat{At: now, State: ReportedIdle, LastOutputAt: now, LastCPUChangeAt: now})
	snap = store.Snapshot()
	if snap.Availability.Effective != StateAvailable {
		t.Fatalf("idle heartbeat state = %q, want available", snap.Availability.Effective)
	}

	// Child exits: freeze the last snapshot and mark it gone with exit info.
	now = start.Add(32 * time.Second)
	code := 7
	store.MarkGone(now, &code, nil)
	gone := store.Snapshot()
	if gone.Availability.Effective != StateGone || gone.Availability.Process != ProcessGone {
		t.Fatalf("gone snapshot availability = %+v", gone.Availability)
	}
	if gone.Availability.Since != FormatTime(now) {
		t.Errorf("gone since = %q, want %q", gone.Availability.Since, FormatTime(now))
	}
	if gone.Runtime.ExitCode == nil || *gone.Runtime.ExitCode != 7 {
		t.Errorf("runtime exit code = %v, want 7", gone.Runtime.ExitCode)
	}
	if gone.Runtime.Signal != nil {
		t.Errorf("runtime signal should be nil for normal exit, got %v", *gone.Runtime.Signal)
	}
	goneHeartbeatAge := gone.Availability.HeartbeatAgeMS
	goneProgress, _ := json.Marshal(gone.Progress)
	if got, _ := json.Marshal(snap.Progress); string(got) != string(goneProgress) {
		t.Errorf("progress was not frozen: %s vs %s", got, goneProgress)
	}

	// Later clock advances and heartbeats must not change the frozen gone snapshot.
	now = start.Add(10 * time.Minute)
	store.Heartbeat(Heartbeat{At: now, State: ReportedBusy, LastOutputAt: now, LastCPUChangeAt: now})
	store.SetProcess(9999, "new", now)
	later := store.Snapshot()
	if later.Availability.Effective != StateGone {
		t.Fatalf("frozen gone snapshot changed to %q", later.Availability.Effective)
	}
	if later.Availability.HeartbeatAgeMS != goneHeartbeatAge {
		t.Errorf("frozen heartbeat age changed after clock advance: %d vs %d", later.Availability.HeartbeatAgeMS, goneHeartbeatAge)
	}
}

func TestStoreStalledAfterHangAfterWithFreshHeartbeat(t *testing.T) {
	start := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	now := start
	store := NewStore(Config{
		AgentID:    "agent-hang",
		StaleAfter: time.Hour,
		LostAfter:  2 * time.Hour,
		HangAfter:  time.Minute,
		Now:        func() time.Time { return now },
	})
	store.SetProcess(55, "start-55", start)
	store.ObserveProcess(ProcessObservationAlive, "start-55", start)
	store.Heartbeat(Heartbeat{At: start, State: ReportedBusy, LastOutputAt: start, LastCPUChangeAt: start})
	now = start.Add(2 * time.Minute)
	store.Heartbeat(Heartbeat{
		At:              now,
		State:           ReportedBusy,
		LastOutputAt:    start,
		LastCPUChangeAt: start,
	})
	snap := store.Snapshot()
	if snap.Availability.Effective != StateStalled || !snap.Availability.HangSuspected {
		t.Fatalf("got %+v, want stalled with hang_suspected", snap.Availability)
	}
}

func TestStoreFilteredSnapshotAtLevels(t *testing.T) {
	start := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	now := start
	store := NewStore(Config{AgentID: "agent-f", Now: func() time.Time { return now }})
	store.SetProcess(1234, "s", start)
	store.ObserveProcess(ProcessObservationAlive, "s", start)
	store.Heartbeat(Heartbeat{At: start, State: ReportedBusy, LastOutputAt: start, LastCPUChangeAt: start})

	for level, wantKeys := range map[policy.Level][]string{
		policy.LevelNone:     {},
		policy.LevelPresence: {"schema", "level", "withheld", "agent_id", "availability"},
		policy.LevelProgress: {"schema", "level", "withheld", "progress", "availability"},
	} {
		data, err := store.Snapshot().MarshalFiltered(level)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatal(err)
		}
		for _, k := range wantKeys {
			if _, ok := m[k]; !ok {
				t.Errorf("level %s snapshot missing %q: %s", level, k, data)
			}
		}
		if level < policy.LevelPresence {
			if _, ok := m["agent_id"]; ok {
				t.Errorf("level %s leaks agent_id: %s", level, data)
			}
			if len(m) != 0 {
				t.Errorf("level %s snapshot must be empty: %s", level, data)
			}
		}
		if level < policy.LevelRuntime {
			if _, ok := m["runtime"]; ok {
				t.Errorf("level %s leaks runtime: %s", level, data)
			}
		}
	}
	if store.Snapshot().Sensitive != nil {
		t.Errorf("M1 store must never populate sensitive")
	}
}
