package endpoint

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"math/rand"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/policy"
)

func TestHeartbeatBandBoundaries(t *testing.T) {
	stale := 15 * time.Second
	lost := 60 * time.Second
	cases := []struct {
		ageMS int64
		want  string
	}{
		{0, HeartbeatBandFresh},
		{stale.Milliseconds() - 1, HeartbeatBandFresh},
		{stale.Milliseconds(), HeartbeatBandFresh},
		{stale.Milliseconds() + 1, HeartbeatBandStale},
		{lost.Milliseconds() - 1, HeartbeatBandStale},
		{lost.Milliseconds(), HeartbeatBandStale},
		{lost.Milliseconds() + 1, HeartbeatBandLost},
	}
	for _, tc := range cases {
		if got := HeartbeatBand(tc.ageMS, stale, lost); got != tc.want {
			t.Errorf("HeartbeatBand(%dms) = %q, want %q", tc.ageMS, got, tc.want)
		}
	}
}

func baseKeySnapshot() Snapshot {
	step := int64(10)
	total := int64(20)
	progAge := int64(100)
	return Snapshot{
		Schema:  1,
		AgentID: "agent-keys",
		Availability: Availability{
			Effective:      StateBusy,
			Since:          "2026-12-27T10:00:00Z",
			HeartbeatAgeMS: 1000,
			Process:        ProcessRunning,
			HangSuspected:  false,
		},
		Progress: Progress{
			Phase:             "testing",
			Step:              &step,
			StepsTotal:        &total,
			LastProgressAgeMS: &progAge,
		},
		Runtime: Runtime{
			Harness:   "generic-wrapper",
			Model:     "model-a",
			Host:      "host-a",
			PID:       1234,
			RSSBytes:  4096,
			StartedAt: "2026-12-27T09:00:00Z",
		},
		Sensitive: &Sensitive{ConversationSummary: "summary", WorkItems: []string{"i1"}, Operator: "op"},
		Withheld:  []string{},
	}
}

func TestF4VolatileFieldsDoNotChangeKeys(t *testing.T) {
	start := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	now := start
	store := NewStore(Config{
		AgentID:         "agent-f4",
		StaleAfter:      15 * time.Second,
		LostAfter:       60 * time.Second,
		HangAfter:       time.Hour,
		Now:             func() time.Time { return now },
		AdapterTracking: true,
	})
	store.SetProcess(4242, "start-1", start)
	store.ObserveProcess(ProcessObservationAlive, "start-1", start)
	store.SetAdapterHello(4242, []string{"heartbeat", "progress"}, start)
	store.SetRuntimeInfo(Runtime{Harness: "generic-wrapper", Model: "m", Host: "h"})
	step := int64(1)
	total := int64(10)
	store.SetProgress(Progress{Phase: "testing", Step: &step, StepsTotal: &total})
	// Fresh heartbeat every second for ten minutes; ages and RSS tick but the
	// stable state stays constant.
	for i := 0; i < 600; i++ {
		now = start.Add(time.Duration(i) * time.Second)
		store.Heartbeat(Heartbeat{At: now, State: ReportedBusy, RSSBytes: uint64(4096 + i*1000)})
	}
	// Compute a reference key at the current snapshot, then tick volatile
	// fields further with the same constant state.
	snap1 := store.Snapshot()
	keys := store.Keys()
	for l := policy.LevelPresence; l <= policy.LevelHolder; l++ {
		if want := snap1.ChangeKey(l, 15*time.Second, 60*time.Second); keys[int(l)] != want {
			t.Fatalf("Store.Keys level %d = %x, want %x", l, keys[int(l)], want)
		}
	}
	ref := [5][32]byte{}
	for l := policy.LevelPresence; l <= policy.LevelHolder; l++ {
		ref[int(l)] = snap1.ChangeKey(l, 15*time.Second, 60*time.Second)
	}
	for i := 0; i < 60; i++ {
		now = now.Add(time.Second)
		store.Heartbeat(Heartbeat{At: now, State: ReportedBusy, RSSBytes: uint64(999999 + i)})
		snap := store.Snapshot()
		for l := policy.LevelPresence; l <= policy.LevelHolder; l++ {
			if got := snap.ChangeKey(l, 15*time.Second, 60*time.Second); got != ref[int(l)] {
				t.Fatalf("volatile tick at second %d changed key at level %d", i, l)
			}
		}
	}
	// Directly mutate only volatile fields of a snapshot.
	a := baseKeySnapshot()
	b := a
	b.Availability.HeartbeatAgeMS += 500
	b.Runtime.RSSBytes += 9999
	progAge := int64(7777)
	b.Progress.LastProgressAgeMS = &progAge
	for l := policy.LevelPresence; l <= policy.LevelHolder; l++ {
		if a.ChangeKey(l, 15*time.Second, 60*time.Second) != b.ChangeKey(l, 15*time.Second, 60*time.Second) {
			t.Errorf("level %d key changed on volatile-only fields", l)
		}
	}
}

func TestF5HeartbeatBandNotifiesOnlyLevel2AndAbove(t *testing.T) {
	fresh := baseKeySnapshot()
	stale := baseKeySnapshot()
	stale.Availability.HeartbeatAgeMS = (15 * time.Second).Milliseconds() + 1
	if fresh.Availability.Effective != stale.Availability.Effective {
		t.Fatal("test setup: effective state must stay equal")
	}
	kFresh1 := fresh.ChangeKey(policy.LevelPresence, 15*time.Second, 60*time.Second)
	kStale1 := stale.ChangeKey(policy.LevelPresence, 15*time.Second, 60*time.Second)
	if kFresh1 != kStale1 {
		t.Error("level 1 key changed when only heartbeat band crossed stale")
	}
	kFresh2 := fresh.ChangeKey(policy.LevelProgress, 15*time.Second, 60*time.Second)
	kStale2 := stale.ChangeKey(policy.LevelProgress, 15*time.Second, 60*time.Second)
	if kFresh2 == kStale2 {
		t.Error("level 2 key did not change when heartbeat band crossed stale")
	}
	if kFresh1 == kFresh2 {
		t.Error("level 1 and level 2 keys should differ because level is in the projection")
	}
}

func TestF6RuntimeOnlyChangeNotifiesLevel3And4Only(t *testing.T) {
	a := baseKeySnapshot()
	b := baseKeySnapshot()
	b.Runtime.Model = "model-b"
	for _, level := range []policy.Level{policy.LevelPresence, policy.LevelProgress} {
		if a.ChangeKey(level, 15*time.Second, 60*time.Second) != b.ChangeKey(level, 15*time.Second, 60*time.Second) {
			t.Errorf("level %d key changed for runtime-only change", level)
		}
	}
	for _, level := range []policy.Level{policy.LevelRuntime, policy.LevelHolder} {
		if a.ChangeKey(level, 15*time.Second, 60*time.Second) == b.ChangeKey(level, 15*time.Second, 60*time.Second) {
			t.Errorf("level %d key did not change for runtime-only change", level)
		}
	}
}

func TestSinceFlapChangesLevel1Key(t *testing.T) {
	a := baseKeySnapshot()
	b := baseKeySnapshot()
	b.Availability.Since = "2026-12-27T10:00:01Z"
	if a.ChangeKey(policy.LevelPresence, 15*time.Second, 60*time.Second) == b.ChangeKey(policy.LevelPresence, 15*time.Second, 60*time.Second) {
		t.Error("availability.since change did not change level 1 key")
	}
}

func TestStableMatchesFilterAndAddsHiddenBand(t *testing.T) {
	s := baseKeySnapshot()
	for _, level := range []policy.Level{policy.LevelPresence, policy.LevelProgress, policy.LevelRuntime, policy.LevelHolder} {
		stable := s.Stable(level, 15*time.Second, 60*time.Second)
		if _, ok := stable["availability"].(map[string]any)["heartbeat_age_ms"]; ok {
			t.Errorf("level %d stable kept heartbeat_age_ms", level)
		}
		if prog, ok := stable["progress"].(map[string]any); ok {
			if _, ok := prog["last_progress_age_ms"]; ok {
				t.Errorf("level %d stable kept last_progress_age_ms", level)
			}
		}
		if rt, ok := stable["runtime"].(map[string]any); ok {
			if _, ok := rt["rss_bytes"]; ok {
				t.Errorf("level %d stable kept rss_bytes", level)
			}
		}
		_, hasBand := stable["heartbeat_band"]
		if level >= policy.LevelProgress && !hasBand {
			t.Errorf("level %d stable missing heartbeat_band", level)
		}
		if level == policy.LevelPresence && hasBand {
			t.Errorf("level 1 stable unexpectedly has heartbeat_band")
		}
		// The stable map must never be served: Filter itself keeps volatile fields.
		served := s.Filter(level)
		if level >= policy.LevelProgress {
			avail, ok := served["availability"].(map[string]any)
			if !ok {
				t.Errorf("level %d Filter missing availability", level)
			} else if _, ok := avail["heartbeat_age_ms"]; !ok {
				t.Errorf("level %d Filter dropped served heartbeat_age_ms", level)
			}
		}
	}
}

func randomSnapshot(r *rand.Rand) Snapshot {
	s := Snapshot{
		Schema:  SchemaVersion,
		AgentID: []string{"agent-a", "agent-b"}[r.Intn(2)],
		Availability: Availability{
			Effective:      []string{StateBusy, StateAvailable, StateUnknown, StateStalled}[r.Intn(4)],
			Since:          []string{"2026-12-27T10:00:00Z", "2026-12-27T10:00:01Z"}[r.Intn(2)],
			HeartbeatAgeMS: int64(r.Intn(70000)),
			Process:        []string{ProcessRunning, ProcessGone}[r.Intn(2)],
			HangSuspected:  r.Intn(2) == 1,
		},
		Withheld: []string{},
	}
	if r.Intn(2) == 0 {
		phase := []string{"a", "b"}[r.Intn(2)]
		step := int64(r.Intn(5))
		total := int64(10)
		age := int64(r.Intn(1000))
		s.Progress = Progress{Phase: phase, Step: &step, StepsTotal: &total, LastProgressAgeMS: &age}
	}
	if r.Intn(2) == 0 {
		s.Runtime = Runtime{
			Harness:  []string{"h1", "h2"}[r.Intn(2)],
			Model:    []string{"m1", "m2"}[r.Intn(2)],
			Host:     "host",
			PID:      100 + r.Intn(2),
			RSSBytes: uint64(r.Intn(1000000)),
		}
	}
	if r.Intn(2) == 0 {
		s.Sensitive = &Sensitive{ConversationSummary: []string{"x", "y"}[r.Intn(2)]}
	}
	if r.Intn(3) == 0 {
		s.Withheld = append(s.Withheld, "runtime.model")
	}
	return s
}

func TestPropertyKeyEqualsStableProjection(t *testing.T) {
	r := rand.New(rand.NewSource(20261227))
	levels := []policy.Level{policy.LevelPresence, policy.LevelProgress, policy.LevelRuntime, policy.LevelHolder}
	for i := 0; i < 1000; i++ {
		a := randomSnapshot(r)
		b := a
		if i%2 == 1 {
			b = randomSnapshot(r)
		} else {
			// Perturb one or two random fields to get near-miss pairs.
			switch r.Intn(7) {
			case 0:
				b.Availability.HeartbeatAgeMS = int64(r.Intn(70000))
			case 1:
				b.Availability.Effective = []string{StateBusy, StateUnknown}[r.Intn(2)]
			case 2:
				b.Availability.Since = "2026-12-27T10:00:02Z"
			case 3:
				b.Runtime.RSSBytes = uint64(r.Intn(1000000))
			case 4:
				if b.Progress.LastProgressAgeMS != nil {
					v := int64(r.Intn(1000))
					b.Progress.LastProgressAgeMS = &v
				}
			case 5:
				b.Runtime.Model = []string{"m1", "m2"}[r.Intn(2)]
			case 6:
				b.AgentID = []string{"agent-a", "agent-b"}[r.Intn(2)]
			}
		}
		for _, level := range levels {
			sa, _ := a.StableJSON(level, 15*time.Second, 60*time.Second)
			sb, _ := b.StableJSON(level, 15*time.Second, 60*time.Second)
			hash := sha256.Sum256(sa)
			ka := a.ChangeKey(level, 15*time.Second, 60*time.Second)
			kb := b.ChangeKey(level, 15*time.Second, 60*time.Second)
			if ka != hash {
				t.Fatalf("iteration %d level %d: key is not SHA-256 of canonical stable JSON", i, level)
			}
			if bytes.Equal(sa, sb) != (ka == kb) {
				t.Fatalf("iteration %d level %d: key equality disagrees with stable projection equality\nA=%s\nB=%s", i, level, sa, sb)
			}
			// For level 1 no band exists, so the stable projection is exactly
			// the served bytes minus volatile fields.
			if level == policy.LevelPresence {
				servedA := stripVolatileForTest(t, a, level)
				servedB := stripVolatileForTest(t, b, level)
				if bytes.Equal(servedA, servedB) != (ka == kb) {
					t.Fatalf("iteration %d level 1: key equality disagrees with served-minus-volatile bytes", i)
				}
			}
		}
	}
}

func stripVolatileForTest(t *testing.T, s Snapshot, level policy.Level) []byte {
	t.Helper()
	m := s.Filter(level)
	for _, path := range volatileFieldPaths() {
		deleteAtPath(m, path)
	}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestHeartbeatBandTransitionBumpsVersionAndChangesOnlyLevel2Key(t *testing.T) {
	start := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	now := start
	staleAfter := 2 * time.Second
	lostAfter := 4 * time.Second
	store := NewStore(Config{
		AgentID:    "agent-band",
		StaleAfter: staleAfter,
		LostAfter:  lostAfter,
		HangAfter:  time.Hour,
		Now:        func() time.Time { return now },
	})
	store.SetProcess(4242, "start-1", start)
	store.ObserveProcess(ProcessObservationAlive, "start-1", start)
	store.Heartbeat(Heartbeat{
		At:              start,
		State:           ReportedBusy,
		LastOutputAt:    start,
		LastCPUChangeAt: start,
	})

	// Move past stale but before lost: legacy mode reports unknown for both
	// bands, so the stale -> lost transition leaves effective availability
	// unchanged while the level >= 2 hidden band changes.
	now = start.Add(3 * time.Second)
	store.Refresh(now)
	vStale, keysStale := store.VersionAndKeys()
	if band := HeartbeatBand(store.Snapshot().Availability.HeartbeatAgeMS, staleAfter, lostAfter); band != HeartbeatBandStale {
		t.Fatalf("setup band at 3s = %q, want stale", band)
	}
	now = start.Add(5 * time.Second)
	store.Refresh(now)
	vLost, keysLost := store.VersionAndKeys()
	if vLost <= vStale {
		t.Fatalf("version did not advance on heartbeat band change: %d -> %d", vStale, vLost)
	}
	if keysLost[1] != keysStale[1] {
		t.Fatal("level 1 key changed on a heartbeat-band-only transition")
	}
	if keysLost[2] == keysStale[2] {
		t.Fatal("level 2 key did not change on heartbeat band transition")
	}
	// Cache returns the same keys for the same version.
	vCached, keysCached := store.VersionAndKeys()
	if vCached != vLost || keysCached != keysLost {
		t.Fatalf("VersionAndKeys cache mismatch: (%d,%x) want (%d,%x)", vCached, keysCached, vLost, keysLost)
	}
}
