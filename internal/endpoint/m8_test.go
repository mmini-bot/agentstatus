package endpoint

import (
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/policy"
)

func TestM8ExternalSnapshotFieldLevelGating(t *testing.T) {
	fixed := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	store := NewStore(Config{AgentID: "m8-levels", AdapterTracking: true, Now: func() time.Time { return fixed }})
	store.SetExternalHello("peer_cred", 3, fixed, 0, "")
	shim := true
	dropped := int64(2)
	store.UpdateExternalHeartbeat(&shim, &dropped, false, false, fixed)
	missing := false
	store.UpdateExternalRuntime("full", "peer_cred", &missing, fixed)
	store.ObserverHello("obs-1", "inst-1", fixed)
	gen := int64(3)
	pid := 123
	store.ObserverStatusBound("obs-1", "inst-1", &gen, &pid, &shim, fixed)

	newTopLevel := []string{
		"supervision", "observation", "identity_source", "observer_connected",
		"observer_last_seen_at", "generation", "observer_state", "shim_connected",
		"shim_missing", "dropped_events", "harness_restarts", "observer",
	}
	newPaths := []string{
		"supervision", "observation", "identity_source", "observer_connected",
		"observer_last_seen_at", "generation", "observer_state", "shim_connected",
		"shim_missing", "dropped_events", "harness_restarts", "observer", "observer.id",
		"observer.instance", "observer.generation", "observer.pid",
		"observer.shim_connected", "observer.last_control_at",
	}
	for _, path := range newPaths {
		level, ok := FieldLevel(path)
		if !ok {
			t.Errorf("new field %q missing from fields table", path)
			continue
		}
		if level != policy.LevelProgress {
			t.Errorf("field %q level = %v, want progress", path, level)
		}
	}

	for _, level := range []policy.Level{policy.LevelNone, policy.LevelPresence} {
		m := filteredJSON(t, store.Snapshot(), level)
		for _, key := range newTopLevel {
			if _, ok := m[key]; ok {
				t.Errorf("level %s leaked attach field %q: %v", level, key, m)
			}
		}
	}

	m := filteredJSON(t, store.Snapshot(), policy.LevelProgress)
	for _, key := range newTopLevel {
		if _, ok := m[key]; !ok {
			t.Errorf("progress snapshot missing attach field %q: %v", key, m)
		}
	}
	observer, ok := m["observer"].(map[string]any)
	if !ok {
		t.Fatalf("progress snapshot observer block = %#v", m["observer"])
	}
	for _, key := range []string{"id", "instance", "generation", "pid", "shim_connected", "last_control_at"} {
		if _, ok := observer[key]; !ok {
			t.Errorf("progress nested observer missing %q: %v", key, observer)
		}
	}

	// Leaving external mode must not expose attach fields or the nested
	// observer object at any level.
	store.ClearExternalMode()
	snap := store.Snapshot()
	if snap.Supervision != "" || snap.Observation != "" || snap.IdentitySource != "" ||
		snap.ObserverConnected != nil || snap.ObserverLastSeenAt != "" ||
		snap.Generation != nil || snap.ObserverState != "" ||
		snap.ShimConnected != nil || snap.ShimMissing != nil || snap.DroppedEvents != nil ||
		snap.HarnessRestarts != nil || snap.Observer != nil {
		t.Fatalf("cleared snapshot retained attach state: %+v", snap)
	}
	for _, level := range []policy.Level{policy.LevelPresence, policy.LevelProgress, policy.LevelRuntime} {
		m := filteredJSON(t, snap, level)
		for _, key := range newTopLevel {
			if _, ok := m[key]; ok {
				t.Errorf("cleared level %s leaked attach field %q", level, key)
			}
		}
	}
}
