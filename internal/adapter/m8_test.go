package adapter

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
)

func TestM8DecoderToleratesAttachModeMembers(t *testing.T) {
	declared := map[string]bool{
		SignalHeartbeat: true,
		SignalRuntime:   true,
		SignalProgress:  true,
	}
	hello := `{"type":"hello","adapter":"a","version":"1","signals":["heartbeat","runtime","progress"],"agent_pid":10,"agent_start":"s1","supervision":"external","identity_source":"peer_cred","identity_corroborated":true,"observer_pid":20,"observer_start_token":"s2","observer_instance":"abc","session_seq":3,"generation":4}`
	msg, rej := DecodeMessage([]byte(hello), false, nil)
	if rej != nil {
		t.Fatalf("attach hello rejected: %+v", rej)
	}
	h, ok := msg.(*Hello)
	if !ok || h.Supervision != "external" || h.IdentitySource != "peer_cred" ||
		h.IdentityCorroborated == nil || !*h.IdentityCorroborated ||
		h.ObserverPID != 20 || h.ObserverStartToken != "s2" ||
		h.ObserverInstance != "abc" || h.SessionSeq != 3 || h.Generation != 4 {
		t.Fatalf("decoded hello = %#v", msg)
	}

	hb := `{"type":"heartbeat","state":"busy","shim_connected":false,"last_shim_event_at":"2027-01-01T00:00:00Z","events_stale":true,"conflict":false,"shim_session":"n1","shim_seq":7,"dropped_events":0}`
	msg, rej = DecodeMessage([]byte(hb), true, declared)
	if rej != nil {
		t.Fatalf("attach heartbeat rejected: %+v", rej)
	}
	b, ok := msg.(*Heartbeat)
	if !ok || b.ShimConnected == nil || *b.ShimConnected ||
		b.EventsStale == nil || !*b.EventsStale ||
		b.Conflict == nil || *b.Conflict ||
		b.ShimSession != "n1" || b.ShimSeq == nil || *b.ShimSeq != 7 ||
		b.DroppedEvents == nil || *b.DroppedEvents != 0 ||
		b.LastShimEventAt != "2027-01-01T00:00:00Z" {
		t.Fatalf("decoded heartbeat = %#v", msg)
	}

	rt := `{"type":"runtime","observation":"full","identity_source":"peer_cred","shim_missing":false,"exit_observed":{"at":"2027-01-01T00:00:01Z","via":"pidfd"}}`
	msg, rej = DecodeMessage([]byte(rt), true, declared)
	if rej != nil {
		t.Fatalf("attach runtime rejected: %+v", rej)
	}
	r, ok := msg.(*Runtime)
	if !ok || r.Observation != "full" || r.IdentitySource != "peer_cred" ||
		r.ShimMissing == nil || *r.ShimMissing ||
		r.ExitObserved == nil || r.ExitObserved.Via != "pidfd" ||
		r.ExitObserved.At != "2027-01-01T00:00:01Z" {
		t.Fatalf("decoded runtime = %#v", msg)
	}
}

func TestM8DecoderRejectsBadTypesAndUnknownMembersElsewhere(t *testing.T) {
	declared := map[string]bool{
		SignalHeartbeat: true,
		SignalRuntime:   true,
		SignalProgress:  true,
	}
	validHello := func() map[string]any {
		return map[string]any{
			"type": "hello", "adapter": "a", "version": "1",
			"signals":   []string{"heartbeat", "runtime", "progress"},
			"agent_pid": 10, "agent_start": "s1",
			"supervision": "external", "identity_source": "peer_cred",
			"identity_corroborated": true, "observer_pid": 20,
			"observer_start_token": "s2", "observer_instance": "abc",
			"session_seq": 3, "generation": 4,
		}
	}
	validHeartbeat := func() map[string]any {
		return map[string]any{
			"type": "heartbeat", "state": "busy",
			"shim_connected": false, "last_shim_event_at": "2027-01-01T00:00:00Z",
			"events_stale": true, "conflict": false, "shim_session": "n1",
			"shim_seq": 7, "dropped_events": 0,
		}
	}
	validRuntime := func() map[string]any {
		return map[string]any{
			"type": "runtime", "observation": "full", "identity_source": "peer_cred",
			"shim_missing":  false,
			"exit_observed": map[string]any{"at": "2027-01-01T00:00:01Z", "via": "pidfd"},
		}
	}
	type decodeCase struct {
		name   string
		base   func() map[string]any
		member string
		value  any
		hello  bool
		path   string
		reason string
	}
	cases := []decodeCase{
		{name: "hello supervision type", base: validHello, member: "supervision", value: 5, path: "hello.supervision", reason: "must be a string"},
		{name: "hello identity_source type", base: validHello, member: "identity_source", value: 5, path: "hello.identity_source", reason: "must be a string"},
		{name: "hello identity_corroborated type", base: validHello, member: "identity_corroborated", value: "yes", path: "hello.identity_corroborated", reason: "must be a boolean"},
		{name: "hello observer_pid type", base: validHello, member: "observer_pid", value: "1", path: "hello.observer_pid", reason: "must be an integer"},
		{name: "hello observer_pid zero", base: validHello, member: "observer_pid", value: 0, path: "hello.observer_pid", reason: "must be positive"},
		{name: "hello observer_pid negative", base: validHello, member: "observer_pid", value: -1, path: "hello.observer_pid", reason: "must not be negative"},
		{name: "hello observer_start_token type", base: validHello, member: "observer_start_token", value: 1, path: "hello.observer_start_token", reason: "must be a string"},
		{name: "hello observer_instance type", base: validHello, member: "observer_instance", value: 1, path: "hello.observer_instance", reason: "must be a string"},
		{name: "hello session_seq type", base: validHello, member: "session_seq", value: "1", path: "hello.session_seq", reason: "must be an integer"},
		{name: "hello generation type", base: validHello, member: "generation", value: 1.5, path: "hello.generation", reason: "must be an integer"},
		{name: "hello supervision enum", base: validHello, member: "supervision", value: "bogus", path: "hello.supervision", reason: "must be parent or external"},
		{name: "hello unknown member", base: validHello, member: "bogus", value: 1, path: "bogus", reason: "unknown field"},
		{name: "heartbeat shim_connected type", base: validHeartbeat, member: "shim_connected", value: 1, hello: true, path: "heartbeat.shim_connected", reason: "must be a boolean"},
		{name: "heartbeat last_shim_event_at timestamp", base: validHeartbeat, member: "last_shim_event_at", value: "bad", hello: true, path: "heartbeat.last_shim_event_at", reason: "must be an RFC3339 timestamp"},
		{name: "heartbeat events_stale type", base: validHeartbeat, member: "events_stale", value: "no", hello: true, path: "heartbeat.events_stale", reason: "must be a boolean"},
		{name: "heartbeat conflict type", base: validHeartbeat, member: "conflict", value: 1, hello: true, path: "heartbeat.conflict", reason: "must be a boolean"},
		{name: "heartbeat shim_session type", base: validHeartbeat, member: "shim_session", value: 1, hello: true, path: "heartbeat.shim_session", reason: "must be a string"},
		{name: "heartbeat shim_seq type", base: validHeartbeat, member: "shim_seq", value: "1", hello: true, path: "heartbeat.shim_seq", reason: "must be an integer"},
		{name: "heartbeat dropped_events negative", base: validHeartbeat, member: "dropped_events", value: -1, hello: true, path: "heartbeat.dropped_events", reason: "must not be negative"},
		{name: "heartbeat unknown member", base: validHeartbeat, member: "observer_pid", value: 1, hello: true, path: "observer_pid", reason: "unknown field"},
		{name: "runtime observation enum", base: validRuntime, member: "observation", value: "bad", hello: true, path: "runtime.observation", reason: "must be full or liveness_only"},
		{name: "runtime observation type", base: validRuntime, member: "observation", value: 1, hello: true, path: "runtime.observation", reason: "must be a string"},
		{name: "runtime identity_source enum", base: validRuntime, member: "identity_source", value: "bad", hello: true, path: "runtime.identity_source", reason: "must be spawn, peer_cred, supervisor or token"},
		{name: "runtime shim_missing type", base: validRuntime, member: "shim_missing", value: "no", hello: true, path: "runtime.shim_missing", reason: "must be a boolean"},
		{name: "runtime exit_observed type", base: validRuntime, member: "exit_observed", value: "x", hello: true, path: "runtime.exit_observed", reason: "must be an exit observation object"},
		{name: "runtime exit_observed via", base: validRuntime, member: "exit_observed", value: map[string]any{"at": "2027-01-01T00:00:00Z", "via": "bad"}, hello: true, path: "runtime.exit_observed", reason: "must be an exit observation object"},
		{name: "runtime exit_observed at", base: validRuntime, member: "exit_observed", value: map[string]any{"at": "bad", "via": "poll"}, hello: true, path: "runtime.exit_observed", reason: "must be an RFC3339 timestamp"},
		{name: "runtime exit_observed extra", base: validRuntime, member: "exit_observed", value: map[string]any{"at": "2027-01-01T00:00:00Z", "via": "poll", "extra": 1}, hello: true, path: "runtime.exit_observed", reason: "must be an exit observation object"},
		{name: "runtime unknown member", base: validRuntime, member: "session_seq", value: 1, hello: true, path: "session_seq", reason: "unknown field"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := tc.base()
			fixture[tc.member] = tc.value
			data, err := json.Marshal(fixture)
			if err != nil {
				t.Fatal(err)
			}
			msg, rej := DecodeMessage(data, tc.hello, declared)
			if rej == nil || msg != nil {
				t.Fatalf("fixture %s accepted as %#v", data, msg)
			}
			if len(rej.Rejected) == 0 || rej.Rejected[0] != tc.path {
				t.Fatalf("rejected path = %v, want %q (reason %q)", rej.Rejected, tc.path, rej.Reason)
			}
			if rej.Reason != tc.reason {
				t.Fatalf("rejection reason = %q, want %q", rej.Reason, tc.reason)
			}
		})
	}
	if msg, rej := DecodeMessage([]byte(`{"type":"progress","phase":"p","shim_connected":true}`), true, declared); rej == nil || msg != nil {
		t.Errorf("progress with attach member accepted as %#v", msg)
	} else if len(rej.Rejected) == 0 || rej.Rejected[0] != "shim_connected" || rej.Reason != "unknown field" {
		t.Errorf("progress unknown member rejection = %+v", rej)
	}
}

func m8ProcMap(t *testing.T, store *endpoint.Store) (*Ingest, map[int]string) {
	t.Helper()
	procs := map[int]string{}
	ing := NewIngest(IngestConfig{Store: store})
	ing.checkProcess = func(pid int, expectedStart string) (endpoint.ProcessObservation, string) {
		start, ok := procs[pid]
		if !ok {
			return endpoint.ProcessObservationGone, ""
		}
		if expectedStart != "" && start != expectedStart {
			return endpoint.ProcessObservationGone, start
		}
		return endpoint.ProcessObservationAlive, start
	}
	return ing, procs
}

func m8ExternalHello(agentPID int, agentStart string, obsPID int, obsStart, instance string, gen int64) *Hello {
	return &Hello{
		Adapter: "attach-test", Signals: []string{SignalHeartbeat, SignalRuntime, SignalProgress},
		AgentPID: agentPID, AgentStart: agentStart,
		Supervision: "external", IdentitySource: "peer_cred",
		ObserverPID: obsPID, ObserverStartToken: obsStart,
		ObserverInstance: instance, SessionSeq: 1, Generation: gen,
	}
}

func TestM8ExternalHelloValidationAndSnapshot(t *testing.T) {
	fixed := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	store := endpoint.NewStore(endpoint.Config{AgentID: "m8-ext", AdapterTracking: true, Now: func() time.Time { return fixed }})
	ing, procs := m8ProcMap(t, store)
	procs[101] = "agent-1"
	procs[202] = "obs-1"

	// observer_pid must equal the adapter connection peer pid.
	err := ing.OnAdapterHello(Peer{PID: 999, Generation: 1}, m8ExternalHello(101, "agent-1", 202, "obs-1", "inst-1", 1), fixed)
	var rej *RejectError
	if !errors.As(err, &rej) || rej.Reason != "observer_pid does not match peer" || rej.Rejected[0] != "hello.observer_pid" {
		t.Fatalf("observer pid mismatch rejection = %+v err=%v", rej, err)
	}
	// observer_start_token must verify live.
	err = ing.OnAdapterHello(Peer{PID: 202, Generation: 1}, m8ExternalHello(101, "agent-1", 202, "wrong-token", "inst-1", 1), fixed)
	rej = nil
	if !errors.As(err, &rej) || rej.Reason != "cannot verify observer process identity" || rej.Rejected[0] != "hello.observer_start_token" {
		t.Fatalf("observer token rejection = %+v err=%v", rej, err)
	}
	if store.ExternalSupervision() {
		t.Fatal("rejected external hello activated external supervision")
	}

	if err := ing.OnAdapterHello(Peer{PID: 202, Generation: 2}, m8ExternalHello(101, "agent-1", 202, "obs-1", "inst-1", 1), fixed); err != nil {
		t.Fatalf("external hello: %v", err)
	}
	snap := store.Snapshot()
	if snap.Supervision != "external" || snap.IdentitySource != "peer_cred" ||
		snap.ObserverConnected == nil || !*snap.ObserverConnected ||
		snap.ObserverState != "attached" || snap.Generation == nil || *snap.Generation != 1 ||
		snap.ObserverLastSeenAt == "" ||
		snap.HarnessRestarts == nil || *snap.HarnessRestarts != 0 {
		t.Fatalf("external hello snapshot = %+v", snap)
	}
	shim := true
	stale := false
	conflict := false
	dropped := int64(3)
	seq := int64(9)
	if err := ing.OnAdapterHeartbeat(Peer{PID: 202, Generation: 2}, &Heartbeat{
		State: "busy", ShimConnected: &shim, EventsStale: &stale, Conflict: &conflict,
		DroppedEvents: &dropped, ShimSeq: &seq,
	}, fixed); err != nil {
		t.Fatalf("external heartbeat: %v", err)
	}
	snap = store.Snapshot()
	if snap.ShimConnected == nil || !*snap.ShimConnected ||
		snap.DroppedEvents == nil || *snap.DroppedEvents != 3 ||
		snap.ObserverState != "attached" {
		t.Fatalf("heartbeat snapshot = %+v", snap)
	}
	stale = true
	conflict = true
	_ = ing.OnAdapterHeartbeat(Peer{PID: 202, Generation: 2}, &Heartbeat{
		State: "busy", ShimConnected: &shim, EventsStale: &stale, Conflict: &conflict,
		DroppedEvents: &dropped, ShimSeq: &seq,
	}, fixed)
	if snap := store.Snapshot(); snap.ObserverState != "conflict" {
		t.Fatalf("conflict observer_state = %q", snap.ObserverState)
	}
	conflict = false
	_ = ing.OnAdapterHeartbeat(Peer{PID: 202, Generation: 2}, &Heartbeat{
		State: "busy", ShimConnected: &shim, EventsStale: &stale, Conflict: &conflict,
		DroppedEvents: &dropped, ShimSeq: &seq,
	}, fixed)
	if snap := store.Snapshot(); snap.ObserverState != "shim_silent" {
		t.Fatalf("stale observer_state = %q", snap.ObserverState)
	}
	missing := true
	if err := ing.OnAdapterRuntime(Peer{PID: 202, Generation: 2}, &Runtime{
		Observation: "full", IdentitySource: "peer_cred", ShimMissing: &missing,
	}, fixed); err != nil {
		t.Fatalf("external runtime: %v", err)
	}
	snap = store.Snapshot()
	if snap.Observation != "full" || snap.IdentitySource != "peer_cred" {
		t.Fatalf("runtime snapshot = %+v", snap)
	}
	// exit_observed goes gone immediately.
	if err := ing.OnAdapterRuntime(Peer{PID: 202, Generation: 2}, &Runtime{
		ExitObserved: &ExitObserved{At: fixed.Format(time.RFC3339), Via: "poll"},
	}, fixed); err != nil {
		t.Fatalf("exit observed runtime: %v", err)
	}
	if snap := store.Snapshot(); snap.Availability.Effective != endpoint.StateGone {
		t.Fatalf("exit_observed effective = %q, want gone", snap.Availability.Effective)
	}
}

func TestM8ExternalLivenessOnlyShimMissingTransitions(t *testing.T) {
	fixed := time.Date(2027, 1, 16, 12, 0, 0, 0, time.UTC)
	store := endpoint.NewStore(endpoint.Config{AgentID: "m8-liveness", AdapterTracking: true, Now: func() time.Time { return fixed }})
	ing, procs := m8ProcMap(t, store)
	procs[101] = "agent-1"
	procs[202] = "obs-1"
	if err := ing.OnAdapterHello(Peer{PID: 202, Generation: 1}, m8ExternalHello(101, "agent-1", 202, "obs-1", "inst-1", 1), fixed); err != nil {
		t.Fatalf("external hello: %v", err)
	}
	shim := true
	stale := false
	conflict := false
	dropped := int64(0)
	if err := ing.OnAdapterHeartbeat(Peer{PID: 202, Generation: 1}, &Heartbeat{
		State: "busy", ShimConnected: &shim, EventsStale: &stale, Conflict: &conflict, DroppedEvents: &dropped,
	}, fixed); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	missing := false
	if err := ing.OnAdapterRuntime(Peer{PID: 202, Generation: 1}, &Runtime{
		Observation: "full", IdentitySource: "peer_cred", ShimMissing: &missing,
	}, fixed); err != nil {
		t.Fatalf("full runtime: %v", err)
	}
	snap := store.Snapshot()
	if snap.Availability.Effective != endpoint.StateBusy || snap.Observation != "full" ||
		snap.ShimMissing == nil || *snap.ShimMissing || snap.ObserverState != "attached" {
		t.Fatalf("full snapshot = %+v", snap)
	}

	// Shim disconnect: liveness-only reporting must not change liveness.
	missing = true
	if err := ing.OnAdapterRuntime(Peer{PID: 202, Generation: 1}, &Runtime{
		Observation: "liveness_only", IdentitySource: "peer_cred", ShimMissing: &missing,
	}, fixed); err != nil {
		t.Fatalf("liveness_only runtime: %v", err)
	}
	snap = store.Snapshot()
	if snap.Availability.Effective != endpoint.StateBusy || snap.Observation != "liveness_only" ||
		snap.ShimMissing == nil || !*snap.ShimMissing || snap.ObserverState != "shim_silent" ||
		snap.ObserverConnected == nil || !*snap.ObserverConnected {
		t.Fatalf("liveness_only snapshot = %+v", snap)
	}
	if gone, _ := store.IsGone(); gone {
		t.Fatal("liveness_only marked the agent gone")
	}

	// Same-H shim reconnect returns to full with shim_missing false.
	shim = true
	if err := ing.OnAdapterHeartbeat(Peer{PID: 202, Generation: 1}, &Heartbeat{
		State: "busy", ShimConnected: &shim, EventsStale: &stale, Conflict: &conflict, DroppedEvents: &dropped,
	}, fixed); err != nil {
		t.Fatalf("reconnect heartbeat: %v", err)
	}
	missing = false
	if err := ing.OnAdapterRuntime(Peer{PID: 202, Generation: 1}, &Runtime{
		Observation: "full", IdentitySource: "peer_cred", ShimMissing: &missing,
	}, fixed); err != nil {
		t.Fatalf("reconnect runtime: %v", err)
	}
	snap = store.Snapshot()
	if snap.Availability.Effective != endpoint.StateBusy || snap.Observation != "full" ||
		snap.ShimMissing == nil || *snap.ShimMissing || snap.ObserverState != "attached" {
		t.Fatalf("reconnected snapshot = %+v", snap)
	}
}

func TestM8ExternalConflictFencingDuplicateAndElastic(t *testing.T) {
	fixed := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	store := endpoint.NewStore(endpoint.Config{AgentID: "m8-fence", AdapterTracking: true, Now: func() time.Time { return fixed }})
	ing, procs := m8ProcMap(t, store)
	procs[101] = "agent-1"
	procs[102] = "agent-2"
	procs[202] = "obs-1"

	if err := ing.OnAdapterHello(Peer{PID: 202, Generation: 1}, m8ExternalHello(101, "agent-1", 202, "obs-1", "inst-1", 1), fixed); err != nil {
		t.Fatalf("first external hello: %v", err)
	}
	// Duplicate hello for the active healthy connection.
	err := ing.OnAdapterHello(Peer{PID: 202, Generation: 2}, m8ExternalHello(101, "agent-1", 202, "obs-1", "inst-2", 1), fixed)
	var rej *RejectError
	if !errors.As(err, &rej) || rej.Reason != "duplicate hello" {
		t.Fatalf("duplicate hello = %+v err=%v", rej, err)
	}
	// Different live identity is rejected and the existing binding stays.
	err = ing.OnAdapterHello(Peer{PID: 202, Generation: 2}, m8ExternalHello(102, "agent-2", 202, "obs-1", "inst-2", 1), fixed)
	rej = nil
	if !errors.As(err, &rej) || rej.Reason != "identity_conflict" || rej.Rejected[0] != "hello.agent_pid" {
		t.Fatalf("identity conflict = %+v err=%v", rej, err)
	}
	if pid, start := store.ProcessIdentity(); pid != 101 || start != "agent-1" {
		t.Fatalf("binding changed after conflict: %d/%q", pid, start)
	}
	// Once the old identity no longer verifies live, the new hello replaces it.
	delete(procs, 101)
	if err := ing.OnAdapterHello(Peer{PID: 202, Generation: 2}, m8ExternalHello(102, "agent-2", 202, "obs-1", "inst-2", 2), fixed); err != nil {
		t.Fatalf("replacement hello: %v", err)
	}
	if pid, start := store.ProcessIdentity(); pid != 102 || start != "agent-2" {
		t.Fatalf("replacement identity = %d/%q", pid, start)
	}
	snap := store.Snapshot()
	if snap.HarnessRestarts == nil || *snap.HarnessRestarts != 1 {
		t.Fatalf("harness_restarts = %v, want 1", snap.HarnessRestarts)
	}

	// External supervision auto-enables elastic re-attach even when the
	// endpoint was configured non-elastic, but exit_observed never disables
	// live-identity fencing.
	extStore := endpoint.NewStore(endpoint.Config{AgentID: "m8-elastic-ext", AdapterTracking: true, Now: func() time.Time { return fixed }})
	extIng, extProcs := m8ProcMap(t, extStore)
	extProcs[101] = "a1"
	extProcs[102] = "a2"
	extProcs[202] = "obs"
	if err := extIng.OnAdapterHello(Peer{PID: 202, Generation: 1}, m8ExternalHello(101, "a1", 202, "obs", "i1", 1), fixed); err != nil {
		t.Fatal(err)
	}
	if err := extIng.OnAdapterRuntime(Peer{PID: 202, Generation: 1}, &Runtime{ExitObserved: &ExitObserved{At: fixed.Format(time.RFC3339), Via: "wait"}}, fixed); err != nil {
		t.Fatal(err)
	}
	if gone, _ := extStore.IsGone(); !gone {
		t.Fatal("exit_observed did not mark gone")
	}
	// Process 101 is deliberately still live: the observer assertion must not
	// replace a live old H.
	err = extIng.OnAdapterHello(Peer{PID: 202, Generation: 2}, m8ExternalHello(102, "a2", 202, "obs", "i1", 2), fixed)
	rej = nil
	if !errors.As(err, &rej) || rej.Reason != "identity_conflict" {
		t.Fatalf("replacement while old H verifies live = %+v err=%v", rej, err)
	}
	if pid, start := extStore.ProcessIdentity(); pid != 101 || start != "a1" {
		t.Fatalf("live identity replaced after exit_observed: %d/%q", pid, start)
	}
	// Once the old H no longer verifies live, the external elastic re-attach
	// succeeds even though the endpoint was configured non-elastic.
	delete(extProcs, 101)
	if err := extIng.OnAdapterHello(Peer{PID: 202, Generation: 2}, m8ExternalHello(102, "a2", 202, "obs", "i1", 2), fixed); err != nil {
		t.Fatalf("external elastic re-attach failed: %v", err)
	}
	if gone, _ := extStore.IsGone(); gone {
		t.Fatal("external re-attach stayed gone")
	}
	// Parent mode remains non-elastic.
	parentStore := endpoint.NewStore(endpoint.Config{AgentID: "m8-elastic-parent", AdapterTracking: true, Now: func() time.Time { return fixed }})
	parentIng, parentProcs := m8ProcMap(t, parentStore)
	parentProcs[101] = "a1"
	parentProcs[102] = "a2"
	if err := parentIng.OnAdapterHello(Peer{PID: 202, Generation: 1}, &Hello{Adapter: "p", Signals: []string{SignalHeartbeat}, AgentPID: 101, AgentStart: "a1"}, fixed); err != nil {
		t.Fatal(err)
	}
	parentStore.MarkGone(fixed, nil, nil)
	err = parentIng.OnAdapterHello(Peer{PID: 202, Generation: 2}, &Hello{Adapter: "p", Signals: []string{SignalHeartbeat}, AgentPID: 102, AgentStart: "a2"}, fixed)
	rej = nil
	if !errors.As(err, &rej) || rej.Reason != "re-attach not allowed for pinned agent identity" {
		t.Fatalf("parent non-elastic reattach = %+v err=%v", rej, err)
	}
}

func TestM8ParentModeIgnoresAttachMembers(t *testing.T) {
	fixed := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	store := endpoint.NewStore(endpoint.Config{AgentID: "m8-parent", AdapterTracking: true, Now: func() time.Time { return fixed }})
	ing, procs := m8ProcMap(t, store)
	procs[101] = "a1"
	h := &Hello{
		Adapter: "p", Signals: []string{SignalHeartbeat, SignalRuntime}, AgentPID: 101, AgentStart: "a1",
		Supervision: "parent", IdentitySource: "peer_cred", Generation: 5,
	}
	if err := ing.OnAdapterHello(Peer{PID: 202, Generation: 1}, h, fixed); err != nil {
		t.Fatalf("parent hello: %v", err)
	}
	shim := true
	stale := false
	conflict := false
	dropped := int64(1)
	if err := ing.OnAdapterHeartbeat(Peer{PID: 202, Generation: 1}, &Heartbeat{State: "busy", ShimConnected: &shim, EventsStale: &stale, Conflict: &conflict, DroppedEvents: &dropped}, fixed); err != nil {
		t.Fatalf("parent heartbeat: %v", err)
	}
	if err := ing.OnAdapterRuntime(Peer{PID: 202, Generation: 1}, &Runtime{Observation: "full"}, fixed); err != nil {
		t.Fatalf("parent runtime: %v", err)
	}
	snap := store.Snapshot()
	if snap.Supervision != "" || snap.Observation != "" || snap.IdentitySource != "" ||
		snap.ObserverConnected != nil || snap.Generation != nil || snap.ShimConnected != nil ||
		snap.DroppedEvents != nil || snap.HarnessRestarts != nil || snap.Observer != nil {
		t.Fatalf("parent snapshot exposed attach fields: %+v", snap)
	}
}

func TestM8ParentModeChangedStartedAtStillRejected(t *testing.T) {
	fixed := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	store := endpoint.NewStore(endpoint.Config{AgentID: "m8-parent-started", AdapterTracking: true, Now: func() time.Time { return fixed }})
	ing, procs := m8ProcMap(t, store)
	procs[101] = "a1"
	first := &Hello{
		Adapter: "p", Signals: []string{SignalHeartbeat}, AgentPID: 101, AgentStart: "a1",
		AgentStartedAt: fixed.Format(time.RFC3339),
	}
	if err := ing.OnAdapterHello(Peer{PID: 202, Generation: 1}, first, fixed); err != nil {
		t.Fatalf("first parent hello: %v", err)
	}
	if got := store.ProcessStartedAt(); !got.Equal(fixed) {
		t.Fatalf("process started_at = %v, want %v", got, fixed)
	}
	changed := *first
	changed.AgentStartedAt = fixed.Add(time.Hour).Format(time.RFC3339)
	err := ing.OnAdapterHello(Peer{PID: 202, Generation: 2}, &changed, fixed.Add(time.Minute))
	var rej *RejectError
	if !errors.As(err, &rej) || rej.Reason != "agent_started_at does not match monitored process" ||
		len(rej.Rejected) != 1 || rej.Rejected[0] != "hello.agent_started_at" {
		t.Fatalf("changed started_at rejection = %+v err=%v", rej, err)
	}
	if got := store.ProcessStartedAt(); !got.Equal(fixed) {
		t.Fatalf("rejected hello changed process started_at to %v, want %v", got, fixed)
	}
	if store.ExternalSupervision() {
		t.Fatal("parent hello activated external supervision")
	}
}

func TestM8ExternalConfiguredPinsCannotBeBypassed(t *testing.T) {
	fixed := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)

	t.Run("configured pid pin", func(t *testing.T) {
		store := endpoint.NewStore(endpoint.Config{AgentID: "m8-pin-pid", AdapterTracking: true, Now: func() time.Time { return fixed }})
		ing := NewIngest(IngestConfig{Store: store, AgentPID: 101, AgentStart: "a1"})
		procs := map[int]string{101: "a1", 102: "a2", 202: "obs"}
		ing.checkProcess = func(pid int, expectedStart string) (endpoint.ProcessObservation, string) {
			start, ok := procs[pid]
			if !ok {
				return endpoint.ProcessObservationGone, ""
			}
			if expectedStart != "" && start != expectedStart {
				return endpoint.ProcessObservationGone, start
			}
			return endpoint.ProcessObservationAlive, start
		}
		// A first external hello cannot select a different configured PID.
		err := ing.OnAdapterHello(Peer{PID: 202, Generation: 1}, m8ExternalHello(102, "a2", 202, "obs", "i1", 1), fixed)
		var rej *RejectError
		if !errors.As(err, &rej) || rej.Reason != "agent_pid does not match registration" {
			t.Fatalf("first external hello bypassed configured pid: %+v err=%v", rej, err)
		}
		if store.ExternalSupervision() {
			t.Fatal("rejected hello enabled external supervision")
		}
		if err := ing.OnAdapterHello(Peer{PID: 202, Generation: 1}, m8ExternalHello(101, "a1", 202, "obs", "i1", 1), fixed); err != nil {
			t.Fatalf("matching external hello: %v", err)
		}
		// A different live PID is rejected as a configured registration mismatch.
		err = ing.OnAdapterHello(Peer{PID: 202, Generation: 2}, m8ExternalHello(102, "a2", 202, "obs", "i2", 2), fixed)
		rej = nil
		if !errors.As(err, &rej) || rej.Reason != "agent_pid does not match registration" {
			t.Fatalf("live external pin bypass = %+v err=%v", rej, err)
		}
		// After the old process is gone, a pinned endpoint still refuses a new PID.
		if err := ing.OnAdapterRuntime(Peer{PID: 202, Generation: 1}, &Runtime{ExitObserved: &ExitObserved{At: fixed.Format(time.RFC3339), Via: "wait"}}, fixed); err != nil {
			t.Fatal(err)
		}
		err = ing.OnAdapterHello(Peer{PID: 202, Generation: 2}, m8ExternalHello(102, "a2", 202, "obs", "i2", 2), fixed)
		rej = nil
		if !errors.As(err, &rej) || rej.Reason != "re-attach not allowed for pinned agent identity" {
			t.Fatalf("gone external pin bypass = %+v err=%v", rej, err)
		}
		if pid, start := store.ProcessIdentity(); pid != 101 || start != "a1" {
			t.Fatalf("pinned identity changed: %d/%q", pid, start)
		}
	})

	t.Run("configured start-token pin", func(t *testing.T) {
		store := endpoint.NewStore(endpoint.Config{AgentID: "m8-pin-start", AdapterTracking: true, Now: func() time.Time { return fixed }})
		ing := NewIngest(IngestConfig{Store: store, AgentStart: "a1"})
		procs := map[int]string{101: "a1", 102: "a2", 202: "obs"}
		ing.checkProcess = func(pid int, expectedStart string) (endpoint.ProcessObservation, string) {
			start, ok := procs[pid]
			if !ok {
				return endpoint.ProcessObservationGone, ""
			}
			if expectedStart != "" && start != expectedStart {
				return endpoint.ProcessObservationGone, start
			}
			return endpoint.ProcessObservationAlive, start
		}
		err := ing.OnAdapterHello(Peer{PID: 202, Generation: 1}, m8ExternalHello(101, "wrong", 202, "obs", "i1", 1), fixed)
		var rej *RejectError
		if !errors.As(err, &rej) || rej.Reason != "agent_start does not match monitored process" || rej.Rejected[0] != "hello.agent_start" {
			t.Fatalf("first external hello bypassed start pin: %+v err=%v", rej, err)
		}
		if err := ing.OnAdapterHello(Peer{PID: 202, Generation: 1}, m8ExternalHello(101, "a1", 202, "obs", "i1", 1), fixed); err != nil {
			t.Fatalf("matching external hello: %v", err)
		}
		err = ing.OnAdapterHello(Peer{PID: 202, Generation: 2}, m8ExternalHello(102, "a2", 202, "obs", "i2", 2), fixed)
		rej = nil
		if !errors.As(err, &rej) || rej.Reason != "agent_start does not match monitored process" {
			t.Fatalf("live start-token pin bypass = %+v err=%v", rej, err)
		}
		if err := ing.OnAdapterRuntime(Peer{PID: 202, Generation: 1}, &Runtime{ExitObserved: &ExitObserved{At: fixed.Format(time.RFC3339), Via: "wait"}}, fixed); err != nil {
			t.Fatal(err)
		}
		err = ing.OnAdapterHello(Peer{PID: 202, Generation: 2}, m8ExternalHello(102, "a2", 202, "obs", "i2", 2), fixed)
		rej = nil
		if !errors.As(err, &rej) || rej.Reason != "re-attach not allowed for pinned agent identity" {
			t.Fatalf("gone start-token pin bypass = %+v err=%v", rej, err)
		}
		if pid, start := store.ProcessIdentity(); pid != 101 || start != "a1" {
			t.Fatalf("pinned identity changed: %d/%q", pid, start)
		}
	})
}

func TestM8ExternalExitObservedUsesReceiptTime(t *testing.T) {
	base := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		reported time.Time
	}{
		{name: "historical", reported: base.Add(-72 * time.Hour)},
		{name: "future", reported: base.Add(72 * time.Hour)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := endpoint.NewStore(endpoint.Config{
				AgentID: "m8-exit-time", AdapterTracking: true, Retention: time.Hour,
				Now: func() time.Time { return base },
			})
			ing, procs := m8ProcMap(t, store)
			procs[101] = "a1"
			procs[202] = "obs"
			if err := ing.OnAdapterHello(Peer{PID: 202, Generation: 1}, m8ExternalHello(101, "a1", 202, "obs", "i1", 1), base); err != nil {
				t.Fatal(err)
			}
			receipt := base.Add(3 * time.Second)
			if err := ing.OnAdapterRuntime(Peer{PID: 202, Generation: 1}, &Runtime{
				ExitObserved: &ExitObserved{At: tc.reported.Format(time.RFC3339), Via: "wait"},
			}, receipt); err != nil {
				t.Fatal(err)
			}
			gone, goneAt := store.IsGone()
			if !gone || !goneAt.Equal(receipt) {
				t.Fatalf("gone=%v goneAt=%v, want receipt %v", gone, goneAt, receipt)
			}
			if store.RetentionExpiredAt(receipt.Add(30 * time.Minute)) {
				t.Fatal("retention expired early because of reported exit timestamp")
			}
			if !store.RetentionExpiredAt(receipt.Add(61 * time.Minute)) {
				t.Fatal("retention did not expire from endpoint receipt time")
			}
		})
	}
}

func m8GraceFixture(t *testing.T, grace time.Duration) (*endpoint.Store, *Ingest, map[int]string, *time.Time, *int, *string) {
	t.Helper()
	t0 := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	current := t0
	store := endpoint.NewStore(endpoint.Config{
		AgentID: "m8-grace-det", AdapterTracking: true,
		Now: func() time.Time { return current },
	})
	procs := map[int]string{101: "a1", 202: "obs"}
	calls := 0
	tokenOverride := ""
	ing := NewIngest(IngestConfig{Store: store, ObserverGrace: grace})
	ing.checkProcess = func(pid int, expectedStart string) (endpoint.ProcessObservation, string) {
		if pid == 202 {
			return endpoint.ProcessObservationAlive, "obs"
		}
		if pid != 101 {
			return endpoint.ProcessObservationGone, ""
		}
		calls++
		if tokenOverride != "" {
			return endpoint.ProcessObservationAlive, tokenOverride
		}
		start, ok := procs[pid]
		if !ok {
			return endpoint.ProcessObservationGone, ""
		}
		if expectedStart != "" && start != expectedStart {
			return endpoint.ProcessObservationGone, start
		}
		return endpoint.ProcessObservationAlive, start
	}
	if err := ing.OnAdapterHello(Peer{PID: 202, Generation: 1}, m8ExternalHello(101, "a1", 202, "obs", "i1", 1), t0); err != nil {
		t.Fatalf("external hello: %v", err)
	}
	if err := ing.OnAdapterHeartbeat(Peer{PID: 202, Generation: 1}, &Heartbeat{State: "busy"}, t0); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	ing.OnAdapterDisconnect(Peer{PID: 202, Generation: 1})
	calls = 0
	if !store.InExternalObserverGrace() {
		t.Fatal("disconnect with live harness did not enter observer grace")
	}
	if gone, _ := store.IsGone(); gone {
		t.Fatal("disconnect with live harness marked gone immediately")
	}
	return store, ing, procs, &current, &calls, &tokenOverride
}

func TestM8ExternalObserverGraceDeterministic(t *testing.T) {
	t0 := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)

	t.Run("reverification cadence and expiry", func(t *testing.T) {
		store, ing, _, current, calls, _ := m8GraceFixture(t, 12*time.Second)
		step := func(at time.Time, check bool) {
			*current = at
			if check {
				ing.CheckObserverGrace(at)
			}
		}
		step(t0.Add(5*time.Second-time.Nanosecond), true)
		if *calls != 0 {
			t.Fatalf("reverified before 5s: calls=%d", *calls)
		}
		if gone, _ := store.IsGone(); gone {
			t.Fatal("marked gone just before 5s")
		}
		step(t0.Add(5*time.Second), true)
		if *calls != 1 || !store.InExternalObserverGrace() {
			t.Fatalf("first 5s reverify calls=%d grace=%v", *calls, store.InExternalObserverGrace())
		}
		step(t0.Add(10*time.Second-time.Nanosecond), true)
		if *calls != 1 {
			t.Fatalf("reverified before second 5s interval: calls=%d", *calls)
		}
		step(t0.Add(10*time.Second), true)
		if *calls != 2 || !store.InExternalObserverGrace() {
			t.Fatalf("second reverify calls=%d grace=%v", *calls, store.InExternalObserverGrace())
		}
		step(t0.Add(12*time.Second-time.Nanosecond), true)
		if gone, _ := store.IsGone(); gone {
			t.Fatal("marked gone just before grace expiry")
		}
		step(t0.Add(12*time.Second), true)
		gone, goneAt := store.IsGone()
		if !gone || !goneAt.Equal(t0.Add(12*time.Second)) {
			t.Fatalf("expiry gone=%v goneAt=%v", gone, goneAt)
		}
	})

	t.Run("token replacement at five seconds", func(t *testing.T) {
		store, ing, procs, current, calls, tokenOverride := m8GraceFixture(t, time.Minute)
		*current = t0.Add(5*time.Second - time.Nanosecond)
		ing.CheckObserverGrace(*current)
		if *calls != 0 {
			t.Fatalf("observed before due: calls=%d", *calls)
		}
		procs[101] = "a2"
		*current = t0.Add(5 * time.Second)
		ing.CheckObserverGrace(*current)
		if *calls != 1 {
			t.Fatalf("token replacement not verified: calls=%d", *calls)
		}
		gone, goneAt := store.IsGone()
		if !gone || !goneAt.Equal(t0.Add(5*time.Second)) {
			t.Fatalf("token replacement gone=%v goneAt=%v", gone, goneAt)
		}
		_ = tokenOverride
	})

	t.Run("observed token changed while alive", func(t *testing.T) {
		store, ing, _, current, calls, tokenOverride := m8GraceFixture(t, time.Minute)
		*tokenOverride = "reused-pid-token"
		*current = t0.Add(5 * time.Second)
		ing.CheckObserverGrace(*current)
		if *calls != 1 {
			t.Fatalf("calls=%d", *calls)
		}
		if gone, _ := store.IsGone(); !gone {
			t.Fatal("observed token mismatch did not mark gone")
		}
	})

	t.Run("process gone at five seconds", func(t *testing.T) {
		store, ing, procs, current, calls, _ := m8GraceFixture(t, time.Minute)
		delete(procs, 101)
		*current = t0.Add(5*time.Second - time.Nanosecond)
		ing.CheckObserverGrace(*current)
		if gone, _ := store.IsGone(); gone {
			t.Fatal("marked gone before 5s reverify")
		}
		*current = t0.Add(5 * time.Second)
		ing.CheckObserverGrace(*current)
		if *calls != 1 {
			t.Fatalf("calls=%d", *calls)
		}
		if gone, goneAt := store.IsGone(); !gone || !goneAt.Equal(t0.Add(5*time.Second)) {
			t.Fatalf("gone=%v goneAt=%v", gone, goneAt)
		}
	})

	t.Run("reconnect during grace clears grace", func(t *testing.T) {
		store, ing, _, current, _, _ := m8GraceFixture(t, 12*time.Second)
		*current = t0.Add(3 * time.Second)
		if err := ing.OnAdapterHello(Peer{PID: 202, Generation: 2}, m8ExternalHello(101, "a1", 202, "obs", "i2", 1), t0.Add(3*time.Second)); err != nil {
			t.Fatalf("reconnect during grace: %v", err)
		}
		if store.InExternalObserverGrace() {
			t.Fatal("reconnect did not clear grace")
		}
		if gone, _ := store.IsGone(); gone {
			t.Fatal("reconnect during grace marked gone")
		}
		snap := store.Snapshot()
		if snap.Supervision != "external" || snap.ObserverConnected == nil || !*snap.ObserverConnected || snap.ObserverState != "attached" {
			t.Fatalf("reconnect snapshot = %+v", snap)
		}
		*current = t0.Add(20 * time.Second)
		ing.CheckObserverGrace(*current)
		if gone, _ := store.IsGone(); gone {
			t.Fatal("stale grace tick marked reconnected session gone")
		}
	})

	t.Run("reconnect at grace expiry revives verified harness", func(t *testing.T) {
		store, ing, _, current, _, _ := m8GraceFixture(t, 12*time.Second)
		*current = t0.Add(12 * time.Second)
		if err := ing.OnAdapterHello(Peer{PID: 202, Generation: 2}, m8ExternalHello(101, "a1", 202, "obs", "i2", 1), *current); err != nil {
			t.Fatalf("reconnect at expiry: %v", err)
		}
		if gone, _ := store.IsGone(); gone {
			t.Fatal("reconnect at grace expiry stayed gone")
		}
		if store.InExternalObserverGrace() {
			t.Fatal("reconnect at expiry left grace active")
		}
	})
}

func TestM8ExternalToParentTransitionResetsAttachState(t *testing.T) {
	fixed := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	store := endpoint.NewStore(endpoint.Config{AgentID: "m8-transition", AdapterTracking: true, Now: func() time.Time { return fixed }})
	ing, procs := m8ProcMap(t, store)
	procs[101] = "a1"
	procs[202] = "obs"
	observerPeer := Peer{PID: 202, Generation: 1}
	if err := ing.OnAdapterHello(observerPeer, m8ExternalHello(101, "a1", 202, "obs", "i1", 1), fixed); err != nil {
		t.Fatal(err)
	}
	if err := ing.OnAdapterHeartbeat(observerPeer, &Heartbeat{State: "busy"}, fixed); err != nil {
		t.Fatal(err)
	}
	if err := ing.OnAdapterRuntime(observerPeer, &Runtime{Observation: "full", IdentitySource: "peer_cred"}, fixed); err != nil {
		t.Fatal(err)
	}
	store.ObserverHello("obs-1", "inst-1", fixed)
	if snap := store.Snapshot(); snap.Supervision != "external" || snap.Observer == nil || snap.Observation != "full" {
		t.Fatalf("external snapshot before transition = %+v", snap)
	}
	// Disconnect enters observer-down grace while the harness verifies live.
	ing.OnAdapterDisconnect(observerPeer)
	if !store.InExternalObserverGrace() {
		t.Fatal("expected observer grace before parent transition")
	}
	// A parent hello accepted during grace is a mode transition and must clear
	// every external field, grace timer and nested observer object.
	parentPeer := Peer{PID: 202, Generation: 2}
	if err := ing.OnAdapterHello(parentPeer, &Hello{
		Adapter: "p", Signals: []string{SignalHeartbeat, SignalRuntime},
		AgentPID: 101, AgentStart: "a1", Supervision: "parent",
	}, fixed); err != nil {
		t.Fatalf("parent hello during grace: %v", err)
	}
	if store.ExternalSupervision() || store.InExternalObserverGrace() {
		t.Fatalf("external mode leaked after parent hello: external=%v grace=%v", store.ExternalSupervision(), store.InExternalObserverGrace())
	}
	if err := ing.OnAdapterHeartbeat(parentPeer, &Heartbeat{State: "busy"}, fixed); err != nil {
		t.Fatal(err)
	}
	snap := store.Snapshot()
	if snap.Supervision != "" || snap.Observation != "" || snap.IdentitySource != "" ||
		snap.ObserverConnected != nil || snap.ObserverLastSeenAt != "" ||
		snap.Generation != nil || snap.ObserverState != "" ||
		snap.ShimConnected != nil || snap.DroppedEvents != nil ||
		snap.HarnessRestarts != nil || snap.Observer != nil {
		t.Fatalf("parent snapshot leaked external state: %+v", snap)
	}
	if snap.Availability.Effective != endpoint.StateBusy {
		t.Fatalf("parent availability after transition = %q, want busy", snap.Availability.Effective)
	}
	// Parent disconnect now uses normal parent semantics, not observer grace.
	ing.OnAdapterDisconnect(parentPeer)
	if store.InExternalObserverGrace() {
		t.Fatal("parent disconnect entered external observer grace")
	}
	if gone, _ := store.IsGone(); gone {
		t.Fatal("parent disconnect marked gone")
	}
	// Parent -> external starts fresh and does not count the mode switch as a
	// harness restart.
	externalPeer := Peer{PID: 202, Generation: 3}
	if err := ing.OnAdapterHello(externalPeer, m8ExternalHello(101, "a1", 202, "obs", "i2", 2), fixed); err != nil {
		t.Fatalf("external hello after parent: %v", err)
	}
	snap = store.Snapshot()
	if snap.Supervision != "external" || snap.HarnessRestarts == nil || *snap.HarnessRestarts != 0 {
		t.Fatalf("parent->external snapshot = %+v", snap)
	}
	if snap.Observer != nil {
		t.Fatalf("parent->external inherited stale observer object: %+v", snap.Observer)
	}
}
