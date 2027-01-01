package hermes

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type fakeIdentityReader struct {
	mu      sync.Mutex
	tokens  map[int][]string // scripted sequence; last value repeats
	alive   map[int]bool
	nextErr map[int]error
}

func newFakeReader() *fakeIdentityReader {
	return &fakeIdentityReader{
		tokens:  make(map[int][]string),
		alive:   make(map[int]bool),
		nextErr: make(map[int]error),
	}
}

func (f *fakeIdentityReader) set(pid int, token string, alive bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokens[pid] = []string{token}
	f.alive[pid] = alive
}

func (f *fakeIdentityReader) script(pid int, tokens ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokens[pid] = append([]string(nil), tokens...)
	f.alive[pid] = true
}

func (f *fakeIdentityReader) setAlive(pid int, alive bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.alive[pid] = alive
}

func (f *fakeIdentityReader) StartToken(pid int) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.nextErr[pid]; err != nil {
		delete(f.nextErr, pid)
		return "", err
	}
	if !f.alive[pid] {
		return "", errors.New("process not running")
	}
	seq := f.tokens[pid]
	if len(seq) == 0 {
		return "", errors.New("no token")
	}
	if len(seq) > 1 {
		f.tokens[pid] = seq[1:]
		return seq[0], nil
	}
	return seq[0], nil
}

func (f *fakeIdentityReader) Alive(pid int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.alive[pid]
}

func newTestCore(t *testing.T, reader IdentityReader, now *time.Time) (*attachCore, string) {
	t.Helper()
	state := t.TempDir()
	agentDir := filepath.Join(state, "agents", "agent-one")
	if err := ensureAttachStateRoot(state); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ensurePrivateDir(agentDir); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(agentDir, "observer-state.json")
	st, err := initObserverState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &AttachConfig{
		AgentID:        "agent-one",
		StateDir:       state,
		IdentityReader: reader,
		Now:            func() time.Time { return *now },
	}
	core, err := newAttachCore(cfg, nil, st)
	if err != nil {
		t.Fatal(err)
	}
	return core, statePath
}

func TestVerificationRejectsTokenChangeAndDeadProcess(t *testing.T) {
	now := time.Unix(1000, 0)
	t.Run("success", func(t *testing.T) {
		r := newFakeReader()
		r.script(42, "tok-a")
		core, _ := newTestCore(t, r, &now)
		tok, ok := core.verifyShimIdentity(42)
		if !ok || tok != "tok-a" {
			t.Fatalf("verify = (%q, %v)", tok, ok)
		}
	})
	t.Run("t0-ne-t1", func(t *testing.T) {
		r := newFakeReader()
		r.script(42, "tok-a", "tok-b")
		core, _ := newTestCore(t, r, &now)
		if _, ok := core.verifyShimIdentity(42); ok {
			t.Fatal("verification accepted T0 != T1")
		}
	})
	t.Run("dead", func(t *testing.T) {
		r := newFakeReader()
		r.set(42, "tok-a", false)
		core, _ := newTestCore(t, r, &now)
		if _, ok := core.verifyShimIdentity(42); ok {
			t.Fatal("verification accepted dead pid")
		}
	})
	t.Run("alive-turns-dead-between-reads", func(t *testing.T) {
		r := newFakeReader()
		r.script(42, "tok-a")
		core, _ := newTestCore(t, r, &now)
		r.setAlive(42, false)
		if _, ok := core.verifyShimIdentity(42); ok {
			t.Fatal("verification accepted dead pid with live token")
		}
	})
}

func TestCoreTokenChangeCountsAsExit(t *testing.T) {
	now := time.Unix(2000, 0)
	r := newFakeReader()
	r.set(99, "tok-old", true)
	core, _ := newTestCore(t, r, &now)
	id := AttachIdentity{PID: 99, StartToken: "tok-old", StartedAt: now}
	if out := core.admitShimIdentity(id, "peer_cred"); out != bindNew {
		t.Fatalf("bind outcome = %v", out)
	}
	// PID reuse: same pid now reports a different start token.
	r.set(99, "tok-new", true)
	if !core.pollExit(now.Add(time.Second)) {
		t.Fatal("token change was not observed as exit")
	}
	snap := core.snapshot()
	if snap.Bound != nil {
		t.Fatal("bound identity survived exit")
	}
	notices := core.takeExitNotices()
	if len(notices) != 1 || notices[0].Identity.StartToken != "tok-old" || notices[0].Via != "poll" {
		t.Fatalf("exit notices = %+v", notices)
	}
}

func TestAttachStateMachineRowsAndGeneration(t *testing.T) {
	now := time.Unix(3000, 0)
	r := newFakeReader()
	r.set(10, "tok-10", true)
	r.set(20, "tok-20", true)
	core, statePath := newTestCore(t, r, &now)

	// first bind
	id10 := AttachIdentity{PID: 10, StartToken: "tok-10", StartedAt: now}
	if out := core.admitShimIdentity(id10, "peer_cred"); out != bindNew {
		t.Fatalf("first bind = %v", out)
	}
	snap := core.snapshot()
	if snap.Generation != 1 || snap.Bound == nil || snap.Bound.Identity.PID != 10 {
		t.Fatalf("after first bind: %+v", snap)
	}
	// same-H reconnect: no new hello and no generation change
	core.setShimConnection(1, "sess-1", now)
	if out := core.admitShimIdentity(id10, "peer_cred"); out != bindReconnect {
		t.Fatalf("same-H reconnect = %v", out)
	}
	if core.snapshot().Generation != 1 {
		t.Fatalf("generation changed on same-H reconnect: %d", core.snapshot().Generation)
	}
	if core.shimDisconnected(1) != true {
		t.Fatal("active shim disconnect not detected")
	}
	// conflict: different live identity while H is alive
	id20 := AttachIdentity{PID: 20, StartToken: "tok-20", StartedAt: now}
	if out := core.admitShimIdentity(id20, "peer_cred"); out != bindConflict {
		t.Fatalf("conflict outcome = %v", out)
	}
	snap = core.snapshot()
	if !snap.Conflict || snap.Generation != 1 || snap.Bound.Identity.PID != 10 {
		t.Fatalf("after conflict: %+v", snap)
	}
	// exit then new identity
	r.setAlive(10, false)
	if !core.pollExit(now.Add(2 * time.Second)) {
		t.Fatal("pollExit did not detect exit")
	}
	notices := core.takeExitNotices()
	if len(notices) != 1 || notices[0].Identity.PID != 10 {
		t.Fatalf("exit notices = %+v", notices)
	}
	snap = core.snapshot()
	if snap.Generation != 2 || snap.Bound != nil {
		t.Fatalf("after exit: %+v", snap)
	}
	if out := core.admitShimIdentity(id20, "peer_cred"); out != bindNew {
		t.Fatalf("new identity bind = %v", out)
	}
	snap = core.snapshot()
	if snap.Generation != 3 || snap.Bound == nil || snap.Bound.Identity.PID != 20 || snap.Conflict {
		t.Fatalf("after new bind: %+v", snap)
	}
	// persisted state has stable id, latest generation and identity
	st, err := readObserverState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if st.ObserverID != core.observerID || st.Generation != 3 || st.LastIdentity == nil || st.LastIdentity.PID != 20 {
		t.Fatalf("persisted state = %+v", st)
	}
}

func TestSourceUpgradeKeepsGenerationWithoutRehello(t *testing.T) {
	now := time.Unix(4000, 0)
	r := newFakeReader()
	r.set(30, "tok-30", true)
	core, _ := newTestCore(t, r, &now)
	id := AttachIdentity{PID: 30, StartToken: "tok-30", StartedAt: now}
	if out := core.bindSupervisor(id); out != bindNew {
		t.Fatalf("supervisor bind = %v", out)
	}
	snap := core.snapshot()
	if snap.Generation != 1 || snap.Bound.Source != "supervisor" {
		t.Fatalf("after supervisor bind: %+v", snap)
	}
	if out := core.admitShimIdentity(id, "peer_cred"); out != bindUpgrade {
		t.Fatalf("source upgrade = %v", out)
	}
	snap = core.snapshot()
	if snap.Generation != 1 || snap.Bound.Source != "peer_cred" || !snap.Bound.Identity.sameProcess(id) {
		t.Fatalf("after upgrade: %+v", snap)
	}
	if out := core.admitShimIdentity(id, "peer_cred"); out != bindReconnect {
		t.Fatalf("same-H reconnect after upgrade = %v", out)
	}
	if core.snapshot().Generation != 1 {
		t.Fatal("same-H reconnect after upgrade bumped generation")
	}
}

func TestBindReplacementAfterDeadIdentityQueuesExitAndCountsBoth(t *testing.T) {
	now := time.Unix(5000, 0)
	r := newFakeReader()
	r.set(1, "tok-1", true)
	r.set(2, "tok-2", true)
	core, _ := newTestCore(t, r, &now)
	id1 := AttachIdentity{PID: 1, StartToken: "tok-1", StartedAt: now}
	id2 := AttachIdentity{PID: 2, StartToken: "tok-2", StartedAt: now}
	if core.admitShimIdentity(id1, "peer_cred") != bindNew {
		t.Fatal("bind 1 failed")
	}
	r.setAlive(1, false)
	if out := core.admitShimIdentity(id2, "peer_cred"); out != bindReplaced {
		t.Fatalf("replace outcome = %v", out)
	}
	if core.snapshot().Generation != 3 {
		t.Fatalf("generation = %d, want 3", core.snapshot().Generation)
	}
	notices := core.takeExitNotices()
	if len(notices) != 1 || notices[0].Identity.PID != 1 {
		t.Fatalf("notices = %+v", notices)
	}
}
