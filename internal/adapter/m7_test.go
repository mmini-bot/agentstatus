package adapter

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
)

func m7StartProcess(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_, _ = cmd.Process.Wait()
	})
	return cmd
}

func TestM7G1_2PinnedLiveMismatchUnchanged(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("M7 process identity tests use Unix sleep helper processes")
	}
	p1 := m7StartProcess(t)
	p2 := m7StartProcess(t)
	start1, err := ProcessStartTime(p1.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	start2, err := ProcessStartTime(p2.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	fixed := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	peer := Peer{PID: 100, Generation: 1}

	t.Run("fixed config mismatch", func(t *testing.T) {
		store := endpoint.NewStore(endpoint.Config{AgentID: "m7-pinned-fixed", AdapterTracking: true, Now: func() time.Time { return fixed }})
		ing := NewIngest(IngestConfig{Store: store, AgentPID: p1.Process.Pid, AgentStart: start1})
		if err := ing.OnAdapterHello(peer, &Hello{Adapter: "a", Signals: []string{SignalHeartbeat}, AgentPID: p1.Process.Pid, AgentStart: start1}, fixed); err != nil {
			t.Fatalf("first hello: %v", err)
		}
		err := ing.OnAdapterHello(peer, &Hello{Adapter: "a", Signals: []string{SignalHeartbeat}, AgentPID: p2.Process.Pid, AgentStart: start2}, fixed)
		var rej *RejectError
		if !errors.As(err, &rej) || rej.Reason != "agent_pid does not match registration" || len(rej.Rejected) != 1 || rej.Rejected[0] != "hello.agent_pid" {
			t.Fatalf("fixed mismatch rejection = %+v err=%v", rej, err)
		}
	})

	t.Run("monitored mismatch and start mismatch", func(t *testing.T) {
		store := endpoint.NewStore(endpoint.Config{AgentID: "m7-pinned-monitored", AdapterTracking: true, Now: func() time.Time { return fixed }})
		ing := NewIngest(IngestConfig{Store: store})
		if err := ing.OnAdapterHello(peer, &Hello{Adapter: "a", Signals: []string{SignalHeartbeat}, AgentPID: p1.Process.Pid, AgentStart: start1}, fixed); err != nil {
			t.Fatalf("first hello: %v", err)
		}
		err := ing.OnAdapterHello(peer, &Hello{Adapter: "a", Signals: []string{SignalHeartbeat}, AgentPID: p2.Process.Pid, AgentStart: start2}, fixed)
		var rej *RejectError
		if !errors.As(err, &rej) || rej.Reason != "agent_pid does not match monitored process" || rej.Rejected[0] != "hello.agent_pid" {
			t.Fatalf("monitored mismatch rejection = %+v err=%v", rej, err)
		}
		err = ing.OnAdapterHello(peer, &Hello{Adapter: "a", Signals: []string{SignalHeartbeat}, AgentPID: p1.Process.Pid, AgentStart: "different-start-token"}, fixed)
		rej = nil
		if !errors.As(err, &rej) || rej.Reason != "agent_start does not match process" || rej.Rejected[0] != "hello.agent_start" {
			t.Fatalf("start mismatch rejection = %+v err=%v", rej, err)
		}
		pid, start := store.ProcessIdentity()
		if pid != p1.Process.Pid || start != start1 {
			t.Fatalf("pinned identity changed: %d/%q", pid, start)
		}
	})
}

func TestM7G1_5RetentionExpiredRejectsHello(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("M7 process identity tests use Unix sleep helper processes")
	}
	old := m7StartProcess(t)
	live := m7StartProcess(t)
	oldStart, err := ProcessStartTime(old.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	liveStart, err := ProcessStartTime(live.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	fixed := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	store := endpoint.NewStore(endpoint.Config{AgentID: "m7-retention", AdapterTracking: true, Now: func() time.Time { return fixed }})
	store.SetProcess(old.Process.Pid, oldStart, fixed)
	store.MarkGone(fixed, nil, nil)
	_, goneAt := store.IsGone()
	store.MarkRetentionExpired()
	ing := NewIngest(IngestConfig{Store: store, ReattachOnGone: true})
	err = ing.OnAdapterHello(Peer{PID: 100, Generation: 1}, &Hello{
		Adapter: "a", Signals: []string{SignalHeartbeat},
		AgentPID: live.Process.Pid, AgentStart: liveStart,
	}, fixed.Add(time.Minute))
	var rej *RejectError
	if !errors.As(err, &rej) {
		t.Fatalf("retention expired hello = %v, want RejectError", err)
	}
	if rej.Reason != "re-attach not allowed after retention expired" || len(rej.Rejected) != 1 || rej.Rejected[0] != "hello.agent_pid" {
		t.Fatalf("rejection = %+v", rej)
	}
	gone, afterGoneAt := store.IsGone()
	if !gone || !afterGoneAt.Equal(goneAt) {
		t.Fatalf("rejected hello changed gone state: %v %v", gone, afterGoneAt)
	}
	if pid, start := store.ProcessIdentity(); pid != old.Process.Pid || start != oldStart {
		t.Fatalf("rejected hello changed identity: %d/%q", pid, start)
	}
}

func TestM7G1_5OverdueRestoredStateRejectsReattach(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("M7 process identity tests use Unix sleep helper processes")
	}
	old := m7StartProcess(t)
	live := m7StartProcess(t)
	oldStart, err := ProcessStartTime(old.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	liveStart, err := ProcessStartTime(live.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	fixed := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	store := endpoint.NewStore(endpoint.Config{
		AgentID: "m7-overdue", AdapterTracking: true, Now: func() time.Time { return fixed },
		Retention: time.Minute,
	})
	store.SetProcess(old.Process.Pid, oldStart, fixed)
	store.MarkGone(fixed, nil, nil)
	ing := NewIngest(IngestConfig{Store: store, ReattachOnGone: true})
	err = ing.OnAdapterHello(Peer{PID: 100, Generation: 1}, &Hello{
		Adapter: "a", Signals: []string{SignalHeartbeat},
		AgentPID: live.Process.Pid, AgentStart: liveStart,
	}, fixed.Add(2*time.Minute))
	var rej *RejectError
	if !errors.As(err, &rej) {
		t.Fatalf("overdue hello = %v, want RejectError", err)
	}
	if rej.Reason != "re-attach not allowed after retention expired" ||
		len(rej.Rejected) != 1 || rej.Rejected[0] != "hello.agent_pid" {
		t.Fatalf("overdue rejection = %+v", rej)
	}
	if gone, _ := store.IsGone(); !gone {
		t.Fatal("overdue rejection cleared gone state")
	}
	if pid, start := store.ProcessIdentity(); pid != old.Process.Pid || start != oldStart {
		t.Fatalf("overdue rejection changed identity: %d/%q", pid, start)
	}
}

func TestM7G1_5RetentionClockCrossesDeadlineDuringHelloVerification(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("M7 process identity tests use Unix sleep helper processes")
	}
	old := m7StartProcess(t)
	live := m7StartProcess(t)
	oldStart, err := ProcessStartTime(old.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	liveStart, err := ProcessStartTime(live.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	fixed := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	deadline := fixed.Add(time.Minute)
	now := fixed
	store := endpoint.NewStore(endpoint.Config{
		AgentID: "m7-hello-deadline", AdapterTracking: true, Retention: time.Minute,
		Now: func() time.Time { return now },
	})
	store.SetProcess(old.Process.Pid, oldStart, fixed)
	m7KillProcess(old)
	store.MarkGone(fixed, nil, nil)
	_, goneAt := store.IsGone()
	ing := NewIngest(IngestConfig{Store: store, ReattachOnGone: true})
	ing.checkProcess = func(pid int, expectedStart string) (endpoint.ProcessObservation, string) {
		obs, observed := CheckProcess(pid, expectedStart)
		if pid == live.Process.Pid && obs == endpoint.ProcessObservationAlive {
			// The clock crosses the retention deadline while hello process
			// verification is in flight, after the receipt timestamp was taken.
			now = deadline.Add(time.Second)
		}
		return obs, observed
	}
	err = ing.OnAdapterHello(Peer{PID: 100, Generation: 1}, &Hello{
		Adapter: "a", Signals: []string{SignalHeartbeat},
		AgentPID: live.Process.Pid, AgentStart: liveStart,
	}, deadline.Add(-30*time.Second))
	var rej *RejectError
	if !errors.As(err, &rej) {
		t.Fatalf("deadline-crossing hello = %v, want RejectError", err)
	}
	if rej.Reason != "re-attach not allowed after retention expired" ||
		len(rej.Rejected) != 1 || rej.Rejected[0] != "hello.agent_pid" {
		t.Fatalf("deadline-crossing rejection = %+v", rej)
	}
	if gone, afterGoneAt := store.IsGone(); !gone || !afterGoneAt.Equal(goneAt) {
		t.Fatalf("rejected hello changed gone state: gone=%v goneAt=%v want=%v", gone, afterGoneAt, goneAt)
	}
	if pid, start := store.ProcessIdentity(); pid != old.Process.Pid || start != oldStart {
		t.Fatalf("rejected hello changed identity: %d/%q", pid, start)
	}
	if !store.RetentionExpired() {
		t.Fatal("deadline-crossing hello did not mark retention expired")
	}
}

func TestM7G1_5ExplicitIdentityDisablesReattach(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("M7 process identity tests use Unix sleep helper processes")
	}
	old := m7StartProcess(t)
	live := m7StartProcess(t)
	oldStart, err := ProcessStartTime(old.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	liveStart, err := ProcessStartTime(live.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	fixed := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		cfg  func() IngestConfig
	}{
		{"agent_pid", func() IngestConfig {
			return IngestConfig{AgentPID: old.Process.Pid, ReattachOnGone: true}
		}},
		{"agent_start", func() IngestConfig {
			return IngestConfig{AgentStart: oldStart, ReattachOnGone: true}
		}},
		{"both", func() IngestConfig {
			return IngestConfig{AgentPID: old.Process.Pid, AgentStart: oldStart, ReattachOnGone: true}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := endpoint.NewStore(endpoint.Config{
				AgentID: "m7-explicit-" + tc.name, AdapterTracking: true, Retention: time.Hour,
				Now: func() time.Time { return fixed },
			})
			store.SetProcess(old.Process.Pid, oldStart, fixed)
			store.MarkGone(fixed, nil, nil)
			_, goneAt := store.IsGone()
			cfg := tc.cfg()
			cfg.Store = store
			ing := NewIngest(cfg)
			err := ing.OnAdapterHello(Peer{PID: 100, Generation: 1}, &Hello{
				Adapter: "a", Signals: []string{SignalHeartbeat},
				AgentPID: live.Process.Pid, AgentStart: liveStart,
			}, fixed.Add(time.Second))
			var rej *RejectError
			if !errors.As(err, &rej) {
				t.Fatalf("explicit identity hello = %v, want RejectError", err)
			}
			if rej.Reason != "re-attach not allowed for pinned agent identity" ||
				len(rej.Rejected) != 1 || rej.Rejected[0] != "hello.agent_pid" {
				t.Fatalf("explicit identity rejection = %+v", rej)
			}
			if gone, afterGoneAt := store.IsGone(); !gone || !afterGoneAt.Equal(goneAt) {
				t.Fatalf("rejected hello changed gone state: gone=%v goneAt=%v want=%v", gone, afterGoneAt, goneAt)
			}
			if pid, start := store.ProcessIdentity(); pid != old.Process.Pid || start != oldStart {
				t.Fatalf("rejected hello changed identity: %d/%q", pid, start)
			}
		})
	}
}

type m7HelloRejectCase struct {
	name   string
	reason string
	path   string
	prep   func(t *testing.T, fixed time.Time, procs *m7RejectProcs) (*endpoint.Store, *Ingest, *Hello, time.Time)
}

type m7RejectProcs struct {
	live1     *exec.Cmd
	start1    string
	live2     *exec.Cmd
	start2    string
	deadOld   int
	deadOldSt string
	deadNew   int
}

func m7KillProcess(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
	_, _ = cmd.Process.Wait()
}

func TestM7G1_8FrozenHelloRejectionSetMatchesBehaviorAndDocs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("M7 process identity tests use Unix sleep helper processes")
	}
	redactionPaths := []string{"adapter", "hello.version", "hello.agent_start", "hello.agent_started_at", "signals"}
	baseline := []struct{ reason, path string }{
		{"redaction", m7FormatRejectedPaths(redactionPaths)},
		{"invalid start token", `["hello.agent_start"]`},
		{"must be an RFC3339 timestamp", `["hello.agent_started_at"]`},
		{"agent_pid does not match registration", `["hello.agent_pid"]`},
		{"agent_pid does not match monitored process", `["hello.agent_pid"]`},
		{"must not be negative", `["hello.agent_pid"]`},
		{"no monitored process identity for terminal hello", `["hello.agent_pid"]`},
		{"agent_pid is required after the agent is gone", `["hello.agent_pid"]`},
		{"agent_start is required after the agent is gone", `["hello.agent_start"]`},
		{"agent_start does not match monitored process", `["hello.agent_start"]`},
		{"agent_start does not match process", `["hello.agent_start"]`},
		{"agent_started_at does not match monitored process", `["hello.agent_started_at"]`},
		{"cannot verify agent process identity", `["hello.agent_pid"]`},
	}
	additions := []struct{ reason, path string }{
		{"re-attach not allowed for pinned agent identity", `["hello.agent_pid"]`},
		{"cannot confirm monitored process is gone for re-attach", `["hello.agent_pid"]`},
		{"new agent process is not alive for re-attach", `["hello.agent_pid"]`},
		{"re-attach not allowed after retention expired", `["hello.agent_pid"]`},
		{"identity_conflict", `["hello.agent_pid"]`},
		{"duplicate hello", `["hello"]`},
		{"observer_pid does not match peer", `["hello.observer_pid"]`},
		{"cannot verify observer process identity", `["hello.observer_start_token"]`},
	}
	expected := append(append([]struct{ reason, path string }{}, baseline...), additions...)

	if !m7CanOverrideProcRoot() {
		t.Skip("unverifiable process interposition is unavailable on this platform")
	}

	p1 := m7StartProcess(t)
	p2 := m7StartProcess(t)
	start1, err := ProcessStartTime(p1.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	start2, err := ProcessStartTime(p2.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	deadOld := m7StartProcess(t)
	deadOldStart, err := ProcessStartTime(deadOld.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	deadOldPID := deadOld.Process.Pid
	m7KillProcess(deadOld)
	deadNew := m7StartProcess(t)
	deadNewPID := deadNew.Process.Pid
	m7KillProcess(deadNew)
	procs := &m7RejectProcs{
		live1: p1, start1: start1,
		live2: p2, start2: start2,
		deadOld: deadOldPID, deadOldSt: deadOldStart, deadNew: deadNewPID,
	}
	fixed := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	peer := Peer{PID: 100, Generation: 1}
	newStore := func(name string) *endpoint.Store {
		return endpoint.NewStore(endpoint.Config{
			AgentID: name, AdapterTracking: true, Now: func() time.Time { return fixed },
			Retention: time.Hour,
		})
	}
	helloBase := func() *Hello {
		return &Hello{Adapter: "m7-frozen", Signals: []string{SignalHeartbeat}}
	}

	cases := []m7HelloRejectCase{
		{
			name: "redaction all hello identity fields", reason: baseline[0].reason, path: baseline[0].path,
			prep: func(t *testing.T, fixed time.Time, procs *m7RejectProcs) (*endpoint.Store, *Ingest, *Hello, time.Time) {
				st := newStore("m7-r0")
				ing := NewIngest(IngestConfig{Store: st})
				const secret = "sk-SYNTHETIC0000000000000000"
				h := &Hello{
					Adapter: secret, Version: secret,
					Signals: []string{secret}, AgentStart: secret, AgentStartedAt: secret,
				}
				return st, ing, h, fixed
			},
		},
		{
			name: "invalid start token", reason: baseline[1].reason, path: baseline[1].path,
			prep: func(t *testing.T, fixed time.Time, procs *m7RejectProcs) (*endpoint.Store, *Ingest, *Hello, time.Time) {
				st := newStore("m7-r1")
				ing := NewIngest(IngestConfig{Store: st})
				h := helloBase()
				h.AgentStart = "bad/token"
				return st, ing, h, fixed
			},
		},
		{
			name: "invalid started_at", reason: baseline[2].reason, path: baseline[2].path,
			prep: func(t *testing.T, fixed time.Time, procs *m7RejectProcs) (*endpoint.Store, *Ingest, *Hello, time.Time) {
				st := newStore("m7-r2")
				ing := NewIngest(IngestConfig{Store: st})
				h := helloBase()
				h.AgentStartedAt = "not-a-timestamp"
				return st, ing, h, fixed
			},
		},
		{
			name: "fixed config mismatch", reason: baseline[3].reason, path: baseline[3].path,
			prep: func(t *testing.T, fixed time.Time, procs *m7RejectProcs) (*endpoint.Store, *Ingest, *Hello, time.Time) {
				st := newStore("m7-r3")
				ing := NewIngest(IngestConfig{Store: st, AgentPID: procs.live1.Process.Pid, AgentStart: procs.start1})
				h := helloBase()
				h.AgentPID = procs.live2.Process.Pid
				h.AgentStart = procs.start2
				return st, ing, h, fixed
			},
		},
		{
			name: "monitored mismatch", reason: baseline[4].reason, path: baseline[4].path,
			prep: func(t *testing.T, fixed time.Time, procs *m7RejectProcs) (*endpoint.Store, *Ingest, *Hello, time.Time) {
				st := newStore("m7-r4")
				st.SetProcess(procs.live1.Process.Pid, procs.start1, fixed)
				ing := NewIngest(IngestConfig{Store: st})
				h := helloBase()
				h.AgentPID = procs.live2.Process.Pid
				h.AgentStart = procs.start2
				return st, ing, h, fixed
			},
		},
		{
			name: "negative pid", reason: baseline[5].reason, path: baseline[5].path,
			prep: func(t *testing.T, fixed time.Time, procs *m7RejectProcs) (*endpoint.Store, *Ingest, *Hello, time.Time) {
				st := newStore("m7-r5")
				ing := NewIngest(IngestConfig{Store: st})
				h := helloBase()
				h.AgentPID = -1
				return st, ing, h, fixed
			},
		},
		{
			name: "terminal no identity", reason: baseline[6].reason, path: baseline[6].path,
			prep: func(t *testing.T, fixed time.Time, procs *m7RejectProcs) (*endpoint.Store, *Ingest, *Hello, time.Time) {
				st := newStore("m7-r6")
				st.MarkGone(fixed, nil, nil)
				ing := NewIngest(IngestConfig{Store: st})
				return st, ing, helloBase(), fixed
			},
		},
		{
			name: "gone omits pid", reason: baseline[7].reason, path: baseline[7].path,
			prep: func(t *testing.T, fixed time.Time, procs *m7RejectProcs) (*endpoint.Store, *Ingest, *Hello, time.Time) {
				st := newStore("m7-r7")
				st.SetProcess(procs.live1.Process.Pid, procs.start1, fixed)
				st.MarkGone(fixed, nil, nil)
				ing := NewIngest(IngestConfig{Store: st})
				return st, ing, helloBase(), fixed
			},
		},
		{
			name: "gone omits start", reason: baseline[8].reason, path: baseline[8].path,
			prep: func(t *testing.T, fixed time.Time, procs *m7RejectProcs) (*endpoint.Store, *Ingest, *Hello, time.Time) {
				st := newStore("m7-r8")
				st.SetProcess(procs.live1.Process.Pid, procs.start1, fixed)
				st.MarkGone(fixed, nil, nil)
				ing := NewIngest(IngestConfig{Store: st})
				h := helloBase()
				h.AgentPID = procs.live1.Process.Pid
				return st, ing, h, fixed
			},
		},
		{
			name: "gone start mismatch", reason: baseline[9].reason, path: baseline[9].path,
			prep: func(t *testing.T, fixed time.Time, procs *m7RejectProcs) (*endpoint.Store, *Ingest, *Hello, time.Time) {
				st := newStore("m7-r9")
				st.SetProcess(procs.live1.Process.Pid, procs.start1, fixed)
				st.MarkGone(fixed, nil, nil)
				ing := NewIngest(IngestConfig{Store: st})
				h := helloBase()
				h.AgentPID = procs.live1.Process.Pid
				h.AgentStart = "other-start"
				return st, ing, h, fixed
			},
		},
		{
			name: "live start mismatch", reason: baseline[10].reason, path: baseline[10].path,
			prep: func(t *testing.T, fixed time.Time, procs *m7RejectProcs) (*endpoint.Store, *Ingest, *Hello, time.Time) {
				st := newStore("m7-r10")
				ing := NewIngest(IngestConfig{Store: st})
				h := helloBase()
				h.AgentPID = procs.live1.Process.Pid
				h.AgentStart = "wrong-start"
				return st, ing, h, fixed
			},
		},
		{
			name: "started_at mismatch", reason: baseline[11].reason, path: baseline[11].path,
			prep: func(t *testing.T, fixed time.Time, procs *m7RejectProcs) (*endpoint.Store, *Ingest, *Hello, time.Time) {
				st := newStore("m7-r11")
				st.SetProcess(procs.live1.Process.Pid, procs.start1, fixed)
				st.MarkGone(fixed.Add(time.Second), nil, nil)
				ing := NewIngest(IngestConfig{Store: st, StartedAtFixed: true})
				h := helloBase()
				h.AgentPID = procs.live1.Process.Pid
				h.AgentStart = procs.start1
				h.AgentStartedAt = fixed.Add(time.Hour).Format(time.RFC3339)
				return st, ing, h, fixed.Add(2 * time.Second)
			},
		},
		{
			name: "cannot verify process", reason: baseline[12].reason, path: baseline[12].path,
			prep: func(t *testing.T, fixed time.Time, procs *m7RejectProcs) (*endpoint.Store, *Ingest, *Hello, time.Time) {
				st := newStore("m7-r12")
				ing := NewIngest(IngestConfig{Store: st})
				h := helloBase()
				h.AgentPID = procs.live1.Process.Pid
				return st, ing, h, fixed
			},
		},
		{
			name: "pinned post gone", reason: additions[0].reason, path: additions[0].path,
			prep: func(t *testing.T, fixed time.Time, procs *m7RejectProcs) (*endpoint.Store, *Ingest, *Hello, time.Time) {
				st := newStore("m7-r13")
				st.SetProcess(procs.live1.Process.Pid, procs.start1, fixed)
				st.MarkGone(fixed, nil, nil)
				ing := NewIngest(IngestConfig{Store: st})
				h := helloBase()
				h.AgentPID = procs.live2.Process.Pid
				h.AgentStart = procs.start2
				return st, ing, h, fixed.Add(time.Second)
			},
		},
		{
			name: "old cannot be confirmed", reason: additions[1].reason, path: additions[1].path,
			prep: func(t *testing.T, fixed time.Time, procs *m7RejectProcs) (*endpoint.Store, *Ingest, *Hello, time.Time) {
				st := newStore("m7-r14")
				st.SetProcess(procs.live1.Process.Pid, procs.start1, fixed)
				st.MarkGone(fixed, nil, nil)
				ing := NewIngest(IngestConfig{Store: st, ReattachOnGone: true})
				h := helloBase()
				h.AgentPID = procs.live2.Process.Pid
				h.AgentStart = procs.start2
				return st, ing, h, fixed.Add(time.Second)
			},
		},
		{
			name: "new process dead", reason: additions[2].reason, path: additions[2].path,
			prep: func(t *testing.T, fixed time.Time, procs *m7RejectProcs) (*endpoint.Store, *Ingest, *Hello, time.Time) {
				st := newStore("m7-r15")
				st.SetProcess(procs.deadOld, procs.deadOldSt, fixed)
				st.MarkGone(fixed, nil, nil)
				ing := NewIngest(IngestConfig{Store: st, ReattachOnGone: true})
				h := helloBase()
				h.AgentPID = procs.deadNew
				return st, ing, h, fixed.Add(time.Second)
			},
		},
		{
			name: "retention expired", reason: additions[3].reason, path: additions[3].path,
			prep: func(t *testing.T, fixed time.Time, procs *m7RejectProcs) (*endpoint.Store, *Ingest, *Hello, time.Time) {
				st := newStore("m7-r16")
				st.SetProcess(procs.live1.Process.Pid, procs.start1, fixed)
				st.MarkGone(fixed, nil, nil)
				st.MarkRetentionExpired()
				ing := NewIngest(IngestConfig{Store: st, ReattachOnGone: true})
				h := helloBase()
				h.AgentPID = procs.live2.Process.Pid
				h.AgentStart = procs.start2
				return st, ing, h, fixed.Add(time.Second)
			},
		},
	}

	for _, path := range redactionPaths {
		t.Run("redaction path "+path, func(t *testing.T) {
			const secret = "sk-SYNTHETIC0000000000000000"
			st := newStore("m7-redact-" + strings.ReplaceAll(path, ".", "-"))
			ing := NewIngest(IngestConfig{Store: st})
			h := helloBase()
			switch path {
			case "adapter":
				h.Adapter = secret
			case "hello.version":
				h.Version = secret
			case "hello.agent_start":
				h.AgentStart = secret
			case "hello.agent_started_at":
				h.AgentStartedAt = secret
			case "signals":
				h.Signals = []string{secret}
			}
			err := ing.OnAdapterHello(peer, h, fixed)
			var rej *RejectError
			if !errors.As(err, &rej) {
				t.Fatalf("hello error = %v, want RejectError", err)
			}
			if rej.Reason != "redaction" || m7FormatRejectedPaths(rej.Rejected) != m7FormatRejectedPaths([]string{path}) {
				t.Fatalf("redaction rejection = %+v, want path %s", rej, path)
			}
		})
	}

	// The unverifiable-process cases need the procfs interposition active only
	// around their own hello call so all other scenarios observe real processes.
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "cannot verify process" || tc.name == "old cannot be confirmed" {
				restore := m7UnverifiableProcRootEnable(t)
				defer restore()
			}
			_, ing, h, at := tc.prep(t, fixed, procs)
			err := ing.OnAdapterHello(peer, h, at)
			var rej *RejectError
			if !errors.As(err, &rej) {
				t.Fatalf("hello error = %v, want RejectError", err)
			}
			if rej.Reason != tc.reason {
				t.Fatalf("reason = %q, want %q", rej.Reason, tc.reason)
			}
			gotPath := m7FormatRejectedPaths(rej.Rejected)
			if gotPath != tc.path {
				t.Fatalf("rejected paths = %s, want %s", gotPath, tc.path)
			}
		})
	}

	want := make([]string, 0, len(expected))
	for _, e := range expected {
		want = append(want, e.reason+"\x00"+e.path)
	}
	comparePairs := func(label string, got []string) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s has %d rejection rows, want %d: %v", label, len(got), len(want), got)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%s row %d = %q, want %q", label, i, got[i], want[i])
			}
		}
	}

	tables, err := RenderAdapterTables()
	if err != nil {
		t.Fatalf("RenderAdapterTables: %v", err)
	}
	comparePairs("generated adapter tables", m7ParseGeneratedRejections(t, tables))
	adaptersDoc, err := os.ReadFile(filepath.Join("..", "..", "docs", "adapters.md"))
	if err != nil {
		t.Fatal(err)
	}
	comparePairs("docs/adapters.md", m7ParseGeneratedRejections(t, string(adaptersDoc)))
	schemaDoc, err := os.ReadFile(filepath.Join("..", "..", "docs", "schema-v1.md"))
	if err != nil {
		t.Fatal(err)
	}
	comparePairs("docs/schema-v1.md", m7ParseSchemaWholeHelloRejections(t, string(schemaDoc)))

	// Compare the complete runtime hello rejection inventory, extracted from
	// the shared ingestion validator, with the frozen baseline plus additions.
	runtimeInventory := m7RuntimeHelloRejectionInventory(t)
	runtimeWant := append([]string(nil), want...)
	gotSorted := append([]string(nil), runtimeInventory...)
	sort.Strings(runtimeWant)
	sort.Strings(gotSorted)
	if len(gotSorted) != len(runtimeWant) {
		t.Fatalf("runtime hello rejection inventory has %d rows, want %d: %v",
			len(gotSorted), len(runtimeWant), runtimeInventory)
	}
	for i := range runtimeWant {
		if gotSorted[i] != runtimeWant[i] {
			t.Fatalf("runtime hello rejection inventory row %d = %q, want %q",
				i, gotSorted[i], runtimeWant[i])
		}
	}

	// Compare every RejectError reason in the whole adapter package, including
	// helper-returned rejections and reason constants, with the frozen package
	// baseline plus exactly the four re-attach additions.
	packageWant := make([]string, 0, len(baseline)+len(additions)+2)
	for _, row := range baseline {
		packageWant = append(packageWant, row.reason)
	}
	packageWant = append(packageWant,
		"does not match verified process identity",
		"does not match recorded exit metadata",
	)
	for _, row := range additions {
		packageWant = append(packageWant, row.reason)
	}
	if err := m7CompareStringSets(m7FrozenPackageRejectErrorReasons(), packageWant); err != nil {
		t.Fatalf("frozen package rejection reason list is stale: %v", err)
	}
	packageReasons, err := m7ScanPackageRejectErrorReasons(".")
	if err != nil {
		t.Fatalf("scanning adapter package RejectError reasons: %v", err)
	}
	if err := m7CompareStringSets(packageReasons, packageWant); err != nil {
		t.Fatalf("runtime package rejection reason inventory: %v", err)
	}
}

func m7ParseGeneratedRejections(t *testing.T, doc string) []string {
	t.Helper()
	const heading = "### Whole-hello ingestion rejection reasons"
	idx := strings.Index(doc, heading)
	if idx < 0 {
		t.Fatalf("documentation missing %q section", heading)
	}
	var out []string
	started := false
	for _, line := range strings.Split(doc[idx:], "\n") {
		if strings.HasPrefix(line, "<!-- END") {
			break
		}
		if strings.HasPrefix(line, "|") {
			if strings.HasPrefix(line, "| `") {
				cols := strings.Split(line, "|")
				if len(cols) < 5 {
					t.Fatalf("malformed rejection table row: %q", line)
				}
				reason := strings.Trim(strings.TrimSpace(cols[1]), "`")
				path := strings.Trim(strings.TrimSpace(cols[2]), "`")
				if reason != "Wire `reason`" && reason != "" {
					out = append(out, reason+"\x00"+path)
					started = true
				}
			}
			continue
		}
		if started && strings.TrimSpace(line) != "" {
			break
		}
	}
	return out
}

func m7ParseSchemaWholeHelloRejections(t *testing.T, doc string) []string {
	t.Helper()
	const heading = "#### Ingestion rejections"
	idx := strings.Index(doc, heading)
	if idx < 0 {
		t.Fatalf("schema doc missing %q section", heading)
	}
	var out []string
	for _, line := range strings.Split(doc[idx:], "\n") {
		if strings.HasPrefix(line, "`adapter-check`") || strings.HasPrefix(line, "## ") {
			break
		}
		if !strings.HasPrefix(line, "| `") {
			continue
		}
		cols := strings.Split(line, "|")
		if len(cols) < 6 {
			continue
		}
		reason := strings.Trim(strings.TrimSpace(cols[1]), "`")
		pathCell := strings.TrimSpace(cols[2])
		scope := strings.TrimSpace(cols[3])
		if scope != "whole `hello`" {
			continue
		}
		if !strings.HasPrefix(pathCell, "`[\"") || !strings.HasSuffix(pathCell, "\"]`") {
			t.Fatalf("whole hello rejection row has non-canonical rejected path %q: %q", pathCell, line)
		}
		path := strings.Trim(pathCell, "`")
		out = append(out, reason+"\x00"+path)
	}
	return out
}

func m7FormatRejectedPaths(paths []string) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, path := range paths {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Quote(path))
	}
	b.WriteByte(']')
	return b.String()
}

func m7StringLit(expr ast.Expr) (string, bool) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	value, err := strconv.Unquote(lit.Value)
	if err != nil {
		return "", false
	}
	return value, true
}

type m7GoSource struct {
	name string
	src  []byte
}

type m7ParsedGoFile struct {
	name string
	file *ast.File
}

func m7ReadPackageGoSources(dir string) ([]m7GoSource, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var sources []m7GoSource
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		sources = append(sources, m7GoSource{name: name, src: src})
	}
	if len(sources) == 0 {
		return nil, fmt.Errorf("no non-test Go source files in %s", dir)
	}
	return sources, nil
}

func m7ParseGoSources(sources []m7GoSource) ([]m7ParsedGoFile, *token.FileSet, error) {
	fset := token.NewFileSet()
	parsed := make([]m7ParsedGoFile, 0, len(sources))
	for _, source := range sources {
		file, err := parser.ParseFile(fset, source.name, source.src, 0)
		if err != nil {
			return nil, nil, err
		}
		parsed = append(parsed, m7ParsedGoFile{name: source.name, file: file})
	}
	return parsed, fset, nil
}

type m7Scope struct {
	parent *m7Scope
	defs   map[string]ast.Expr
}

func m7NewScope(parent *m7Scope) *m7Scope {
	return &m7Scope{parent: parent, defs: make(map[string]ast.Expr)}
}

func (s *m7Scope) declare(name string, expr ast.Expr) {
	if name == "" || name == "_" {
		return
	}
	s.defs[name] = expr
}

type m7Binding struct {
	scope *m7Scope
	name  string
}

func m7PackageScope(parsed []m7ParsedGoFile) *m7Scope {
	pkg := m7NewScope(nil)
	for _, pf := range parsed {
		for _, decl := range pf.file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || (gd.Tok != token.CONST && gd.Tok != token.VAR) {
				continue
			}
			var lastValues []ast.Expr
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				values := vs.Values
				if gd.Tok == token.CONST {
					if len(values) == 0 {
						values = lastValues
					} else {
						lastValues = values
					}
				}
				for i, name := range vs.Names {
					var expr ast.Expr
					if i < len(values) {
						expr = values[i]
					}
					pkg.declare(name.Name, expr)
				}
			}
		}
	}
	return pkg
}

type m7CompositeVisitor func(fileName string, lit *ast.CompositeLit, scope *m7Scope) error

type m7LexicalWalker struct {
	parsed []m7ParsedGoFile
	pkg    *m7Scope
}

func m7NewLexicalWalker(parsed []m7ParsedGoFile) *m7LexicalWalker {
	return &m7LexicalWalker{parsed: parsed, pkg: m7PackageScope(parsed)}
}

func (w *m7LexicalWalker) walkAll(visit m7CompositeVisitor) error {
	for _, pf := range w.parsed {
		for _, decl := range pf.file.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.ValueSpec:
						for _, value := range s.Values {
							if err := w.walkExpr(pf.name, value, w.pkg, visit); err != nil {
								return err
							}
						}
					case *ast.TypeSpec:
						if err := w.walkExpr(pf.name, s.Type, w.pkg, visit); err != nil {
							return err
						}
					}
				}
			case *ast.FuncDecl:
				if err := w.walkFunc(pf.name, d, visit); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (w *m7LexicalWalker) walkFunc(fileName string, fn *ast.FuncDecl, visit m7CompositeVisitor) error {
	scope := m7NewScope(w.pkg)
	m7DeclareFieldNames(scope, fn.Recv)
	if fn.Type != nil {
		m7DeclareFieldNames(scope, fn.Type.TypeParams)
		m7DeclareFieldNames(scope, fn.Type.Params)
		m7DeclareFieldNames(scope, fn.Type.Results)
	}
	if fn.Body == nil {
		return nil
	}
	return w.walkBlock(fileName, fn.Body, scope, visit)
}

func m7DeclareFieldNames(scope *m7Scope, fields *ast.FieldList) {
	if fields == nil {
		return
	}
	for _, field := range fields.List {
		for _, name := range field.Names {
			scope.declare(name.Name, nil)
		}
	}
}

func (w *m7LexicalWalker) walkBlock(fileName string, block *ast.BlockStmt, scope *m7Scope, visit m7CompositeVisitor) error {
	if block == nil {
		return nil
	}
	return w.walkStmtList(fileName, block.List, scope, visit)
}

func (w *m7LexicalWalker) walkStmtList(fileName string, stmts []ast.Stmt, scope *m7Scope, visit m7CompositeVisitor) error {
	for _, stmt := range stmts {
		var err error
		scope, err = w.walkStmt(fileName, stmt, scope, visit)
		if err != nil {
			return err
		}
	}
	return nil
}

func (w *m7LexicalWalker) walkStmt(fileName string, stmt ast.Stmt, scope *m7Scope, visit m7CompositeVisitor) (*m7Scope, error) {
	switch s := stmt.(type) {
	case nil:
		return scope, nil
	case *ast.DeclStmt:
		gd, ok := s.Decl.(*ast.GenDecl)
		if !ok {
			return scope, nil
		}
		switch gd.Tok {
		case token.IMPORT:
			return scope, nil
		case token.TYPE:
			for _, spec := range gd.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				if err := w.walkExpr(fileName, ts.Type, scope, visit); err != nil {
					return scope, err
				}
				next := m7NewScope(scope)
				next.declare(ts.Name.Name, nil)
				scope = next
			}
			return scope, nil
		case token.CONST, token.VAR:
			var lastValues []ast.Expr
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				values := vs.Values
				if gd.Tok == token.CONST {
					if len(values) == 0 {
						values = lastValues
					} else {
						lastValues = values
					}
				}
				for _, value := range vs.Values {
					if err := w.walkExpr(fileName, value, scope, visit); err != nil {
						return scope, err
					}
				}
				next := m7NewScope(scope)
				declared := false
				for i, name := range vs.Names {
					if name.Name == "_" {
						continue
					}
					var expr ast.Expr
					if i < len(values) {
						expr = values[i]
					}
					next.declare(name.Name, expr)
					declared = true
				}
				if declared {
					scope = next
				}
			}
			return scope, nil
		default:
			return scope, nil
		}
	case *ast.AssignStmt:
		for _, lhs := range s.Lhs {
			if err := w.walkExpr(fileName, lhs, scope, visit); err != nil {
				return scope, err
			}
		}
		for _, rhs := range s.Rhs {
			if err := w.walkExpr(fileName, rhs, scope, visit); err != nil {
				return scope, err
			}
		}
		if s.Tok == token.DEFINE {
			next := m7NewScope(scope)
			for i, lhs := range s.Lhs {
				ident, ok := lhs.(*ast.Ident)
				if !ok || ident.Name == "_" {
					continue
				}
				var expr ast.Expr
				if len(s.Rhs) == len(s.Lhs) && i < len(s.Rhs) {
					expr = s.Rhs[i]
				}
				next.declare(ident.Name, expr)
			}
			return next, nil
		}
		next := m7NewScope(scope)
		changed := false
		for _, lhs := range s.Lhs {
			ident, ok := lhs.(*ast.Ident)
			if !ok || ident.Name == "_" {
				continue
			}
			next.declare(ident.Name, nil)
			changed = true
		}
		if changed {
			return next, nil
		}
		return scope, nil
	case *ast.ExprStmt:
		return scope, w.walkExpr(fileName, s.X, scope, visit)
	case *ast.SendStmt:
		if err := w.walkExpr(fileName, s.Chan, scope, visit); err != nil {
			return scope, err
		}
		return scope, w.walkExpr(fileName, s.Value, scope, visit)
	case *ast.IncDecStmt:
		if err := w.walkExpr(fileName, s.X, scope, visit); err != nil {
			return scope, err
		}
		if ident, ok := s.X.(*ast.Ident); ok && ident.Name != "_" {
			next := m7NewScope(scope)
			next.declare(ident.Name, nil)
			return next, nil
		}
		return scope, nil
	case *ast.GoStmt:
		return scope, w.walkExpr(fileName, s.Call, scope, visit)
	case *ast.DeferStmt:
		return scope, w.walkExpr(fileName, s.Call, scope, visit)
	case *ast.ReturnStmt:
		for _, result := range s.Results {
			if err := w.walkExpr(fileName, result, scope, visit); err != nil {
				return scope, err
			}
		}
		return scope, nil
	case *ast.BranchStmt:
		return scope, nil
	case *ast.LabeledStmt:
		return w.walkStmt(fileName, s.Stmt, scope, visit)
	case *ast.BlockStmt:
		return scope, w.walkBlock(fileName, s, scope, visit)
	case *ast.IfStmt:
		initScope := scope
		if s.Init != nil {
			var err error
			initScope, err = w.walkStmt(fileName, s.Init, scope, visit)
			if err != nil {
				return scope, err
			}
		}
		if err := w.walkExpr(fileName, s.Cond, initScope, visit); err != nil {
			return scope, err
		}
		if err := w.walkBlock(fileName, s.Body, initScope, visit); err != nil {
			return scope, err
		}
		if s.Else != nil {
			if _, err := w.walkStmt(fileName, s.Else, initScope, visit); err != nil {
				return scope, err
			}
		}
		return scope, nil
	case *ast.SwitchStmt:
		initScope := scope
		if s.Init != nil {
			var err error
			initScope, err = w.walkStmt(fileName, s.Init, scope, visit)
			if err != nil {
				return scope, err
			}
		}
		if err := w.walkExpr(fileName, s.Tag, initScope, visit); err != nil {
			return scope, err
		}
		for _, clause := range s.Body.List {
			cc, ok := clause.(*ast.CaseClause)
			if !ok {
				continue
			}
			for _, expr := range cc.List {
				if err := w.walkExpr(fileName, expr, initScope, visit); err != nil {
					return scope, err
				}
			}
			if err := w.walkStmtList(fileName, cc.Body, initScope, visit); err != nil {
				return scope, err
			}
		}
		return scope, nil
	case *ast.TypeSwitchStmt:
		initScope := scope
		if s.Init != nil {
			var err error
			initScope, err = w.walkStmt(fileName, s.Init, scope, visit)
			if err != nil {
				return scope, err
			}
		}
		if s.Assign != nil {
			var err error
			initScope, err = w.walkStmt(fileName, s.Assign, initScope, visit)
			if err != nil {
				return scope, err
			}
		}
		for _, clause := range s.Body.List {
			cc, ok := clause.(*ast.CaseClause)
			if !ok {
				continue
			}
			for _, expr := range cc.List {
				if err := w.walkExpr(fileName, expr, initScope, visit); err != nil {
					return scope, err
				}
			}
			if err := w.walkStmtList(fileName, cc.Body, initScope, visit); err != nil {
				return scope, err
			}
		}
		return scope, nil
	case *ast.ForStmt:
		initScope := scope
		if s.Init != nil {
			var err error
			initScope, err = w.walkStmt(fileName, s.Init, scope, visit)
			if err != nil {
				return scope, err
			}
		}
		if s.Cond != nil {
			if err := w.walkExpr(fileName, s.Cond, initScope, visit); err != nil {
				return scope, err
			}
		}
		if s.Post != nil {
			if _, err := w.walkStmt(fileName, s.Post, initScope, visit); err != nil {
				return scope, err
			}
		}
		if err := w.walkBlock(fileName, s.Body, initScope, visit); err != nil {
			return scope, err
		}
		return scope, nil
	case *ast.RangeStmt:
		if err := w.walkExpr(fileName, s.X, scope, visit); err != nil {
			return scope, err
		}
		rangeScope := scope
		if s.Tok == token.DEFINE {
			next := m7NewScope(scope)
			for _, target := range []ast.Expr{s.Key, s.Value} {
				if ident, ok := target.(*ast.Ident); ok && ident.Name != "_" {
					next.declare(ident.Name, nil)
				}
			}
			rangeScope = next
		} else {
			for _, target := range []ast.Expr{s.Key, s.Value} {
				if err := w.walkExpr(fileName, target, scope, visit); err != nil {
					return scope, err
				}
			}
			next := m7NewScope(scope)
			changed := false
			for _, target := range []ast.Expr{s.Key, s.Value} {
				if ident, ok := target.(*ast.Ident); ok && ident.Name != "_" {
					next.declare(ident.Name, nil)
					changed = true
				}
			}
			if changed {
				rangeScope = next
			}
		}
		if err := w.walkBlock(fileName, s.Body, rangeScope, visit); err != nil {
			return scope, err
		}
		return scope, nil
	case *ast.SelectStmt:
		for _, clause := range s.Body.List {
			cc, ok := clause.(*ast.CommClause)
			if !ok {
				continue
			}
			clauseScope := scope
			if cc.Comm != nil {
				var err error
				clauseScope, err = w.walkStmt(fileName, cc.Comm, scope, visit)
				if err != nil {
					return scope, err
				}
			}
			if err := w.walkStmtList(fileName, cc.Body, clauseScope, visit); err != nil {
				return scope, err
			}
		}
		return scope, nil
	default:
		return scope, nil
	}
}

func (w *m7LexicalWalker) walkExpr(fileName string, expr ast.Expr, scope *m7Scope, visit m7CompositeVisitor) error {
	if expr == nil {
		return nil
	}
	switch e := expr.(type) {
	case *ast.BasicLit, *ast.Ident, *ast.BadExpr:
		return nil
	case *ast.Ellipsis:
		return w.walkExpr(fileName, e.Elt, scope, visit)
	case *ast.FuncLit:
		fnScope := m7NewScope(scope)
		if e.Type != nil {
			m7DeclareFieldNames(fnScope, e.Type.TypeParams)
			m7DeclareFieldNames(fnScope, e.Type.Params)
			m7DeclareFieldNames(fnScope, e.Type.Results)
		}
		return w.walkBlock(fileName, e.Body, fnScope, visit)
	case *ast.CompositeLit:
		if visit != nil {
			if err := visit(fileName, e, scope); err != nil {
				return err
			}
		}
		if err := w.walkExpr(fileName, e.Type, scope, visit); err != nil {
			return err
		}
		for _, elt := range e.Elts {
			if err := w.walkExpr(fileName, elt, scope, visit); err != nil {
				return err
			}
		}
		return nil
	case *ast.ParenExpr:
		return w.walkExpr(fileName, e.X, scope, visit)
	case *ast.SelectorExpr:
		return w.walkExpr(fileName, e.X, scope, visit)
	case *ast.IndexExpr:
		if err := w.walkExpr(fileName, e.X, scope, visit); err != nil {
			return err
		}
		return w.walkExpr(fileName, e.Index, scope, visit)
	case *ast.IndexListExpr:
		if err := w.walkExpr(fileName, e.X, scope, visit); err != nil {
			return err
		}
		for _, index := range e.Indices {
			if err := w.walkExpr(fileName, index, scope, visit); err != nil {
				return err
			}
		}
		return nil
	case *ast.SliceExpr:
		for _, sub := range []ast.Expr{e.X, e.Low, e.High, e.Max} {
			if err := w.walkExpr(fileName, sub, scope, visit); err != nil {
				return err
			}
		}
		return nil
	case *ast.TypeAssertExpr:
		if err := w.walkExpr(fileName, e.X, scope, visit); err != nil {
			return err
		}
		return w.walkExpr(fileName, e.Type, scope, visit)
	case *ast.CallExpr:
		if err := w.walkExpr(fileName, e.Fun, scope, visit); err != nil {
			return err
		}
		for _, arg := range e.Args {
			if err := w.walkExpr(fileName, arg, scope, visit); err != nil {
				return err
			}
		}
		return nil
	case *ast.StarExpr:
		return w.walkExpr(fileName, e.X, scope, visit)
	case *ast.UnaryExpr:
		return w.walkExpr(fileName, e.X, scope, visit)
	case *ast.BinaryExpr:
		if err := w.walkExpr(fileName, e.X, scope, visit); err != nil {
			return err
		}
		return w.walkExpr(fileName, e.Y, scope, visit)
	case *ast.KeyValueExpr:
		if err := w.walkExpr(fileName, e.Key, scope, visit); err != nil {
			return err
		}
		return w.walkExpr(fileName, e.Value, scope, visit)
	case *ast.ArrayType:
		if err := w.walkExpr(fileName, e.Len, scope, visit); err != nil {
			return err
		}
		return w.walkExpr(fileName, e.Elt, scope, visit)
	case *ast.StructType:
		if e.Fields != nil {
			for _, field := range e.Fields.List {
				if err := w.walkExpr(fileName, field.Type, scope, visit); err != nil {
					return err
				}
			}
		}
		return nil
	case *ast.FuncType:
		if err := w.walkFieldListTypes(fileName, e.Params, scope, visit); err != nil {
			return err
		}
		return w.walkFieldListTypes(fileName, e.Results, scope, visit)
	case *ast.InterfaceType:
		if e.Methods != nil {
			for _, field := range e.Methods.List {
				if err := w.walkExpr(fileName, field.Type, scope, visit); err != nil {
					return err
				}
			}
		}
		return nil
	case *ast.MapType:
		if err := w.walkExpr(fileName, e.Key, scope, visit); err != nil {
			return err
		}
		return w.walkExpr(fileName, e.Value, scope, visit)
	case *ast.ChanType:
		return w.walkExpr(fileName, e.Value, scope, visit)
	default:
		return nil
	}
}

func (w *m7LexicalWalker) walkFieldListTypes(fileName string, fields *ast.FieldList, scope *m7Scope, visit m7CompositeVisitor) error {
	if fields == nil {
		return nil
	}
	for _, field := range fields.List {
		if err := w.walkExpr(fileName, field.Type, scope, visit); err != nil {
			return err
		}
	}
	return nil
}

func m7ResolveStringExpr(expr ast.Expr, scope *m7Scope, visiting map[m7Binding]bool) (string, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		value, err := strconv.Unquote(e.Value)
		if err != nil {
			return "", false
		}
		return value, true
	case *ast.ParenExpr:
		return m7ResolveStringExpr(e.X, scope, visiting)
	case *ast.Ident:
		if e.Name == "_" {
			return "", false
		}
		for cur := scope; cur != nil; cur = cur.parent {
			def, ok := cur.defs[e.Name]
			if !ok {
				continue
			}
			if def == nil {
				return "", false
			}
			key := m7Binding{scope: cur, name: e.Name}
			if visiting[key] {
				return "", false
			}
			visiting[key] = true
			defScope := cur.parent
			if defScope == nil {
				defScope = cur
			}
			value, ok := m7ResolveStringExpr(def, defScope, visiting)
			delete(visiting, key)
			return value, ok
		}
		return "", false
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		left, ok := m7ResolveStringExpr(e.X, scope, visiting)
		if !ok {
			return "", false
		}
		right, ok := m7ResolveStringExpr(e.Y, scope, visiting)
		if !ok {
			return "", false
		}
		return left + right, true
	default:
		return "", false
	}
}

func m7IsRejectErrorComposite(lit *ast.CompositeLit) bool {
	ident, ok := lit.Type.(*ast.Ident)
	return ok && ident.Name == "RejectError"
}

func m7RejectErrorReasonExpr(lit *ast.CompositeLit) (ast.Expr, error) {
	keyed := false
	for _, elt := range lit.Elts {
		if _, ok := elt.(*ast.KeyValueExpr); ok {
			keyed = true
			break
		}
	}
	if keyed {
		for _, elt := range lit.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				return nil, fmt.Errorf("mixed keyed and unkeyed RejectError literal")
			}
			key, ok := kv.Key.(*ast.Ident)
			if !ok {
				continue
			}
			if key.Name == "Reason" {
				return kv.Value, nil
			}
		}
		return nil, fmt.Errorf("RejectError literal missing Reason")
	}
	if len(lit.Elts) < 2 {
		return nil, fmt.Errorf("RejectError literal missing Reason")
	}
	return lit.Elts[1], nil
}

func m7IsClientReplyReason(expr ast.Expr) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Reason" {
		return false
	}
	ident, ok := sel.X.(*ast.Ident)
	return ok && ident.Name == "reply"
}

func m7ScanRejectErrorReasons(sources []m7GoSource) ([]string, error) {
	parsed, fset, err := m7ParseGoSources(sources)
	if err != nil {
		return nil, err
	}
	walker := m7NewLexicalWalker(parsed)
	seen := make(map[string]bool)
	err = walker.walkAll(func(fileName string, lit *ast.CompositeLit, scope *m7Scope) error {
		if !m7IsRejectErrorComposite(lit) {
			return nil
		}
		reasonExpr, err := m7RejectErrorReasonExpr(lit)
		if err != nil {
			return fmt.Errorf("%s: %v", fset.Position(lit.Pos()), err)
		}
		reason, ok := m7ResolveStringExpr(reasonExpr, scope, map[m7Binding]bool{})
		if !ok {
			if filepath.Base(fileName) == "client.go" && m7IsClientReplyReason(reasonExpr) {
				return nil
			}
			return fmt.Errorf("%s: RejectError reason is not a constant string", fset.Position(lit.Pos()))
		}
		if reason == "" {
			return fmt.Errorf("%s: RejectError reason is empty", fset.Position(lit.Pos()))
		}
		seen[reason] = true
		return nil
	})
	if err != nil {
		return nil, err
	}
	reasons := make([]string, 0, len(seen))
	for reason := range seen {
		reasons = append(reasons, reason)
	}
	sort.Strings(reasons)
	return reasons, nil
}

func m7ScanPackageRejectErrorReasons(dir string) ([]string, error) {
	sources, err := m7ReadPackageGoSources(dir)
	if err != nil {
		return nil, err
	}
	return m7ScanRejectErrorReasons(sources)
}

func m7CompareStringSets(got, want []string) error {
	gotCounts := make(map[string]int, len(got))
	wantCounts := make(map[string]int, len(want))
	for _, value := range got {
		gotCounts[value]++
	}
	for _, value := range want {
		wantCounts[value]++
	}
	var extra, missing []string
	for value, gotN := range gotCounts {
		for i := wantCounts[value]; i < gotN; i++ {
			extra = append(extra, value)
		}
	}
	for value, wantN := range wantCounts {
		for i := gotCounts[value]; i < wantN; i++ {
			missing = append(missing, value)
		}
	}
	if len(extra) == 0 && len(missing) == 0 {
		return nil
	}
	sort.Strings(extra)
	sort.Strings(missing)
	return fmt.Errorf("extra reasons %q, missing reasons %q", extra, missing)
}

// m7FrozenPackageRejectErrorReasons is the complete frozen runtime RejectError
// reason set across internal/adapter: the v1 baseline reasons, including
// non-hello runtime rejections, plus exactly the four M7 elastic re-attach
// additions.
func m7FrozenPackageRejectErrorReasons() []string {
	return []string{
		"redaction",
		"invalid start token",
		"must be an RFC3339 timestamp",
		"agent_pid does not match registration",
		"agent_pid does not match monitored process",
		"must not be negative",
		"no monitored process identity for terminal hello",
		"agent_pid is required after the agent is gone",
		"agent_start is required after the agent is gone",
		"agent_start does not match monitored process",
		"agent_start does not match process",
		"agent_started_at does not match monitored process",
		"cannot verify agent process identity",
		"does not match verified process identity",
		"does not match recorded exit metadata",
		"re-attach not allowed for pinned agent identity",
		"cannot confirm monitored process is gone for re-attach",
		"new agent process is not alive for re-attach",
		"re-attach not allowed after retention expired",
		"identity_conflict",
		"duplicate hello",
		"observer_pid does not match peer",
		"cannot verify observer process identity",
	}
}

func TestM7G1_8RejectionInventoryCatchesInjectedHelper(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("M7 process identity tests use Unix sleep helper processes")
	}
	fixtures := []struct {
		name   string
		reason string
		src    string
	}{
		{
			name:   "literal reason in helper",
			reason: "injected helper rejection",
			src: `package adapter

func m7InjectedHelper() error {
	return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "injected helper rejection"}
}
`,
		},
		{
			name:   "const reason in helper",
			reason: "injected const helper rejection",
			src: `package adapter

const m7InjectedReason = "injected const helper rejection"

func m7InjectedHelper() error {
	return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: m7InjectedReason}
}
`,
		},
		{
			name:   "const reason in helper with unrelated shadowing local constant",
			reason: "injected shadowed helper rejection",
			src: `package adapter

const m7InjectedReason = "injected shadowed helper rejection"

func m7InjectedHelper() error {
	return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: m7InjectedReason}
}

func m7UnrelatedShadow() string {
	const m7InjectedReason = "redaction"
	return m7InjectedReason
}
`,
		},
	}
	want := m7FrozenPackageRejectErrorReasons()
	for _, tc := range fixtures {
		t.Run(tc.name, func(t *testing.T) {
			got, err := m7ScanRejectErrorReasons([]m7GoSource{{
				name: "injected_helper.go",
				src:  []byte(tc.src),
			}})
			if err != nil {
				t.Fatalf("scanning fixture: %v", err)
			}
			err = m7CompareStringSets(got, want)
			if err == nil {
				t.Fatalf("injected helper reason %q escaped inventory comparison: %v", tc.reason, got)
			}
			if !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("comparison error %q does not identify injected reason %q", err, tc.reason)
			}
		})
	}
	t.Run("local shadow resolves to local declaration", func(t *testing.T) {
		got, err := m7ScanRejectErrorReasons([]m7GoSource{{
			name: "injected_helper.go",
			src: []byte(`package adapter

const m7ShadowReason = "package reason"

func m7InjectedHelper() error {
	const m7ShadowReason = "redaction"
	return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: m7ShadowReason}
}
`),
		}})
		if err != nil {
			t.Fatalf("scanning fixture: %v", err)
		}
		if err := m7CompareStringSets(got, []string{"redaction"}); err != nil {
			t.Fatalf("local shadow did not resolve to the local declaration: %v", err)
		}
	})
	t.Run("dynamic parameter reason rejected", func(t *testing.T) {
		_, err := m7ScanRejectErrorReasons([]m7GoSource{{
			name: "injected_helper.go",
			src: []byte(`package adapter

func m7InjectedHelper(reason string) error {
	return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: reason}
}
`),
		}})
		if err == nil {
			t.Fatal("helper-returned RejectError with dynamic reason was not rejected")
		}
	})
}

// m7RuntimeHelloRejectionInventory parses every non-test Go source file in the
// adapter package and returns every whole-hello rejection reason and canonical
// rejected path set that the runtime can emit, including the complete baseline
// redaction path set. It resolves reason constants and fails if a rejection is
// constructed dynamically so new rows must be made explicit in the frozen
// inventory assertion.
func m7RuntimeHelloRejectionInventory(t *testing.T) []string {
	t.Helper()
	sources, err := m7ReadPackageGoSources(".")
	if err != nil {
		t.Fatalf("reading adapter package sources: %v", err)
	}
	parsed, _, err := m7ParseGoSources(sources)
	if err != nil {
		t.Fatalf("parsing adapter package sources: %v", err)
	}
	walker := m7NewLexicalWalker(parsed)
	var redactionPaths []string
	seenRedaction := map[string]bool{}
	var rows []string
	seenRows := map[string]bool{}
	found := false
	for _, pf := range parsed {
		for _, decl := range pf.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "OnAdapterHello" {
				continue
			}
			found = true
			err := walker.walkFunc(pf.name, fn, func(_ string, lit *ast.CompositeLit, scope *m7Scope) error {
				ident, _ := lit.Type.(*ast.Ident)
				if ident == nil || ident.Name == "redactedField" {
					for _, elt := range lit.Elts {
						kv, ok := elt.(*ast.KeyValueExpr)
						if !ok {
							continue
						}
						key, ok := kv.Key.(*ast.Ident)
						if !ok || key.Name != "path" {
							continue
						}
						path, ok := m7StringLit(kv.Value)
						if !ok {
							t.Fatalf("hello redactedField path is not a string literal")
						}
						if !seenRedaction[path] {
							seenRedaction[path] = true
							redactionPaths = append(redactionPaths, path)
						}
					}
					return nil
				}
				switch ident.Name {
				case "RejectError":
					reason := ""
					var paths []string
					for _, elt := range lit.Elts {
						kv, ok := elt.(*ast.KeyValueExpr)
						if !ok {
							continue
						}
						key, ok := kv.Key.(*ast.Ident)
						if !ok {
							continue
						}
						switch key.Name {
						case "Reason":
							value, ok := m7ResolveStringExpr(kv.Value, scope, map[m7Binding]bool{})
							if !ok {
								t.Fatalf("hello RejectError reason is not a constant string")
							}
							reason = value
						case "Rejected":
							arr, ok := kv.Value.(*ast.CompositeLit)
							if !ok {
								t.Fatalf("hello RejectError rejected paths are not a literal array")
							}
							for _, pe := range arr.Elts {
								path, ok := m7StringLit(pe)
								if !ok {
									t.Fatalf("hello RejectError rejected path is not a string literal")
								}
								paths = append(paths, path)
							}
						}
					}
					if reason == "" || len(paths) == 0 {
						t.Fatalf("incomplete hello RejectError literal")
					}
					row := reason + "\x00" + m7FormatRejectedPaths(paths)
					if !seenRows[row] {
						seenRows[row] = true
						rows = append(rows, row)
					}
				}
				return nil
			})
			if err != nil {
				t.Fatalf("walking OnAdapterHello: %v", err)
			}
		}
	}
	if !found {
		t.Fatal("OnAdapterHello not found in adapter package")
	}
	if len(redactionPaths) == 0 {
		t.Fatal("no hello redaction paths found in adapter package")
	}
	redactionRow := "redaction\x00" + m7FormatRejectedPaths(redactionPaths)
	if !seenRows[redactionRow] {
		rows = append([]string{redactionRow}, rows...)
	}
	return rows
}
