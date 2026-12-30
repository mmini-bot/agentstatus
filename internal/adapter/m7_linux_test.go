//go:build linux

package adapter

import (
	"errors"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
)

func TestM7G1_5UnverifiableOldIdentityRejectedForReattach(t *testing.T) {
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
	store := endpoint.NewStore(endpoint.Config{AgentID: "m7-unverifiable", AdapterTracking: true, Now: func() time.Time { return fixed }})
	store.SetProcess(old.Process.Pid, oldStart, fixed)
	store.MarkGone(fixed, nil, nil)
	_, goneAt := store.IsGone()
	ing := NewIngest(IngestConfig{Store: store, ReattachOnGone: true})

	oldRoot := procFSRoot
	procFSRoot = t.TempDir()
	err = ing.OnAdapterHello(Peer{PID: 100, Generation: 1}, &Hello{
		Adapter: "a", Signals: []string{SignalHeartbeat},
		AgentPID: live.Process.Pid, AgentStart: liveStart,
	}, fixed.Add(time.Minute))
	procFSRoot = oldRoot
	var rej *RejectError
	if !errors.As(err, &rej) {
		t.Fatalf("unverifiable old identity hello = %v, want RejectError", err)
	}
	if rej.Reason != "cannot confirm monitored process is gone for re-attach" || len(rej.Rejected) != 1 || rej.Rejected[0] != "hello.agent_pid" {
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

func m7CanOverrideProcRoot() bool { return true }

func m7UnverifiableProcRootEnable(t *testing.T) func() {
	t.Helper()
	old := procFSRoot
	procFSRoot = t.TempDir()
	return func() { procFSRoot = old }
}
