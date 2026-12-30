//go:build !windows

package supervisor

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/serve"
)

func TestM7Round10StalledRosterVerificationDoesNotBlockOtherAgent(t *testing.T) {
	const (
		stalledID = "agent-m7-round10-stalled"
		otherID   = "agent-m7-round10-other"
	)
	fx := m7NewRosterFixture(t, []string{otherID})
	fifoPath := filepath.Join(fx.dir, "roster-fifo.json")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	// Keep both ends of the FIFO open so a plain os.ReadFile would block
	// forever on this path instead of failing or reaching EOF.
	fifo, err := os.OpenFile(fifoPath, os.O_RDWR|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatalf("open fifo: %v", err)
	}
	t.Cleanup(func() { _ = fifo.Close() })

	s, controlPath := m7StartRosterSupervisor(t, fx)
	stalledChild := startSleepChild(t)
	otherChild := startSleepChild(t)
	stalledStart, _ := adapter.ProcessStartTime(stalledChild.Process.Pid)
	otherStart, _ := adapter.ProcessStartTime(otherChild.Process.Pid)

	type regResult struct {
		resp RegisterResponse
		err  error
	}
	stalledCh := make(chan regResult, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		resp, err := Client(ctx, controlPath, RegisterRequest{
			AgentID: stalledID, AgentPID: stalledChild.Process.Pid, AgentStart: stalledStart,
			RosterFile: fifoPath, Retention: serve.Duration(time.Hour),
		})
		stalledCh <- regResult{resp: resp, err: err}
	}()

	// Give the first request time to enter roster verification.
	time.Sleep(200 * time.Millisecond)

	bctx, bcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer bcancel()
	otherResp, err := Client(bctx, controlPath, RegisterRequest{
		AgentID: otherID, AgentPID: otherChild.Process.Pid, AgentStart: otherStart,
		Retention: serve.Duration(time.Hour),
	})
	if err != nil {
		t.Fatalf("unrelated registration blocked by stalled verification: %v", err)
	}
	if !otherResp.OK {
		t.Fatalf("unrelated registration = %+v, want OK", otherResp)
	}
	if idx := s.Index()[otherID]; idx.PID > 0 {
		t.Cleanup(func() { killEndpointGroup(idx.PID) })
	}

	select {
	case result := <-stalledCh:
		if result.err != nil {
			t.Fatalf("stalled registration: %v", result.err)
		}
		if result.resp.OK || result.resp.Reason != "roster_unavailable" {
			t.Fatalf("stalled registration = %+v, want roster_unavailable", result.resp)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("non-regular roster verification did not return promptly")
	}
	if _, ok := s.Index()[stalledID]; ok {
		t.Fatal("stalled registration left an index entry")
	}
}

func TestM7Round10RegistrationLockScopedPerAgent(t *testing.T) {
	const (
		agentA = "agent-m7-round10-lock-a"
		agentB = "agent-m7-round10-lock-b"
	)
	fx := m7NewRosterFixture(t, []string{agentA, agentB})
	s, controlPath := m7StartRosterSupervisor(t, fx)
	childA := startSleepChild(t)
	childB := startSleepChild(t)
	startA, _ := adapter.ProcessStartTime(childA.Process.Pid)
	startB, _ := adapter.ProcessStartTime(childB.Process.Pid)

	held := s.acquireRegistrationLock(agentA)
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(held) }
	t.Cleanup(release)

	type regResult struct {
		resp RegisterResponse
		err  error
	}
	aCh := make(chan regResult, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		resp, err := Client(ctx, controlPath, RegisterRequest{
			AgentID: agentA, AgentPID: childA.Process.Pid, AgentStart: startA,
			Retention: serve.Duration(time.Hour),
		})
		aCh <- regResult{resp: resp, err: err}
	}()
	select {
	case result := <-aCh:
		t.Fatalf("same-agent registration completed while per-agent lock held: %+v err=%v", result.resp, result.err)
	case <-time.After(150 * time.Millisecond):
	}

	bctx, bcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer bcancel()
	bResp, err := Client(bctx, controlPath, RegisterRequest{
		AgentID: agentB, AgentPID: childB.Process.Pid, AgentStart: startB,
		Retention: serve.Duration(time.Hour),
	})
	if err != nil {
		t.Fatalf("other agent registration blocked by held per-agent lock: %v", err)
	}
	if !bResp.OK {
		t.Fatalf("other agent registration = %+v, want OK", bResp)
	}
	if idx := s.Index()[agentB]; idx.PID > 0 {
		t.Cleanup(func() { killEndpointGroup(idx.PID) })
	}

	release()
	select {
	case result := <-aCh:
		if result.err != nil {
			t.Fatalf("same-agent registration after release: %v", result.err)
		}
		if !result.resp.OK {
			t.Fatalf("same-agent registration after release = %+v, want OK", result.resp)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("same-agent registration did not proceed after lock release")
	}
	if idx := s.Index()[agentA]; idx.PID > 0 {
		t.Cleanup(func() { killEndpointGroup(idx.PID) })
	}
}
