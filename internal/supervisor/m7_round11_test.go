package supervisor

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/policy"
	"github.com/mmini-bot/agentstatus/internal/serve"
)

func TestM7Round11StalledVerificationDoesNotBlockOtherAgent(t *testing.T) {
	const (
		stalledID = "agent-m7-round11-stalled"
		otherID   = "agent-m7-round11-other"
	)
	fx := m7NewRosterFixture(t, []string{stalledID, otherID})
	s, opts := m7RosterSupervisor(t, fx)

	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseStalled := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseStalled()
	original := s.ownershipCheck
	s.ownershipCheck = func(cfg policy.RosterConfig) error {
		if cfg.AgentID == stalledID {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-release
		}
		return original(cfg)
	}
	startSupervisor(t, s)
	controlPath := waitControlSocket(t, opts.RuntimeDir)

	type regResult struct {
		resp RegisterResponse
		err  error
	}
	stalledChild := startSleepChild(t)
	stalledStart, _ := adapter.ProcessStartTime(stalledChild.Process.Pid)
	stalledCh := make(chan regResult, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		resp, err := Client(ctx, controlPath, RegisterRequest{
			AgentID: stalledID, AgentPID: stalledChild.Process.Pid, AgentStart: stalledStart,
			Retention: serve.Duration(time.Hour),
		})
		stalledCh <- regResult{resp: resp, err: err}
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("stalled registration did not enter roster verification")
	}

	otherChild := startSleepChild(t)
	otherStart, _ := adapter.ProcessStartTime(otherChild.Process.Pid)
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
		t.Fatalf("stalled registration completed before release: %+v err=%v", result.resp, result.err)
	default:
	}
	releaseStalled()
	select {
	case result := <-stalledCh:
		if result.err != nil {
			t.Fatalf("stalled registration after release: %v", result.err)
		}
		if !result.resp.OK {
			t.Fatalf("stalled registration after release = %+v, want OK", result.resp)
		}
		if idx := s.Index()[stalledID]; idx.PID > 0 {
			t.Cleanup(func() { killEndpointGroup(idx.PID) })
		}
	case <-time.After(8 * time.Second):
		t.Fatal("stalled registration did not finish after release")
	}
}
