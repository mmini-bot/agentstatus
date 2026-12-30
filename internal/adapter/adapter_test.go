package adapter

import (
	"bytes"
	"context"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
)

type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func TestRunForwardsOutputAndMarksGoneWithExitCode(t *testing.T) {
	store := endpoint.NewStore(endpoint.Config{AgentID: "agent-adapter"})
	var out bytes.Buffer
	var errBuf bytes.Buffer
	ready := false
	res, err := Run(context.Background(), Config{
		Store:                store,
		Command:              []string{"sh", "-c", "printf hello; printf oops >&2; exit 7"},
		Stdout:               &out,
		Stderr:               &errBuf,
		IdleAfter:            time.Second,
		HeartbeatInterval:    50 * time.Millisecond,
		ProcessCheckInterval: 100 * time.Millisecond,
		OnReady:              func() { ready = true },
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !ready {
		t.Errorf("OnReady was not called")
	}
	if res.ExitCode != 7 || res.Signaled {
		t.Errorf("result = %+v, want exit code 7", res)
	}
	if out.String() != "hello" {
		t.Errorf("stdout forwarded = %q, want hello", out.String())
	}
	if errBuf.String() != "oops" {
		t.Errorf("stderr forwarded = %q, want oops", errBuf.String())
	}
	snap := store.Snapshot()
	if snap.Availability.Effective != endpoint.StateGone {
		t.Errorf("effective = %q, want gone", snap.Availability.Effective)
	}
	if snap.Runtime.ExitCode == nil || *snap.Runtime.ExitCode != 7 {
		t.Errorf("runtime exit code = %v, want 7", snap.Runtime.ExitCode)
	}
	if snap.Runtime.Signal != nil {
		t.Errorf("normal exit must not set signal, got %v", *snap.Runtime.Signal)
	}
	if snap.Availability.Since == "" {
		t.Errorf("gone since is empty")
	}
}

func TestRunStalledAfterSustainedSilenceWhileAlive(t *testing.T) {
	store := endpoint.NewStore(endpoint.Config{
		AgentID:    "agent-hang",
		StaleAfter: 5 * time.Second,
		HangAfter:  200 * time.Millisecond,
	})
	var out safeBuffer
	var errBuf bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type outcome struct {
		res *Result
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		res, err := Run(ctx, Config{
			Store:                store,
			Command:              []string{"sh", "-c", "printf started; sleep 30"},
			Stdout:               &out,
			Stderr:               &errBuf,
			IdleAfter:            50 * time.Millisecond,
			HeartbeatInterval:    20 * time.Millisecond,
			ProcessCheckInterval: 20 * time.Millisecond,
			KillAfter:            500 * time.Millisecond,
			PipeDrainTimeout:     100 * time.Millisecond,
		})
		done <- outcome{res: res, err: err}
	}()

	deadline := time.Now().Add(3 * time.Second)
	sawActivity := false
	sawStalled := false
	for time.Now().Before(deadline) {
		if strings.Contains(out.String(), "started") {
			sawActivity = true
		}
		snap := store.Snapshot()
		if snap.Availability.Effective == endpoint.StateAvailable || snap.Availability.Effective == endpoint.StateBusy {
			if sawActivity {
				// Activity was seen; this is fine before the hang threshold.
			}
		}
		if snap.Availability.Effective == endpoint.StateStalled && snap.Availability.HangSuspected {
			if snap.Availability.Process != endpoint.ProcessRunning {
				t.Fatalf("stalled state process = %q, want running", snap.Availability.Process)
			}
			sawStalled = true
			break
		}
		if sawActivity && snap.Availability.Effective == endpoint.StateUnknown {
			t.Fatalf("unexpected unknown state after activity while child alive: %+v", snap.Availability)
		}
		if snap.Availability.Effective == endpoint.StateGone {
			t.Fatalf("unexpected gone state while child alive: %+v", snap.Availability)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !sawActivity {
		t.Fatalf("child output activity was not observed")
	}
	if !sawStalled {
		t.Fatalf("silence longer than hang_after did not report stalled; last=%+v", store.Snapshot().Availability)
	}
	cancel()
	select {
	case o := <-done:
		if o.err != nil {
			t.Fatalf("Run after cancel: %v", o.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not clean up child after cancellation")
	}
}

func TestRunDoesNotWaitForDescendantHoldingOutputDescriptors(t *testing.T) {
	store := endpoint.NewStore(endpoint.Config{AgentID: "agent-descendant"})
	var out safeBuffer
	var errBuf bytes.Buffer
	pidFile := t.TempDir() + "/descendant.pid"
	start := time.Now()
	res, err := Run(context.Background(), Config{
		Store:                store,
		Command:              []string{"sh", "-c", `printf hello; sleep 3 & echo "$!" > "$1"; exit 0`, "sh", pidFile},
		Stdout:               &out,
		Stderr:               &errBuf,
		IdleAfter:            time.Second,
		HeartbeatInterval:    20 * time.Millisecond,
		ProcessCheckInterval: 20 * time.Millisecond,
		PipeDrainTimeout:     50 * time.Millisecond,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 0 || res.Signaled {
		t.Errorf("result = %+v, want exit 0", res)
	}
	if elapsed > time.Second {
		t.Errorf("Run waited %v on a descendant holding stdout/stderr; want bounded pipe drain", elapsed)
	}
	if !strings.Contains(out.String(), "hello") {
		t.Errorf("direct child output not forwarded: %q", out.String())
	}
	if snap := store.Snapshot(); snap.Availability.Effective != endpoint.StateGone {
		t.Errorf("effective = %q, want gone at confirmed child death", snap.Availability.Effective)
	}
	if data, err := os.ReadFile(pidFile); err == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && pid > 0 {
			if p, err := os.FindProcess(pid); err == nil {
				_ = p.Kill()
			}
		}
	}
}
