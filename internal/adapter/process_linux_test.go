//go:build linux

package adapter

import (
	"os"
	"testing"
)

func TestProcessStartTimePIDReuseDetection(t *testing.T) {
	pid := os.Getpid()
	start, err := ProcessStartTime(pid)
	if err != nil {
		t.Fatalf("ProcessStartTime: %v", err)
	}
	if start == "" {
		t.Fatal("empty start time")
	}
	if !ProcessAlive(pid, start) {
		t.Errorf("current process should match its own start time")
	}
	if !ProcessMatches(pid, start) {
		t.Errorf("ProcessMatches should accept the recorded start time")
	}
	fabricated := start + "999"
	if ProcessAlive(pid, fabricated) {
		t.Errorf("fabricated start time %q must not match PID %d", fabricated, pid)
	}
	if ProcessMatches(pid, fabricated) {
		t.Errorf("ProcessMatches must reject a fabricated start time")
	}
}

func TestSampleProcessTriState(t *testing.T) {
	pid := os.Getpid()
	start, err := ProcessStartTime(pid)
	if err != nil {
		t.Fatalf("ProcessStartTime: %v", err)
	}
	alive := sampleProcess(pid, start)
	if alive.state != processSampleAlive || alive.start != start {
		t.Fatalf("sample current process = %+v, want alive with start %q", alive, start)
	}
	mismatch := sampleProcess(pid, start+"999")
	if mismatch.state != processSampleGone {
		t.Fatalf("start mismatch = %+v, want gone", mismatch)
	}
	absent := sampleProcess(1<<30, start)
	if absent.state != processSampleGone {
		t.Fatalf("missing pid = %+v, want confirmed gone", absent)
	}
	if ProcessAlive(pid, "") {
		t.Error("ProcessAlive must fail closed without a recorded start time")
	}
}

func TestSampleProcessMissingProcEntryLivePIDIsUnknown(t *testing.T) {
	pid := os.Getpid()
	start, err := ProcessStartTime(pid)
	if err != nil {
		t.Fatalf("ProcessStartTime: %v", err)
	}
	oldRoot := procFSRoot
	procFSRoot = t.TempDir()
	defer func() { procFSRoot = oldRoot }()

	live := sampleProcess(pid, start)
	if live.state != processSampleUnknown {
		t.Fatalf("missing procfs entry for live pid %d = %+v, want unknown", pid, live)
	}
	absent := sampleProcess(1<<30, start)
	if absent.state != processSampleGone {
		t.Fatalf("absent pid with missing procfs entry = %+v, want gone", absent)
	}
}
