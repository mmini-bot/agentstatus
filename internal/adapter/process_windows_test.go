//go:build windows

package adapter

import (
	"math"
	"os"
	"strconv"
	"testing"
)

func TestWindowsProcessStartTimePIDReuseDetection(t *testing.T) {
	pid := os.Getpid()
	start, err := ProcessStartTime(pid)
	if err != nil {
		t.Fatalf("ProcessStartTime: %v", err)
	}
	if start == "" {
		t.Fatal("empty start time")
	}
	again, err := ProcessStartTime(pid)
	if err != nil {
		t.Fatalf("second ProcessStartTime: %v", err)
	}
	if again != start {
		t.Fatalf("start time changed for pid %d: %q then %q", pid, start, again)
	}
	if !ProcessAlive(pid, start) {
		t.Errorf("current process should match its own start time %q", start)
	}
	if !ProcessMatches(pid, start) {
		t.Errorf("ProcessMatches should accept the recorded start time")
	}
	if ProcessAlive(pid, start+"999") {
		t.Errorf("fabricated start time must not match PID %d", pid)
	}
	if ProcessMatches(pid, start+"999") {
		t.Errorf("ProcessMatches must reject a fabricated start time")
	}
	if ProcessAlive(pid, "") {
		t.Errorf("ProcessAlive must fail closed without a recorded start time")
	}
	if !PIDAlive(pid) {
		t.Errorf("PIDAlive(%d) = false, want true", pid)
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
	if unknown := sampleProcess(0, start); unknown.state != processSampleUnknown {
		t.Fatalf("invalid pid sample = %+v, want unknown", unknown)
	}
	if _, err := ProcessStartTime(0); err == nil {
		t.Error("ProcessStartTime(0) should fail")
	}
	if strconv.IntSize == 64 {
		oversized := int(uint64(math.MaxUint32) + 1)
		if ProcessAlive(oversized, start) {
			t.Errorf("ProcessAlive(%d) = true for oversized pid", oversized)
		}
		if PIDAlive(oversized) {
			t.Errorf("PIDAlive(%d) = true for oversized pid", oversized)
		}
		if _, err := ProcessStartTime(oversized); err == nil {
			t.Errorf("ProcessStartTime(%d) should fail for oversized pid", oversized)
		}
		if sample := sampleProcess(oversized, start); sample.state != processSampleUnknown {
			t.Errorf("sampleProcess(%d) = %+v, want unknown", oversized, sample)
		}
	}
}
