package hermes

import (
	"sync"
	"time"
)

// activityTracker records child output and CPU activity timestamps for the
// generic-wrapper fallback heuristic used when no shim is connected.
type activityTracker struct {
	mu         sync.Mutex
	lastOutput time.Time
	lastCPU    time.Time
}

func newActivityTracker(start time.Time) *activityTracker {
	return &activityTracker{lastOutput: start, lastCPU: start}
}

func (a *activityTracker) reset(at time.Time) {
	a.mu.Lock()
	a.lastOutput = at
	a.lastCPU = at
	a.mu.Unlock()
}

func (a *activityTracker) recordOutput(n int, at time.Time) {
	if n <= 0 {
		return
	}
	a.mu.Lock()
	if at.After(a.lastOutput) {
		a.lastOutput = at
	}
	a.mu.Unlock()
}

func (a *activityTracker) recordCPU(at time.Time) {
	a.mu.Lock()
	if at.After(a.lastCPU) {
		a.lastCPU = at
	}
	a.mu.Unlock()
}

func (a *activityTracker) snapshot() (time.Time, time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lastOutput, a.lastCPU
}
