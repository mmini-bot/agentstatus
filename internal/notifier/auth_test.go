package notifier

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAuthDeadlineClosesWithMarkerLogAndGrace(t *testing.T) {
	start := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	deadline := start.Add(10 * time.Second)
	h := newHarness(t, start, func(c *Config) {
		c.Reauthorize = func(b Binding, wall time.Time) AuthDecision {
			if !wall.Before(deadline) {
				return AuthDecision{Level: 0, Reason: "credential_expired"}
			}
			return AuthDecision{Level: 2, Deadline: deadline, Reason: "test"}
		}
	})
	defer h.close()
	ctx := context.Background()
	h.subscribe("s1", "p1", 2)
	h.clock.Advance(time.Second)
	h.setKey(2, 1)
	_ = h.n.SnapshotChanged(ctx)
	h.sync()
	if got := len(h.snapshot()); got != 1 {
		t.Fatalf("leading deliveries = %d, want 1", got)
	}
	// At deadline - 1s no closure.
	h.clock.Advance(8 * time.Second)
	h.sync()
	if len(h.snapshot()) != 1 || len(h.closed) != 0 {
		t.Fatalf("closure before deadline: deliveries=%d closed=%v", len(h.snapshot()), h.closed)
	}
	// At the exact deadline the timer re-authorizes and closes.
	h.clock.Advance(time.Second)
	h.sync()
	recs := h.snapshot()
	if len(recs) != 2 {
		t.Fatalf("after deadline deliveries = %d, want 2 (leading + closing)", len(recs))
	}
	closing := recs[1]
	if !closing.Closed || !closing.At.Equal(deadline) {
		t.Fatalf("closing delivery = %+v, want closed at %v", closing, deadline)
	}
	h.mu.Lock()
	closedEvents := append([]ClosedEvent(nil), h.closed...)
	h.mu.Unlock()
	if len(closedEvents) != 1 || closedEvents[0].Reason != "credential_expired" || closedEvents[0].Binding.Principal != "p1" || closedEvents[0].SubscriptionID != 1 {
		t.Fatalf("closed events = %+v", closedEvents)
	}
	// Session close callback fires only after the 2 s grace period.
	h.clock.Advance(time.Second)
	h.sync()
	if len(h.closedAt) != 0 {
		t.Fatalf("session closed during grace: %v", h.closedAt)
	}
	h.clock.Advance(time.Second)
	h.sync()
	if len(h.closedAt) != 1 || h.closedAt[0] != "s1" {
		t.Fatalf("closedAt after grace = %v, want [s1]", h.closedAt)
	}
	// No more notifications after closure even if keys change.
	h.setKey(2, 9)
	_ = h.n.SnapshotChanged(ctx)
	h.clock.Advance(3 * time.Second)
	h.sync()
	if got := len(h.snapshot()); got != 2 {
		t.Fatalf("deliveries after closure = %d, want 2", got)
	}
}

func TestPolicyChangeLevelDropFiltersLaterChanges(t *testing.T) {
	start := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	level := 3
	var authDeadline time.Time
	h := newHarness(t, start, func(c *Config) {
		c.Reauthorize = func(b Binding, wall time.Time) AuthDecision {
			mu.Lock()
			defer mu.Unlock()
			return AuthDecision{Level: level, Deadline: authDeadline}
		}
	})
	defer h.close()
	ctx := context.Background()
	h.subscribe("s1", "p1", 3)
	h.clock.Advance(100 * time.Millisecond)
	h.setKey(3, 1)
	_ = h.n.SnapshotChanged(ctx)
	h.sync()
	if got := len(h.snapshot()); got != 1 {
		t.Fatalf("leading deliveries = %d, want 1", got)
	}
	// Lower the level inside the spacing window; notification is coalesced
	// to the trailing edge at leading + 1s.
	mu.Lock()
	level = 2
	mu.Unlock()
	h.clock.Advance(200 * time.Millisecond)
	_ = h.n.PolicyChanged(ctx)
	h.sync()
	if got := len(h.snapshot()); got != 1 {
		t.Fatalf("level drop notifies inside spacing window: %d deliveries", got)
	}
	h.clock.Advance(800 * time.Millisecond) // leading + 1s
	h.sync()
	recs := h.snapshot()
	if len(recs) != 2 {
		t.Fatalf("after trailing deliveries = %d, want 2", len(recs))
	}
	if !recs[1].At.Equal(start.Add(1100 * time.Millisecond)) {
		t.Fatalf("trailing at %v, want %v", recs[1].At, start.Add(1100*time.Millisecond))
	}
	// Later level-3-only changes are not visible at level 2.
	h.clock.Advance(time.Second)
	h.setKey(3, 2)
	_ = h.n.SnapshotChanged(ctx)
	h.sync()
	if got := len(h.snapshot()); got != 2 {
		t.Fatalf("level-3-only change notified level-2 subscriber: %d deliveries", got)
	}
	// But a level-2 visible change still is.
	h.setKey(2, 5)
	_ = h.n.SnapshotChanged(ctx)
	h.sync()
	if got := len(h.snapshot()); got != 3 {
		t.Fatalf("level-2 change deliveries = %d, want 3", got)
	}
}

func TestWallClockJumpForwardClosedBySweepWithin15s(t *testing.T) {
	start := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	deadline := start.Add(100 * time.Second)
	var mu sync.Mutex
	expired := false
	h := newHarness(t, start, func(c *Config) {
		c.SweepInterval = 15 * time.Second
		c.Reauthorize = func(b Binding, wall time.Time) AuthDecision {
			mu.Lock()
			defer mu.Unlock()
			if expired || !wall.Before(deadline) {
				return AuthDecision{Level: 0, Reason: "credential_expired"}
			}
			return AuthDecision{Level: 2, Deadline: deadline}
		}
	})
	defer h.close()
	ctx := context.Background()
	h.subscribe("s1", "p1", 2)
	// Jump the wall clock past the deadline without moving monotonic time.
	h.clock.JumpWall(200 * time.Second)
	h.clock.Advance(14 * time.Second)
	h.sync()
	if len(h.closed) != 0 {
		t.Fatalf("closed before sweep: %v", h.closed)
	}
	h.clock.Advance(time.Second) // sweep at 15s
	h.sync()
	if len(h.closed) != 1 || len(h.closed[0].Reason) == 0 {
		t.Fatalf("closed after sweep = %+v, want one closure", h.closed)
	}
	// Closing notification was best-effort delivered.
	recs := h.snapshot()
	if len(recs) == 0 || !recs[len(recs)-1].Closed {
		t.Fatalf("missing closing notification after sweep: %+v", recs)
	}
	_ = ctx
}

func TestStaticNoDeadlineSurvives24HoursAndClosesOnDeletion(t *testing.T) {
	start := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	present := true
	h := newHarness(t, start, func(c *Config) {
		c.Reauthorize = func(b Binding, wall time.Time) AuthDecision {
			mu.Lock()
			defer mu.Unlock()
			if !present {
				return AuthDecision{Level: 0, Reason: "token entry revoked or unknown"}
			}
			return AuthDecision{Level: 2, Deadline: time.Time{}}
		}
	})
	defer h.close()
	ctx := context.Background()
	h.subscribe("s1", "p1", 2)
	for i := 0; i < 24; i++ {
		h.clock.Advance(time.Hour)
	}
	h.sync()
	if len(h.closed) != 0 || len(h.snapshot()) != 0 {
		t.Fatalf("no-deadline subscription closed without change: closed=%v deliveries=%v", h.closed, h.snapshot())
	}
	mu.Lock()
	present = false
	mu.Unlock()
	_ = h.n.PolicyChanged(ctx)
	h.sync()
	if len(h.closed) != 1 {
		t.Fatalf("closed after deletion = %+v, want 1", h.closed)
	}
}

func TestReauthorizationErrorClosesFailClosed(t *testing.T) {
	start := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	h := newHarness(t, start, func(c *Config) {
		c.Reauthorize = func(b Binding, wall time.Time) AuthDecision {
			return AuthDecision{Err: errors.New("injected backend failure")}
		}
	})
	defer h.close()
	ctx := context.Background()
	h.subscribe("s1", "p1", 2)
	_ = h.n.PolicyChanged(ctx)
	h.sync()
	if len(h.closed) != 1 {
		t.Fatalf("closed events = %+v, want 1", h.closed)
	}
	if !strings.Contains(h.closed[0].Reason, "injected backend failure") {
		t.Fatalf("closed reason = %q", h.closed[0].Reason)
	}
	recs := h.snapshot()
	if len(recs) != 1 || !recs[0].Closed {
		t.Fatalf("closing delivery = %+v", recs)
	}
	h.clock.Advance(2 * time.Second)
	h.sync()
	if len(h.closedAt) != 1 {
		t.Fatalf("close session callbacks = %v", h.closedAt)
	}
}

func TestSessionClosedDropsWithoutClosingNotification(t *testing.T) {
	start := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	h := newHarness(t, start, nil)
	defer h.close()
	ctx := context.Background()
	h.subscribe("s1", "p1", 2)
	if err := h.n.SessionClosed(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	h.setKey(2, 1)
	_ = h.n.SnapshotChanged(ctx)
	h.clock.Advance(3 * time.Second)
	h.sync()
	if len(h.snapshot()) != 0 || len(h.closed) != 0 || len(h.closedAt) != 0 {
		t.Fatalf("session close produced output: deliveries=%v closed=%v closeAt=%v", h.snapshot(), h.closed, h.closedAt)
	}
}
