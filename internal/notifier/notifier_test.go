package notifier

import (
	"context"
	"math/rand"
	"sync"
	"testing"
	"time"
)

type deliveryRecord struct {
	SessionID      string
	SubscriptionID uint64
	Closed         bool
	Reason         string
	At             time.Time
}

type harness struct {
	t        testing.TB
	clock    *FakeClock
	n        *Notifier
	mu       sync.Mutex
	keys     [5][32]byte
	records  []deliveryRecord
	closed   []ClosedEvent
	closedAt []string
}

func keyFor(level int, v byte) [32]byte {
	var k [32]byte
	k[0] = byte(level)
	k[1] = v
	return k
}

func newHarness(t testing.TB, start time.Time, configure func(*Config)) *harness {
	t.Helper()
	clock := NewFakeClock(start)
	h := &harness{t: t, clock: clock}
	h.n = New(Config{
		Clock: clock,
		Keys: func(level int) [32]byte {
			h.mu.Lock()
			defer h.mu.Unlock()
			return h.keys[level]
		},
		Send: func(d Delivery) {
			h.mu.Lock()
			h.records = append(h.records, deliveryRecord{
				SessionID: d.SessionID, SubscriptionID: d.SubscriptionID,
				Closed: d.Closed, Reason: d.Reason, At: clock.Now(),
			})
			h.mu.Unlock()
		},
		OnClosed: func(e ClosedEvent) {
			h.mu.Lock()
			h.closed = append(h.closed, e)
			h.mu.Unlock()
		},
		OnCloseSession: func(sessionID string) {
			h.mu.Lock()
			h.closedAt = append(h.closedAt, sessionID)
			h.mu.Unlock()
		},
	})
	if configure != nil {
		// Rebuild with test-specific config while preserving hooks.
		base := h.n.cfg
		h.n.Close()
		cfg := base
		configure(&cfg)
		// Keep the original clock/keys/send hooks unless overridden.
		if cfg.Clock == nil {
			cfg.Clock = clock
		}
		if cfg.Keys == nil {
			cfg.Keys = base.Keys
		}
		if cfg.Send == nil {
			cfg.Send = base.Send
		}
		if cfg.OnClosed == nil {
			cfg.OnClosed = base.OnClosed
		}
		if cfg.OnCloseSession == nil {
			cfg.OnCloseSession = base.OnCloseSession
		}
		h.n = New(cfg)
	}
	return h
}

func (h *harness) close() { h.n.Close() }

func (h *harness) setKey(level int, v byte) {
	h.mu.Lock()
	h.keys[level] = keyFor(level, v)
	h.mu.Unlock()
}

func (h *harness) snapshot() []deliveryRecord {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]deliveryRecord(nil), h.records...)
}

func (h *harness) closedCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.closed)
}

func (h *harness) sync() {
	h.t.Helper()
	if err := h.n.Sync(context.Background()); err != nil {
		h.t.Fatalf("Sync: %v", err)
	}
}

func (h *harness) subscribe(session string, principal string, level int) uint64 {
	h.t.Helper()
	id, err := h.n.Subscribe(context.Background(), session, Binding{Principal: principal}, level, time.Time{})
	if err != nil {
		h.t.Fatalf("Subscribe: %v", err)
	}
	return id
}

func TestF1BurstOf50Coalesces(t *testing.T) {
	start := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	h := newHarness(t, start, nil)
	defer h.close()
	h.subscribe("s1", "p1", 2)
	if len(h.snapshot()) != 0 {
		t.Fatal("notification sent at subscribe time")
	}
	for i := 0; i < 50; i++ {
		h.clock.Advance(6 * time.Millisecond)
		h.setKey(2, byte(i+1))
		if err := h.n.SnapshotChanged(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	h.sync()
	recs := h.snapshot()
	if len(recs) != 1 {
		t.Fatalf("after burst got %d deliveries, want 1 leading", len(recs))
	}
	leadingAt := start.Add(6 * time.Millisecond)
	if !recs[0].At.Equal(leadingAt) {
		t.Fatalf("leading send at %v, want %v", recs[0].At, leadingAt)
	}
	// Advance to exactly leading + 1s; one trailing send occurs.
	h.clock.Advance(leadingAt.Add(time.Second).Sub(h.clock.Now()))
	h.sync()
	recs = h.snapshot()
	if len(recs) != 2 {
		t.Fatalf("after trailing got %d deliveries, want 2", len(recs))
	}
	if !recs[1].At.Equal(leadingAt.Add(time.Second)) {
		t.Fatalf("trailing send at %v, want %v", recs[1].At, leadingAt.Add(time.Second))
	}
	if d := recs[1].At.Sub(recs[0].At); d < time.Second {
		t.Fatalf("spacing %v < 1s", d)
	}
}

func TestF3BurstReturningToLastNotifiedSendsNothing(t *testing.T) {
	start := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	h := newHarness(t, start, nil)
	defer h.close()
	h.subscribe("s1", "p1", 2)
	h.clock.Advance(100 * time.Millisecond)
	h.setKey(2, 1)
	_ = h.n.SnapshotChanged(context.Background())
	h.sync()
	if got := len(h.snapshot()); got != 1 {
		t.Fatalf("leading deliveries = %d, want 1", got)
	}
	h.clock.Advance(200 * time.Millisecond)
	h.setKey(2, 2)
	_ = h.n.SnapshotChanged(context.Background())
	syncDone := h.n.Sync(context.Background())
	_ = syncDone
	h.clock.Advance(200 * time.Millisecond)
	h.setKey(2, 1)
	_ = h.n.SnapshotChanged(context.Background())
	h.sync()
	h.clock.Advance(800 * time.Millisecond) // now leading+1.1s, past trailing
	h.sync()
	if got := len(h.snapshot()); got != 1 {
		t.Fatalf("return-to-last-notified produced trailing notification: %d deliveries", got)
	}
	// A later change after the window sends on the leading edge again.
	h.setKey(2, 3)
	_ = h.n.SnapshotChanged(context.Background())
	h.sync()
	recs := h.snapshot()
	if len(recs) != 2 {
		t.Fatalf("later change deliveries = %d, want 2", len(recs))
	}
	if d := recs[1].At.Sub(recs[0].At); d < time.Second {
		t.Fatalf("spacing after cancelling trailing = %v, want >=1s", d)
	}
}

func TestF2BoundaryBothEventOrderings(t *testing.T) {
	start := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	for _, order := range []string{"timer-first", "change-first"} {
		t.Run(order, func(t *testing.T) {
			h := newHarness(t, start, nil)
			defer h.close()
			h.subscribe("s1", "p1", 2)
			h.clock.Advance(100 * time.Millisecond)
			h.setKey(2, 1)
			_ = h.n.SnapshotChanged(context.Background())
			h.sync()
			// Inside the window a second state sets a pending trailing edge
			// due at leading + 1s.
			h.clock.Advance(500 * time.Millisecond)
			h.setKey(2, 2)
			_ = h.n.SnapshotChanged(context.Background())
			h.sync()
			boundary := start.Add(1100 * time.Millisecond)
			if order == "timer-first" {
				h.clock.Advance(500 * time.Millisecond)
				h.sync()
				// The change event at the same instant sees currentKey == lastKey.
				_ = h.n.SnapshotChanged(context.Background())
				h.sync()
			} else {
				// Move monotonic time to the boundary without firing the due
				// timer, process the change event, then fire the timer.
				h.clock.SetNow(boundary)
				_ = h.n.SnapshotChanged(context.Background())
				h.sync()
				h.clock.FireDue()
				h.sync()
			}
			recs := h.snapshot()
			if len(recs) != 2 {
				t.Fatalf("%s: deliveries = %d, want 2 (leading + one at boundary)", order, len(recs))
			}
			atBoundary := 0
			for _, r := range recs {
				if r.At.Equal(boundary) {
					atBoundary++
				}
			}
			if atBoundary != 1 {
				t.Fatalf("%s: deliveries at boundary = %d, want 1", order, atBoundary)
			}
			if !recs[1].At.Equal(boundary) {
				t.Fatalf("%s: second delivery at %v, want %v", order, recs[1].At, boundary)
			}
		})
	}
}

func TestNoSendAtSubscribeAndIdempotentSubscribeKeepsState(t *testing.T) {
	start := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	h := newHarness(t, start, nil)
	defer h.close()
	id1 := h.subscribe("s1", "p1", 2)
	if len(h.snapshot()) != 0 {
		t.Fatal("delivery at subscribe time")
	}
	h.clock.Advance(100 * time.Millisecond)
	h.setKey(2, 1)
	_ = h.n.SnapshotChanged(context.Background())
	h.sync()
	// Change inside window creates pending trailing at t0+1.1s.
	h.clock.Advance(400 * time.Millisecond)
	h.setKey(2, 2)
	_ = h.n.SnapshotChanged(context.Background())
	// Second subscribe must keep the existing subscription and its pending
	// trailing timer, not rebase lastKey to the new state.
	id2, err := h.n.Subscribe(context.Background(), "s1", Binding{Principal: "p1"}, 2, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if id1 != id2 {
		t.Fatalf("idempotent subscribe returned id %d, want %d", id2, id1)
	}
	h.clock.Advance(600 * time.Millisecond) // reaches leading+1s exactly
	h.sync()
	recs := h.snapshot()
	if len(recs) != 2 {
		t.Fatalf("deliveries after idempotent subscribe = %d, want 2", len(recs))
	}
	if want := start.Add(1100 * time.Millisecond); !recs[1].At.Equal(want) {
		t.Fatalf("trailing time = %v, want %v", recs[1].At, want)
	}
}

func TestLimitsPerPrincipalAndEndpoint(t *testing.T) {
	start := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	h := newHarness(t, start, func(c *Config) {
		c.MaxSubscriptionsPerPrincipal = 1
		c.MaxSubscriptionsPerEndpoint = 2
	})
	defer h.close()
	h.subscribe("s1", "p1", 2)
	// Same session is idempotent and does not hit the principal limit.
	if _, err := h.n.Subscribe(context.Background(), "s1", Binding{Principal: "p1"}, 2, time.Time{}); err != nil {
		t.Fatalf("idempotent subscribe hit limit: %v", err)
	}
	if _, err := h.n.Subscribe(context.Background(), "s2", Binding{Principal: "p1"}, 2, time.Time{}); err != ErrSubscriptionLimit {
		t.Fatalf("second session for principal err = %v, want ErrSubscriptionLimit", err)
	}
	h.subscribe("s3", "p2", 2)
	if _, err := h.n.Subscribe(context.Background(), "s4", Binding{Principal: "p3"}, 2, time.Time{}); err != ErrSubscriptionLimit {
		t.Fatalf("endpoint cap err = %v, want ErrSubscriptionLimit", err)
	}
	// Existing subscriptions are unaffected; removing one frees a slot.
	if err := h.n.Unsubscribe(context.Background(), "s3"); err != nil {
		t.Fatal(err)
	}
	h.subscribe("s4", "p3", 2)
}

func TestUnsubscribeIdempotentAndDropsState(t *testing.T) {
	start := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	h := newHarness(t, start, nil)
	defer h.close()
	if err := h.n.Unsubscribe(context.Background(), "missing"); err != nil {
		t.Fatalf("unsubscribe missing: %v", err)
	}
	h.subscribe("s1", "p1", 2)
	if err := h.n.Unsubscribe(context.Background(), "s1"); err != nil {
		t.Fatal(err)
	}
	if err := h.n.Unsubscribe(context.Background(), "s1"); err != nil {
		t.Fatalf("second unsubscribe: %v", err)
	}
	h.setKey(2, 9)
	_ = h.n.SnapshotChanged(context.Background())
	h.clock.Advance(2 * time.Second)
	h.sync()
	if len(h.snapshot()) != 0 {
		t.Fatal("delivery after unsubscribe")
	}
}

func TestF25UnsubscribeRace(t *testing.T) {
	start := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	ctx := context.Background()
	for i := 0; i < 1000; i++ {
		h := newHarness(t, start, nil)
		h.subscribe("s1", "p1", 2)
		stop := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			for j := 0; ; j++ {
				select {
				case <-stop:
					return
				default:
				}
				h.mu.Lock()
				h.keys[2] = keyFor(2, byte(j+1))
				h.mu.Unlock()
				_ = h.n.SnapshotChanged(ctx)
				h.clock.Advance(time.Millisecond)
			}
		}()
		// Let the sender goroutine enqueue at least one event.
		_ = h.n.Sync(ctx)
		if err := h.n.Unsubscribe(ctx, "s1"); err != nil {
			t.Fatalf("iteration %d Unsubscribe: %v", i, err)
		}
		afterUnsubscribe := len(h.snapshot())
		close(stop)
		<-done
		_ = h.n.Sync(ctx)
		h.clock.Advance(3 * time.Second)
		_ = h.n.Sync(ctx)
		if got := len(h.snapshot()); got != afterUnsubscribe {
			t.Fatalf("iteration %d: %d deliveries after unsubscribe returned (had %d)", i, got, afterUnsubscribe)
		}
		h.close()
	}
}

func TestSpacingInvariantRandomisedSchedules(t *testing.T) {
	r := rand.New(rand.NewSource(424242))
	start := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	ctx := context.Background()
	for run := 0; run < 10000; run++ {
		h := newHarness(t, start, nil)
		level := 1 + r.Intn(4)
		h.subscribe("s1", "p1", level)
		keyVal := byte(0)
		for step := 0; step < 12; step++ {
			switch r.Intn(5) {
			case 0:
				h.clock.Advance(time.Duration(r.Intn(400)) * time.Millisecond)
			case 1, 2:
				h.clock.Advance(time.Duration(r.Intn(1200)) * time.Millisecond)
				keyVal++
				h.setKey(level, keyVal)
				if err := h.n.SnapshotChanged(ctx); err != nil {
					t.Fatal(err)
				}
			case 3:
				if err := h.n.PolicyChanged(ctx); err != nil {
					t.Fatal(err)
				}
			case 4:
				h.clock.Advance(time.Second)
			}
		}
		_ = h.n.Sync(ctx)
		recs := h.snapshot()
		for i := 1; i < len(recs); i++ {
			if d := recs[i].At.Sub(recs[i-1].At); d < time.Second {
				t.Fatalf("run %d: delivery spacing %v between %v and %v; records=%+v", run, d, recs[i-1].At, recs[i].At, recs)
			}
		}
		h.close()
	}
}

func TestTimerHeapEqualDeadlines(t *testing.T) {
	base := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	h := timerHeap{}
	heapPush := func(entry timerEntry) { heapPushTest(&h, entry) }
	heapPush(timerEntry{kind: timerTrailing, deadline: base.Add(time.Second), seq: 3, subID: 3})
	heapPush(timerEntry{kind: timerTrailing, deadline: base.Add(time.Second), seq: 1, subID: 1})
	heapPush(timerEntry{kind: timerTrailing, deadline: base.Add(time.Second), seq: 2, subID: 2})
	heapPush(timerEntry{kind: timerAuth, deadline: base.Add(500 * time.Millisecond), seq: 4, subID: 4})
	var order []uint64
	for h.Len() > 0 {
		entry := heapPopTest(&h)
		order = append(order, entry.subID)
	}
	want := []uint64{4, 1, 2, 3}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("heap pop order = %v, want %v", order, want)
		}
	}
}

func TestTimerHeapBoundedUnderSubscriptionChurn(t *testing.T) {
	start := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	h := newHarness(t, start, nil)
	defer h.close()
	ctx := context.Background()
	for i := 0; i < 1000; i++ {
		sid := "churn-" + string(rune('a'+i%26)) + "-" + time.Duration(i).String()
		deadline := start.Add(time.Hour)
		if _, err := h.n.Subscribe(ctx, sid, Binding{Backend: "static", Principal: "p1"}, 2, deadline); err != nil {
			t.Fatalf("Subscribe %d: %v", i, err)
		}
		h.clock.Advance(100 * time.Millisecond)
		h.setKey(2, byte(i%250+1))
		if err := h.n.SnapshotChanged(ctx); err != nil {
			t.Fatal(err)
		}
		// Create a pending trailing timer as well as the auth timer.
		h.clock.Advance(time.Millisecond)
		h.setKey(2, byte((i+1)%250+2))
		if err := h.n.SnapshotChanged(ctx); err != nil {
			t.Fatal(err)
		}
		if err := h.n.Unsubscribe(ctx, sid); err != nil {
			t.Fatalf("Unsubscribe %d: %v", i, err)
		}
		h.sync()
		if got := h.n.timers.Len(); got > 2 {
			t.Fatalf("iteration %d: heap has %d timers with no live subscriptions", i, got)
		}
	}
	h.sync()
	if live := len(h.n.subsByID); live != 0 {
		t.Fatalf("live subscriptions = %d, want 0", live)
	}
	if got := h.n.timers.Len(); got > 1 {
		t.Fatalf("final heap has %d timers with 0 live subscriptions, want at most sweep timer", got)
	}
}

func TestResubscribeDuringClosingGraceRejected(t *testing.T) {
	start := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	deadline := start.Add(5 * time.Second)
	h := newHarness(t, start, func(c *Config) {
		c.MaxSubscriptionsPerPrincipal = 1
		c.Reauthorize = func(b Binding, wall time.Time) AuthDecision {
			if !wall.Before(deadline) {
				return AuthDecision{Level: 0, Reason: "credential_expired"}
			}
			return AuthDecision{Level: 2, Deadline: deadline}
		}
	})
	defer h.close()
	ctx := context.Background()
	if _, err := h.n.Subscribe(ctx, "s1", Binding{Principal: "p1"}, 2, deadline); err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(5 * time.Second)
	h.sync()
	if got := h.closedCount(); got != 1 {
		t.Fatalf("closed events = %d, want 1", got)
	}
	if _, err := h.n.Subscribe(ctx, "s1", Binding{Principal: "p1"}, 2, time.Time{}); err != ErrSessionClosing {
		t.Fatalf("resubscribe during grace err = %v, want ErrSessionClosing", err)
	}
	if err := h.n.SessionClosed(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(3 * time.Second)
	h.sync()
	if len(h.n.subsByID) != 0 || len(h.n.principalCount) != 0 {
		t.Fatalf("orphaned accounting after grace: subs=%d principals=%v", len(h.n.subsByID), h.n.principalCount)
	}
	if _, err := h.n.Subscribe(ctx, "s2", Binding{Principal: "p1"}, 2, time.Time{}); err != nil {
		t.Fatalf("subscribe after cleanup: %v", err)
	}
}
