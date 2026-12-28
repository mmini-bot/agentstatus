package notifier

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRegistrationDelayedPastGraceExpiryLeavesZeroAccounting(t *testing.T) {
	start := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	ctx := context.Background()
	var (
		revokedMu sync.Mutex
		revoked   bool
		closeOnce sync.Once
	)
	sessionLive := atomic.Bool{}
	sessionLive.Store(true)
	closeEntered := make(chan struct{})
	releaseClose := make(chan struct{})
	h := newHarness(t, start, func(c *Config) {
		c.CloseGrace = 2 * time.Second
		c.Reauthorize = func(b Binding, wall time.Time) AuthDecision {
			revokedMu.Lock()
			closed := revoked
			revokedMu.Unlock()
			if closed {
				return AuthDecision{Level: 0, Reason: "revoked"}
			}
			return AuthDecision{Level: 2, Deadline: start.Add(time.Hour)}
		}
		c.OnCloseSession = func(sessionID string) {
			// The service removes the session record before returning here.
			sessionLive.Store(false)
			closeOnce.Do(func() { close(closeEntered) })
			<-releaseClose
		}
	})
	defer h.close()
	h.subscribe("s1", "p1", 2)
	revokedMu.Lock()
	revoked = true
	revokedMu.Unlock()
	if err := h.n.PolicyChanged(ctx); err != nil {
		t.Fatal(err)
	}
	h.sync()
	// Let the grace timer fire. handleCloseSession removes n.closing and then
	// blocks in OnCloseSession while the service is still removing the session.
	h.clock.Advance(2 * time.Second)
	select {
	case <-closeEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("grace expiry did not reach session close")
	}
	errCh := make(chan error, 1)
	go func() {
		_, err := h.n.SubscribeIfLive(ctx, "s1", Binding{Principal: "p1"}, 2, start.Add(time.Hour), func() bool {
			return sessionLive.Load()
		})
		errCh <- err
	}()
	// The registration event is already queued behind the blocked grace close.
	time.Sleep(20 * time.Millisecond)
	close(releaseClose)
	select {
	case err := <-errCh:
		if err != ErrSessionClosing {
			t.Fatalf("delayed registration err = %v, want ErrSessionClosing", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("delayed registration did not complete")
	}
	h.sync()
	if got := len(h.n.subsBySession); got != 0 {
		t.Fatalf("subscriptions by session = %d, want 0", got)
	}
	if got := len(h.n.subsByID); got != 0 {
		t.Fatalf("subscriptions by id = %d, want 0", got)
	}
	if got := len(h.n.principalCount); got != 0 {
		t.Fatalf("principal accounting = %v, want empty", h.n.principalCount)
	}
	if got := len(h.n.closing); got != 0 {
		t.Fatalf("closing sessions = %d, want 0", got)
	}
	for _, entry := range h.n.timers {
		if entry.kind != timerSweep {
			t.Fatalf("unexpected retained timer after rejected registration: %+v", entry)
		}
	}
	// A new live session for the same principal can still subscribe.
	sessionLive.Store(true)
	if _, err := h.n.SubscribeIfLive(ctx, "s2", Binding{Principal: "p1"}, 2, time.Time{}, func() bool {
		return sessionLive.Load()
	}); err != nil {
		t.Fatalf("fresh subscribe failed: %v", err)
	}
}
