package endpoint

import (
	"sync"
	"testing"
	"time"
)

func TestM7RetentionExpiryAndReattachAreMutuallyExclusive(t *testing.T) {
	fixed := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	for iter := 0; iter < 500; iter++ {
		store := NewStore(Config{
			AgentID: "agent-m7-race", AdapterTracking: true, Retention: time.Second,
			Now: func() time.Time { return fixed },
		})
		store.SetProcess(111, "old-start", fixed)
		store.MarkGone(fixed, nil, nil)
		start := make(chan struct{})
		var expired bool
		var result ReattachResult
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, expired = store.ExpireRetention(fixed.Add(2 * time.Second))
		}()
		go func() {
			defer wg.Done()
			<-start
			result = store.TryResetForReattach(111, "old-start", 222, "new-start", fixed.Add(500*time.Millisecond), fixed.Add(500*time.Millisecond))
		}()
		close(start)
		wg.Wait()
		accepted := result == ReattachAccepted
		if accepted && expired {
			t.Fatalf("iteration %d: both re-attach accepted and expiry retired the endpoint", iter)
		}
		if !accepted && result != ReattachRetentionExpired {
			t.Fatalf("iteration %d: unexpected reattach result %v", iter, result)
		}
		if accepted {
			if gone, _ := store.IsGone(); gone {
				t.Fatalf("iteration %d: accepted reattach left gone state", iter)
			}
			if pid, startToken := store.ProcessIdentity(); pid != 222 || startToken != "new-start" {
				t.Fatalf("iteration %d: accepted identity = %d/%q", iter, pid, startToken)
			}
			if store.RetentionExpired() {
				t.Fatalf("iteration %d: accepted reattach marked expired", iter)
			}
		} else {
			if gone, _ := store.IsGone(); !gone {
				t.Fatalf("iteration %d: expired endpoint lost gone state", iter)
			}
			if pid, startToken := store.ProcessIdentity(); pid != 111 || startToken != "old-start" {
				t.Fatalf("iteration %d: expired endpoint identity changed to %d/%q", iter, pid, startToken)
			}
			if !store.RetentionExpired() {
				t.Fatalf("iteration %d: expired endpoint not marked retired", iter)
			}
		}
	}
}

func TestM7ExpiryTickAfterReattachDoesNotRetireNewIncarnation(t *testing.T) {
	fixed := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	store := NewStore(Config{
		AgentID: "agent-m7-retire-after-reattach", AdapterTracking: true, Retention: time.Second,
		Now: func() time.Time { return fixed },
	})
	store.SetProcess(111, "old-start", fixed)
	store.MarkGone(fixed, nil, nil)
	result := store.TryResetForReattach(111, "old-start", 222, "new-start", fixed.Add(500*time.Millisecond), fixed.Add(500*time.Millisecond))
	if result != ReattachAccepted {
		t.Fatalf("reattach result = %v, want accepted", result)
	}
	// A lagging timer tick observes a time past the old deadline, but the
	// endpoint is no longer gone and must not be retired.
	if _, expired := store.ExpireRetention(fixed.Add(2 * time.Second)); expired {
		t.Fatal("expiry tick retired an already re-attached endpoint")
	}
	if store.RetentionExpired() {
		t.Fatal("re-attached endpoint reports retention expired")
	}
	if gone, _ := store.IsGone(); gone {
		t.Fatal("re-attached endpoint is gone")
	}
}

func TestM7ResetForReattachUsesStoreClockNotFutureAt(t *testing.T) {
	fixed := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	clock := fixed
	store := NewStore(Config{
		AgentID: "agent-m7-reset-clock", AdapterTracking: true, Retention: time.Second,
		Now: func() time.Time { return clock },
	})
	store.SetProcess(111, "old-start", fixed)
	store.MarkGone(fixed, nil, nil)
	// The store clock is still well before the deadline, while the new
	// process start timestamp is far in the future. The future at must not
	// expire retention early.
	clock = fixed.Add(100 * time.Millisecond)
	store.ResetForReattach(222, "new-start", fixed.Add(time.Hour))
	if gone, _ := store.IsGone(); gone {
		t.Fatal("future at expired retention early and left endpoint gone")
	}
	if pid, start := store.ProcessIdentity(); pid != 222 || start != "new-start" {
		t.Fatalf("identity after reattach = %d/%q, want 222/new-start", pid, start)
	}
	if store.RetentionExpired() {
		t.Fatal("reattached endpoint reports retention expired")
	}

	// At the real deadline the store clock still refuses re-attach even when
	// at is earlier or later.
	store2 := NewStore(Config{
		AgentID: "agent-m7-reset-deadline", AdapterTracking: true, Retention: time.Second,
		Now: func() time.Time { return clock },
	})
	clock = fixed
	store2.SetProcess(111, "old-start", fixed)
	store2.MarkGone(fixed, nil, nil)
	clock = fixed.Add(time.Second)
	store2.ResetForReattach(222, "new-start", fixed.Add(time.Millisecond))
	if gone, _ := store2.IsGone(); !gone {
		t.Fatal("reattach at retention deadline left endpoint not gone")
	}
	if pid, start := store2.ProcessIdentity(); pid != 111 || start != "old-start" {
		t.Fatalf("expired reattach changed identity to %d/%q", pid, start)
	}
	if !store2.RetentionExpired() {
		t.Fatal("expired reattach did not mark retention retired")
	}
}
