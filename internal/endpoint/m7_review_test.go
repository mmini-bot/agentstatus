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
