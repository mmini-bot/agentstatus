package hermes

import (
	"time"
)

// attachResetEvents clears per-identity event state when an attach observer
// changes bound harness identity or observes an exit. It does not touch the
// parent-mode child fields.
func (s *Sidecar) attachResetEvents(now time.Time, shimConnected bool) {
	s.mu.Lock()
	s.sessions = make(map[string]*sessionState)
	s.nextTurnSeq = 0
	s.model = ""
	s.harnessVersion = ""
	s.mode = ""
	s.pendingEvent = nil
	s.pendingScheduled = false
	s.pendingGen++
	s.shimConnected = shimConnected
	if shimConnected {
		s.shimEverConnected = true
		s.shimLostIdle = false
		s.lastShimDisconnected = time.Time{}
	}
	s.mu.Unlock()
	if s.activity != nil {
		s.activity.reset(now)
	}
}

// attachNoteShimConnected mirrors the parent-mode shim connection bookkeeping
// without disturbing the active shim connection generation.
func (s *Sidecar) attachNoteShimConnected() {
	s.mu.Lock()
	s.stats.ShimConnections++
	s.shimConnected = true
	s.shimEverConnected = true
	s.shimLostIdle = false
	s.lastShimDisconnected = time.Time{}
	s.mu.Unlock()
	s.notify()
}

func (s *Sidecar) attachNoteShimDisconnected() {
	s.mu.Lock()
	if !s.shimConnected {
		s.mu.Unlock()
		return
	}
	s.shimConnected = false
	s.lastShimDisconnected = time.Now()
	s.mu.Unlock()
	s.log.Warn("shim disconnected; continuing liveness-only observation")
	s.notify()
}
