package endpoint

import "time"

const (
	// DefaultObserverGrace is how long an externally supervised agent keeps
	// its last published state after the adapter connection drops while the
	// pinned harness still verifies live.
	DefaultObserverGrace = 300 * time.Second
	// ObserverReverifyInterval is how often the endpoint re-verifies the
	// pinned harness identity during observer-down grace.
	ObserverReverifyInterval = 5 * time.Second
)

func cloneBoolPtr(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneInt64PtrExternal(p *int64) *int64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneObserver(in *Observer) *Observer {
	if in == nil {
		return nil
	}
	out := &Observer{
		ID:            in.ID,
		Instance:      in.Instance,
		Generation:    cloneInt64PtrExternal(in.Generation),
		PID:           cloneIntPtr(in.PID),
		ShimConnected: cloneBoolPtr(in.ShimConnected),
		LastControlAt: in.LastControlAt,
	}
	return out
}

// ExternalSupervision reports whether the current binding came from an
// attach-mode hello carrying supervision:"external".
func (s *Store) ExternalSupervision() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.externalSupervision
}

// clearExternalStateLocked drops every attach-mode field. resetRestarts also
// resets the harness restart counter for a parent-mode transition. s.mu must
// be held. It reports whether any state changed.
func (s *Store) clearExternalStateLocked(resetRestarts bool) bool {
	changed := s.externalSupervision || s.observation != "" || s.identitySource != "" ||
		s.observerConnected || s.hasObserverConn || !s.observerLastSeenAt.IsZero() ||
		s.generation != 0 || s.hasGeneration || s.observerState != "" ||
		s.shimConnected != nil || s.shimMissing != nil || s.droppedEvents != nil || s.observerControl != nil ||
		s.observerDown || !s.observerDownAt.IsZero() || !s.observerGraceUntil.IsZero() ||
		!s.observerReverifyAt.IsZero() || s.externalExitSeen || (resetRestarts && s.harnessRestarts != 0)
	s.externalSupervision = false
	s.observation = ""
	s.identitySource = ""
	s.observerConnected = false
	s.hasObserverConn = false
	s.observerLastSeenAt = time.Time{}
	s.generation = 0
	s.hasGeneration = false
	s.observerState = ""
	s.shimConnected = nil
	s.shimMissing = nil
	s.droppedEvents = nil
	s.observerControl = nil
	s.observerDown = false
	s.observerDownAt = time.Time{}
	s.observerGraceUntil = time.Time{}
	s.observerReverifyAt = time.Time{}
	s.externalExitSeen = false
	s.observerDownTransitions = 0
	s.lastObserverDownAt = time.Time{}
	s.lastObserverDownEffective = ""
	s.lastObserverDownState = ""
	if resetRestarts {
		s.harnessRestarts = 0
	}
	return changed
}

// ClearExternalMode ends attach-mode external supervision and clears every
// mode-specific field. It is called on every accepted parent-mode hello.
func (s *Store) ClearExternalMode() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.clearExternalStateLocked(true) {
		s.bumpVersionLocked()
	}
}

// SetExternalHello records the attach-mode hello metadata. prevPID and
// prevStart are the store's identity before the hello was processed so the
// endpoint can maintain the harness_restarts counter since it started.
func (s *Store) SetExternalHello(identitySource string, generation int64, at time.Time, prevPID int, prevStart string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if at.IsZero() {
		at = s.now()
	}
	wasExternal := s.externalSupervision
	if !wasExternal {
		// Parent -> external is a mode transition: start from a clean
		// attach-mode slate rather than inheriting any prior attach state.
		s.clearExternalStateLocked(true)
	}
	replaced := wasExternal && prevPID > 0 && (s.pid != prevPID || s.expectedStart != prevStart)
	if replaced {
		s.harnessRestarts++
	}
	if replaced || !wasExternal || prevPID == 0 {
		s.observation = ""
		s.identitySource = ""
		s.shimConnected = nil
		s.shimMissing = nil
		s.droppedEvents = nil
	}
	s.externalSupervision = true
	if identitySource != "" {
		s.identitySource = identitySource
	}
	s.generation = generation
	s.hasGeneration = true
	s.observerConnected = true
	s.hasObserverConn = true
	s.observerLastSeenAt = at
	s.observerState = "attached"
	s.observerDown = false
	s.observerDownAt = time.Time{}
	s.observerGraceUntil = time.Time{}
	s.observerReverifyAt = time.Time{}
	s.externalExitSeen = false
	s.bumpVersionLocked()
}

// ClearExternalObserverDown ends observer-down grace before a fresh external
// hello is applied.
func (s *Store) ClearExternalObserverDown() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.observerDown {
		return
	}
	s.observerDown = false
	s.observerDownAt = time.Time{}
	s.observerGraceUntil = time.Time{}
	s.observerReverifyAt = time.Time{}
}

// expireObserverGraceLocked marks the agent gone when observer-down grace has
// elapsed. s.mu must be held.
func (s *Store) expireObserverGraceLocked(now time.Time) bool {
	if s.gone || !s.externalSupervision || !s.observerDown {
		return false
	}
	if now.IsZero() {
		now = s.now()
	}
	if s.observerGraceUntil.IsZero() || now.Before(s.observerGraceUntil) {
		return false
	}
	s.observerDown = false
	s.observerDownAt = time.Time{}
	s.observerGraceUntil = time.Time{}
	s.observerReverifyAt = time.Time{}
	s.markGoneLocked(now, nil, nil)
	return true
}

// TouchExternalObserver records adapter activity for observer_last_seen_at.
func (s *Store) TouchExternalObserver(at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.externalSupervision || s.gone {
		return
	}
	if at.IsZero() {
		at = s.now()
	}
	changed := false
	if !s.observerConnected || !s.hasObserverConn {
		s.observerConnected = true
		s.hasObserverConn = true
		changed = true
	}
	if !s.observerLastSeenAt.Equal(at) {
		s.observerLastSeenAt = at
		changed = true
	}
	if changed {
		s.bumpVersionLocked()
	}
}

// UpdateExternalHeartbeat applies attach-mode heartbeat members.
func (s *Store) UpdateExternalHeartbeat(shimConnected *bool, droppedEvents *int64, eventsStale, conflict bool, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.externalSupervision || s.gone {
		return
	}
	if at.IsZero() {
		at = s.now()
	}
	changed := false
	if shimConnected != nil {
		if s.shimConnected == nil || *s.shimConnected != *shimConnected {
			s.shimConnected = cloneBoolPtr(shimConnected)
			changed = true
		}
	}
	if droppedEvents != nil {
		if s.droppedEvents == nil || *s.droppedEvents != *droppedEvents {
			s.droppedEvents = cloneInt64PtrExternal(droppedEvents)
			changed = true
		}
	}
	state := "attached"
	switch {
	case conflict:
		state = "conflict"
	case eventsStale || (shimConnected != nil && !*shimConnected):
		state = "shim_silent"
	}
	if s.observerState != state {
		s.observerState = state
		changed = true
	}
	if !s.observerConnected || !s.hasObserverConn {
		s.observerConnected = true
		s.hasObserverConn = true
		changed = true
	}
	if !s.observerLastSeenAt.Equal(at) {
		s.observerLastSeenAt = at
		changed = true
	}
	if changed {
		s.bumpVersionLocked()
	}
}

// UpdateExternalRuntime applies attach-mode runtime members.
func (s *Store) UpdateExternalRuntime(observation, identitySource string, shimMissing *bool, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.externalSupervision || s.gone {
		return
	}
	if at.IsZero() {
		at = s.now()
	}
	changed := false
	if observation != "" && s.observation != observation {
		s.observation = observation
		changed = true
	}
	if identitySource != "" && s.identitySource != identitySource {
		s.identitySource = identitySource
		changed = true
	}
	if shimMissing != nil {
		if s.shimMissing == nil || *s.shimMissing != *shimMissing {
			s.shimMissing = cloneBoolPtr(shimMissing)
			changed = true
		}
		if *shimMissing {
			if s.observerState != "conflict" && s.observerState != "shim_silent" {
				s.observerState = "shim_silent"
				changed = true
			}
		} else if s.observerState == "shim_silent" {
			s.observerState = "attached"
			changed = true
		}
	}
	if !s.observerConnected || !s.hasObserverConn {
		s.observerConnected = true
		s.hasObserverConn = true
		changed = true
	}
	if !s.observerLastSeenAt.Equal(at) {
		s.observerLastSeenAt = at
		changed = true
	}
	if changed {
		s.bumpVersionLocked()
	}
}

// ApplyExternalExitObserved marks an externally supervised agent gone
// immediately when the observer reports exit_observed.
func (s *Store) ApplyExternalExitObserved(at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if at.IsZero() {
		at = s.now()
	}
	if !s.externalSupervision || s.gone {
		return
	}
	s.externalExitSeen = true
	s.markGoneLocked(at, nil, nil)
}

// ExternalExitObserved reports whether the current external binding went
// gone because the observer sent a final exit_observed runtime.
func (s *Store) ExternalExitObserved() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.externalExitSeen
}

// EnterExternalObserverGrace freezes the last published state after the
// external adapter disconnects while the pinned harness is still verified
// live.
func (s *Store) EnterExternalObserverGrace(at time.Time, grace time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone || !s.externalSupervision || s.observerDown {
		return
	}
	if grace <= 0 {
		grace = DefaultObserverGrace
	}
	if at.IsZero() {
		at = s.now()
	}
	_ = s.refreshLocked(at)
	s.adapterAlive = false
	s.observerDown = true
	s.observerDownTransitions++
	s.observerDownAt = at
	s.observerGraceUntil = at.Add(grace)
	s.observerReverifyAt = at.Add(ObserverReverifyInterval)
	s.observerConnected = false
	s.hasObserverConn = true
	s.observerState = "waiting"
	s.lastObserverDownAt = at
	s.lastObserverDownEffective = s.avail.Effective
	s.lastObserverDownState = s.observerState
	s.bumpVersionLocked()
}

// GoneTransitions returns the monotonic count of transitions into gone. It
// never decreases, so a caller can detect a transient gone that was followed
// by re-attachment before the next snapshot.
func (s *Store) GoneTransitions() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.goneTransitions
}

// ObserverDownTransition records the most recent entry into external
// observer-down grace.
type ObserverDownTransition struct {
	Count         uint64
	At            time.Time
	Effective     string
	ObserverState string
}

// LastObserverDownTransition returns the latest observer-down grace entry.
// Count is zero when grace has never been entered. The transition is recorded
// synchronously on entry, so it remains observable after grace has expired.
func (s *Store) LastObserverDownTransition() ObserverDownTransition {
	s.mu.Lock()
	defer s.mu.Unlock()
	return ObserverDownTransition{
		Count:         s.observerDownTransitions,
		At:            s.lastObserverDownAt,
		Effective:     s.lastObserverDownEffective,
		ObserverState: s.lastObserverDownState,
	}
}

// InExternalObserverGrace reports whether the store is holding state during
// observer-down grace.
func (s *Store) InExternalObserverGrace() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.gone && s.externalSupervision && s.observerDown
}

// ObserverGraceExpiredAt reports whether observer-down grace has expired.
func (s *Store) ObserverGraceExpiredAt(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone || !s.externalSupervision || !s.observerDown {
		return false
	}
	if now.IsZero() {
		now = s.now()
	}
	return !s.observerGraceUntil.IsZero() && !now.Before(s.observerGraceUntil)
}

// ObserverReverifyDue reports whether the periodic harness re-verification is
// due during observer-down grace.
func (s *Store) ObserverReverifyDue(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone || !s.externalSupervision || !s.observerDown {
		return false
	}
	if now.IsZero() {
		now = s.now()
	}
	return s.observerReverifyAt.IsZero() || !now.Before(s.observerReverifyAt)
}

// MarkObserverReverified records a successful periodic harness re-verify.
func (s *Store) MarkObserverReverified(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone || !s.observerDown {
		return
	}
	if now.IsZero() {
		now = s.now()
	}
	s.observerReverifyAt = now.Add(ObserverReverifyInterval)
}

// FinishExternalObserverGrace falls back to gone semantics and clears grace.
func (s *Store) FinishExternalObserverGrace(at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone {
		return
	}
	if at.IsZero() {
		at = s.now()
	}
	s.observerDown = false
	s.observerDownAt = time.Time{}
	s.observerGraceUntil = time.Time{}
	s.observerReverifyAt = time.Time{}
	s.markGoneLocked(at, nil, nil)
}

// ObserverHello records an observer_hello control message.
func (s *Store) ObserverHello(id, instance string, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if at.IsZero() {
		at = s.now()
	}
	s.observerControl = &Observer{
		ID:            id,
		Instance:      instance,
		LastControlAt: FormatTime(at),
	}
	s.bumpVersionLocked()
}

// ObserverStatus records an observer_status control message. It only updates
// the informational observer object and never changes liveness.
func (s *Store) ObserverStatus(generation *int64, pid *int, shimConnected *bool, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if at.IsZero() {
		at = s.now()
	}
	if s.observerControl == nil {
		s.observerControl = &Observer{}
	}
	if generation != nil {
		s.observerControl.Generation = cloneInt64PtrExternal(generation)
	}
	if pid != nil {
		s.observerControl.PID = cloneIntPtr(pid)
	}
	if shimConnected != nil {
		s.observerControl.ShimConnected = cloneBoolPtr(shimConnected)
	}
	s.observerControl.LastControlAt = FormatTime(at)
	s.bumpVersionLocked()
}

// ObserverStatusBound applies an observer_status only while the control
// session's observer id and instance still own the current observer object.
// A stale or cross-instance session cannot mix its status into another
// instance's observation.
func (s *Store) ObserverStatusBound(id, instance string, generation *int64, pid *int, shimConnected *bool, at time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.observerControl == nil || s.observerControl.ID != id || s.observerControl.Instance != instance {
		return false
	}
	if at.IsZero() {
		at = s.now()
	}
	if generation != nil {
		s.observerControl.Generation = cloneInt64PtrExternal(generation)
	}
	if pid != nil {
		s.observerControl.PID = cloneIntPtr(pid)
	}
	if shimConnected != nil {
		s.observerControl.ShimConnected = cloneBoolPtr(shimConnected)
	}
	s.observerControl.LastControlAt = FormatTime(at)
	s.bumpVersionLocked()
	return true
}

// ObserverBye records an observer_bye control message.
func (s *Store) ObserverBye(at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if at.IsZero() {
		at = s.now()
	}
	if s.observerControl == nil {
		s.observerControl = &Observer{}
	}
	s.observerControl.LastControlAt = FormatTime(at)
	s.bumpVersionLocked()
}

// ObserverByeBound applies an observer_bye only for the session that owns the
// current observer object.
func (s *Store) ObserverByeBound(id, instance string, at time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.observerControl == nil || s.observerControl.ID != id || s.observerControl.Instance != instance {
		return false
	}
	if at.IsZero() {
		at = s.now()
	}
	s.observerControl.LastControlAt = FormatTime(at)
	s.bumpVersionLocked()
	return true
}
