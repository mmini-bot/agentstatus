package endpoint

import "time"

// Adapter hello signal names used by the endpoint state machine.
const (
	SignalProgress = "progress"
	SignalActivity = "activity"
	SignalProcess  = "process"
)

// SetAdapterHello records that an adapter introduced itself over the adapter
// socket. adapterPID is the peer process id from the socket credentials, which
// is kept separately from the agent PID in the runtime block. signals is the
// set of signals the adapter declared in its hello message.
func (s *Store) SetAdapterHello(adapterPID int, signals []string, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone {
		return
	}
	if at.IsZero() {
		at = s.now()
	}
	changed := false
	if !s.adapterHello {
		s.adapterHello = true
		changed = true
	}
	if !s.adapterAlive {
		s.adapterAlive = true
		changed = true
	}
	if s.adapterPID != adapterPID {
		s.adapterPID = adapterPID
		changed = true
	}
	declaresProgress := false
	declaresActivity := false
	for _, sig := range signals {
		switch sig {
		case SignalProgress:
			declaresProgress = true
		case SignalActivity, SignalProcess:
			// The process signal identifies adapters such as the generic
			// wrapper that provide process-level output/CPU activity evidence.
			declaresActivity = true
		}
	}
	if s.progressDeclared != declaresProgress {
		s.progressDeclared = declaresProgress
		changed = true
	}
	if s.activityDeclared != declaresActivity {
		s.activityDeclared = declaresActivity
		changed = true
	}
	// A new connection (or reconnect) must establish its own heartbeat and
	// activity evidence. Old heartbeats and activity never carry over.
	if !s.heartbeatAt.IsZero() {
		s.heartbeatAt = time.Time{}
		changed = true
	}
	if s.reportedState != "" {
		s.reportedState = ""
		changed = true
	}
	if !s.busySince.IsZero() {
		s.busySince = time.Time{}
		changed = true
	}
	if !s.lastOutputAt.IsZero() {
		s.lastOutputAt = time.Time{}
		changed = true
	}
	if !s.lastCPUChangeAt.IsZero() {
		s.lastCPUChangeAt = time.Time{}
		changed = true
	}
	if !s.lastProgressAt.IsZero() {
		s.lastProgressAt = time.Time{}
		changed = true
	}
	if s.refreshLocked(at) {
		changed = true
	}
	if changed {
		s.bumpVersionLocked()
	}
}

// SetAdapterDisconnected records that the adapter socket disconnected or the
// adapter process died. The agent process remains verified alive, so the
// effective state becomes unobserved in adapter-tracking mode.
func (s *Store) SetAdapterDisconnected(at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone {
		return
	}
	if at.IsZero() {
		at = s.now()
	}
	changed := false
	if s.adapterAlive {
		s.adapterAlive = false
		changed = true
	}
	if s.refreshLocked(at) {
		changed = true
	}
	if changed {
		s.bumpVersionLocked()
	}
}

// AdapterPID returns the adapter process id recorded from peer credentials, or
// zero before an adapter hello was accepted.
func (s *Store) AdapterPID() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.adapterPID
}

// AdapterConnected reports whether an adapter hello was accepted and its
// connection is currently considered alive.
func (s *Store) AdapterConnected() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.adapterHello && s.adapterAlive
}

// SetProgressFromAdapter applies a progress message received from an adapter at
// time at. The last-progress timestamp advances only when a progress field
// actually changes.
func (s *Store) SetProgressFromAdapter(p Progress, at time.Time) {
	_ = s.SetProgressFromAdapterChecked(p, at)
}

// SetProgressFromAdapterChecked applies an adapter progress message, rejects
// a secret-bearing phase field while still applying the numeric progress
// fields, and returns the rejected field paths (empty when accepted).
func (s *Store) SetProgressFromAdapterChecked(p Progress, at time.Time) []string {
	phaseRejected := p.Phase != "" && s.red.Reject(p.Phase)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone {
		return nil
	}
	if at.IsZero() {
		at = s.now()
	}
	changed := false
	progressChanged := false
	if phaseRejected {
		p.Phase = ""
		if s.progress.Phase != "" {
			s.progress.Phase = ""
			progressChanged = true
			changed = true
		}
		if s.markWithheldLocked("progress.phase") {
			changed = true
		}
	} else if s.progress.Phase != p.Phase {
		s.progress.Phase = p.Phase
		progressChanged = true
		changed = true
	}
	if !phaseRejected && p.Phase != "" && s.clearWithheldLocked("progress.phase") {
		changed = true
	}
	if !equalInt64Ptr(s.progress.Step, p.Step) {
		s.progress.Step = cloneInt64Ptr(p.Step)
		progressChanged = true
	}
	if !equalInt64Ptr(s.progress.StepsTotal, p.StepsTotal) {
		s.progress.StepsTotal = cloneInt64Ptr(p.StepsTotal)
		progressChanged = true
	}
	if s.progressDeclared && progressChanged {
		s.lastProgressAt = at
		changed = true
	}
	if progressChanged {
		changed = true
	}
	if s.refreshLocked(at) {
		changed = true
	}
	if changed {
		s.bumpVersionLocked()
	}
	if phaseRejected {
		return []string{"progress.phase"}
	}
	return nil
}

// Gone reports whether the agent has been marked gone and the time it was
// first observed gone.
func (s *Store) IsGone() (bool, time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireObserverGraceLocked(s.now())
	return s.gone, s.goneAt
}

// ProcessIdentity returns the recorded agent PID and expected start-time token.
func (s *Store) ProcessIdentity() (int, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pid, s.expectedStart
}

// ProgressDeclared reports whether the adapter declared the progress signal.
func (s *Store) ProgressDeclared() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.progressDeclared
}

// ProcessStartedAt returns the wall-clock time recorded for the verified
// process identity.
func (s *Store) ProcessStartedAt() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.startedAt
}

// ActivityDeclared reports whether the adapter declared the activity signal.
func (s *Store) ActivityDeclared() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.activityDeclared
}

// SetProcessStartedAt updates the wall-clock start time associated with the
// verified process identity on the first adapter hello. It is not allowed to
// change the verified PID or OS start-time token.
func (s *Store) SetProcessStartedAt(startedAt time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone || s.pid <= 0 || startedAt.IsZero() {
		return
	}
	if FormatTime(s.startedAt) == FormatTime(startedAt) {
		return
	}
	s.startedAt = startedAt
	s.runtime.StartedAt = FormatTime(startedAt)
	s.bumpVersionLocked()
}
