package endpoint

import "time"

// PersistedSnapshot is the explicit allowlist of snapshot fields written to
// disk. Sensitive data and caller-specific metadata are deliberately absent.
type PersistedSnapshot struct {
	Availability Availability `json:"availability"`
	Progress     Progress     `json:"progress"`
	Runtime      Runtime      `json:"runtime"`
}

// PersistedState is the non-sensitive endpoint state written to the runtime
// directory so a restarted endpoint does not lose everything. It deliberately
// has no sensitive field: sensitive data is memory-only and is never written
// to disk.
type PersistedState struct {
	SchemaVersion int `json:"schema"`

	AgentID  string            `json:"agent_id"`
	Snapshot PersistedSnapshot `json:"snapshot"`

	PID           int    `json:"pid,omitempty"`
	ExpectedStart string `json:"expected_start,omitempty"`

	StartedAt time.Time `json:"started_at,omitempty"`

	Gone   bool      `json:"gone,omitempty"`
	GoneAt time.Time `json:"gone_at,omitempty"`

	LastProgressAt time.Time `json:"last_progress_at,omitempty"`
}

// ExportPersisted returns a deep-enough copy of the store's non-sensitive
// state for persistence. The sensitive block is always nil.
func (s *Store) ExportPersisted() PersistedState {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := s.snapshotLocked(s.now())
	rt := cloneRuntime(snap.Runtime)
	prog := cloneProgress(snap.Progress)
	s.sanitizeRuntimeCopy(&rt)
	s.sanitizeProgressCopy(&prog)
	expectedStart := s.expectedStart
	if expectedStart != "" && !s.validStartToken(expectedStart) {
		expectedStart = ""
	}
	return PersistedState{
		SchemaVersion: SchemaVersion,
		AgentID:       s.cfg.AgentID,
		Snapshot: PersistedSnapshot{
			Availability: snap.Availability,
			Progress:     prog,
			Runtime:      rt,
		},
		PID:            s.pid,
		ExpectedStart:  expectedStart,
		StartedAt:      s.startedAt,
		Gone:           s.gone,
		GoneAt:         s.goneAt,
		LastProgressAt: s.lastProgressAt,
	}
}

// RestorePersisted reloads non-sensitive metadata and progress. Live process
// observations, adapter connections and heartbeat freshness are never restored:
// after an endpoint restart the process must be verified again and the adapter
// must reconnect and send a fresh hello and heartbeat.
func (s *Store) RestorePersisted(ps PersistedState) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ps.AgentID != s.cfg.AgentID || ps.SchemaVersion != SchemaVersion {
		return false
	}
	s.pid = ps.PID
	s.expectedStart = ps.ExpectedStart
	s.startedAt = ps.StartedAt
	s.runtime = cloneRuntime(ps.Snapshot.Runtime)
	s.progress = cloneProgress(ps.Snapshot.Progress)
	s.lastProgressAt = ps.LastProgressAt
	revalidatedRejected := s.revalidateRestoredFreeTextLocked()
	s.observedStart = ""
	s.heartbeatAt = time.Time{}
	s.reportedState = ""
	s.lastOutputAt = time.Time{}
	s.lastCPUChangeAt = time.Time{}
	s.busySince = time.Time{}
	s.adapterHello = false
	s.adapterAlive = false
	s.adapterPID = 0
	s.progressDeclared = false
	s.activityDeclared = false
	s.sensitive = nil
	s.withheld = make(map[string]struct{})
	s.withheldReason = ""
	if ps.Gone {
		s.gone = true
		s.goneAt = ps.GoneAt
		s.process = ProcessObservationGone
		s.withheld = map[string]struct{}{"sensitive": {}}
		for _, path := range revalidatedRejected {
			s.withheld[path] = struct{}{}
		}
		s.withheldReason = "agent_gone"
		s.avail.Effective = StateGone
		s.avail.Since = ps.Snapshot.Availability.Since
		if s.avail.Since == "" && !s.goneAt.IsZero() {
			s.avail.Since = FormatTime(s.goneAt)
		}
		s.avail.Process = ProcessGone
		s.avail.HangSuspected = false
		s.avail.HeartbeatAgeMS = ps.Snapshot.Availability.HeartbeatAgeMS
		s.bumpVersionLocked()
		return true
	}
	s.gone = false
	s.goneAt = time.Time{}
	for _, path := range revalidatedRejected {
		s.withheld[path] = struct{}{}
	}
	s.process = ProcessObservationUnknown
	s.avail.Effective = StateUnknown
	s.avail.Since = FormatTime(s.now())
	s.avail.HeartbeatAgeMS = 0
	s.avail.Process = ProcessUnknown
	s.avail.HangSuspected = false
	s.bumpVersionLocked()
	return true
}

// revalidateRestoredFreeTextLocked applies the active redaction policy to
// free-text fields loaded from a persisted snapshot. Fields that match are
// cleared and returned as withheld schema paths.
func (s *Store) revalidateRestoredFreeTextLocked() []string {
	rejected := make([]string, 0)
	check := func(path string, value *string) {
		if *value != "" && s.red.Reject(*value) {
			*value = ""
			rejected = append(rejected, path)
		}
	}
	check("runtime.harness", &s.runtime.Harness)
	check("runtime.harness_version", &s.runtime.HarnessVersion)
	check("runtime.model", &s.runtime.Model)
	check("runtime.host", &s.runtime.Host)
	check("runtime.started_at", &s.runtime.StartedAt)
	check("progress.phase", &s.progress.Phase)
	if s.expectedStart != "" && !s.validStartToken(s.expectedStart) {
		s.expectedStart = ""
	}
	return rejected
}

func (s *Store) sanitizeRuntimeCopy(rt *Runtime) {
	if rt.Harness != "" && s.red.Reject(rt.Harness) {
		rt.Harness = ""
	}
	if rt.HarnessVersion != "" && s.red.Reject(rt.HarnessVersion) {
		rt.HarnessVersion = ""
	}
	if rt.Model != "" && s.red.Reject(rt.Model) {
		rt.Model = ""
	}
	if rt.Host != "" && s.red.Reject(rt.Host) {
		rt.Host = ""
	}
	if rt.StartedAt != "" && s.red.Reject(rt.StartedAt) {
		rt.StartedAt = ""
	}
}

func (s *Store) sanitizeProgressCopy(prog *Progress) {
	if prog.Phase != "" && s.red.Reject(prog.Phase) {
		prog.Phase = ""
	}
}

func cloneRuntime(rt Runtime) Runtime {
	out := rt
	if rt.ExitCode != nil {
		v := *rt.ExitCode
		out.ExitCode = &v
	}
	if rt.Signal != nil {
		v := *rt.Signal
		out.Signal = &v
	}
	return out
}

func cloneProgress(p Progress) Progress {
	return Progress{
		Phase:             p.Phase,
		Step:              cloneInt64Ptr(p.Step),
		StepsTotal:        cloneInt64Ptr(p.StepsTotal),
		LastProgressAgeMS: cloneInt64Ptr(p.LastProgressAgeMS),
	}
}
