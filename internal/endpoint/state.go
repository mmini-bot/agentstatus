package endpoint

import (
	"sync"
	"time"
)

// Default thresholds from DESIGN-v2 section 7.
const (
	DefaultStaleAfter = 15 * time.Second
	DefaultLostAfter  = 60 * time.Second
	DefaultHangAfter  = 10 * time.Minute
)

// ProcessObservation is the result of one process check. Only confirmed
// absence may mark an agent gone; an unverifiable sample is unknown.
type ProcessObservation int

const (
	ProcessObservationUnknown ProcessObservation = iota
	ProcessObservationAlive
	ProcessObservationGone
)

// Inputs are the observable inputs to the effective-availability state
// machine. The M1 generic wrapper can observe process existence (PID plus
// start time), heartbeat age, output activity and CPU-time activity.
type Inputs struct {
	Now             time.Time
	Gone            bool
	PID             int
	ExpectedStart   string
	ObservedStart   string
	Process         ProcessObservation
	HeartbeatAt     time.Time
	ReportedState   string
	StartedAt       time.Time
	LastOutputAt    time.Time
	LastCPUChangeAt time.Time
	HangAfter       time.Duration
	StaleAfter      time.Duration
	LostAfter       time.Duration
}

func normalizeDurations(in Inputs) Inputs {
	if in.StaleAfter <= 0 {
		in.StaleAfter = DefaultStaleAfter
	}
	if in.LostAfter <= 0 {
		in.LostAfter = DefaultLostAfter
	}
	if in.HangAfter <= 0 {
		in.HangAfter = DefaultHangAfter
	}
	return in
}

// Evaluate computes the effective availability from the inputs. Rules are
// applied in pessimistic order. M1 maps stale or lost heartbeats to unknown
// because the unresponsive and unobserved states are M2 states; no combination
// of stale inputs can yield available or busy.
func Evaluate(in Inputs) Availability {
	in = normalizeDurations(in)
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	var age time.Duration
	if !in.HeartbeatAt.IsZero() {
		age = now.Sub(in.HeartbeatAt)
		if age < 0 {
			age = 0
		}
	}
	ageMS := age.Milliseconds()
	if in.Gone {
		return Availability{
			Effective:      StateGone,
			HeartbeatAgeMS: ageMS,
			Process:        ProcessGone,
			HangSuspected:  false,
		}
	}
	if in.PID <= 0 {
		return Availability{
			Effective:      StateUnknown,
			HeartbeatAgeMS: ageMS,
			Process:        ProcessUnknown,
			HangSuspected:  false,
		}
	}
	switch in.Process {
	case ProcessObservationGone:
		return Availability{
			Effective:      StateGone,
			HeartbeatAgeMS: ageMS,
			Process:        ProcessGone,
			HangSuspected:  false,
		}
	case ProcessObservationAlive:
		// Continue below only after identity verification.
	default:
		return Availability{
			Effective:      StateUnknown,
			HeartbeatAgeMS: ageMS,
			Process:        ProcessUnknown,
			HangSuspected:  false,
		}
	}
	if in.ExpectedStart == "" || in.ObservedStart == "" {
		// Never report healthy without a verified process identity.
		return Availability{
			Effective:      StateUnknown,
			HeartbeatAgeMS: ageMS,
			Process:        ProcessUnknown,
			HangSuspected:  false,
		}
	}
	if in.ExpectedStart != in.ObservedStart {
		// The PID now belongs to a different process: the original is gone.
		return Availability{
			Effective:      StateGone,
			HeartbeatAgeMS: ageMS,
			Process:        ProcessGone,
			HangSuspected:  false,
		}
	}
	if in.HeartbeatAt.IsZero() {
		return Availability{
			Effective:      StateUnknown,
			HeartbeatAgeMS: 0,
			Process:        ProcessRunning,
			HangSuspected:  false,
		}
	}
	if age > in.StaleAfter {
		// Stale or lost heartbeat: fail closed in M1.
		return Availability{
			Effective:      StateUnknown,
			HeartbeatAgeMS: ageMS,
			Process:        ProcessRunning,
			HangSuspected:  false,
		}
	}
	switch in.ReportedState {
	case ReportedBusy:
		if hangSuspected(in, now) {
			return Availability{
				Effective:      StateStalled,
				HeartbeatAgeMS: ageMS,
				Process:        ProcessRunning,
				HangSuspected:  true,
			}
		}
		return Availability{
			Effective:      StateBusy,
			HeartbeatAgeMS: ageMS,
			Process:        ProcessRunning,
			HangSuspected:  false,
		}
	case ReportedIdle, StateAvailable:
		if hangSuspected(in, now) {
			return Availability{
				Effective:      StateStalled,
				HeartbeatAgeMS: ageMS,
				Process:        ProcessRunning,
				HangSuspected:  true,
			}
		}
		return Availability{
			Effective:      StateAvailable,
			HeartbeatAgeMS: ageMS,
			Process:        ProcessRunning,
			HangSuspected:  false,
		}
	default:
		return Availability{
			Effective:      StateUnknown,
			HeartbeatAgeMS: ageMS,
			Process:        ProcessRunning,
			HangSuspected:  false,
		}
	}
}

func hangSuspected(in Inputs, now time.Time) bool {
	ref := in.StartedAt
	if ref.IsZero() {
		ref = in.HeartbeatAt
	}
	lastOut := in.LastOutputAt
	if lastOut.IsZero() {
		lastOut = ref
	}
	lastCPU := in.LastCPUChangeAt
	if lastCPU.IsZero() {
		lastCPU = ref
	}
	outAge := now.Sub(lastOut)
	cpuAge := now.Sub(lastCPU)
	if outAge < 0 {
		outAge = 0
	}
	if cpuAge < 0 {
		cpuAge = 0
	}
	return outAge > in.HangAfter && cpuAge > in.HangAfter
}

// Config configures a Store.
type Config struct {
	AgentID    string
	StaleAfter time.Duration
	LostAfter  time.Duration
	HangAfter  time.Duration
	Now        func() time.Time
}

// Heartbeat is a heartbeat message from the wrapper to the endpoint.
type Heartbeat struct {
	At              time.Time
	State           string
	LastOutputAt    time.Time
	LastCPUChangeAt time.Time
	OutputBytes     uint64
	CPUTimeTicks    uint64
	RSSBytes        uint64
}

// Store holds the latest state for one agent and computes the snapshot.
type Store struct {
	cfg Config
	now func() time.Time

	mu sync.Mutex

	pid             int
	expectedStart   string
	observedStart   string
	process         ProcessObservation
	startedAt       time.Time
	heartbeatAt     time.Time
	reportedState   string
	lastOutputAt    time.Time
	lastCPUChangeAt time.Time
	outputBytes     uint64
	cpuTicks        uint64

	gone     bool
	goneAt   time.Time
	runtime  Runtime
	progress Progress

	avail   Availability
	version uint64
}

// NewStore creates a store with M1 defaults for zero duration fields.
func NewStore(cfg Config) *Store {
	if cfg.StaleAfter <= 0 {
		cfg.StaleAfter = DefaultStaleAfter
	}
	if cfg.LostAfter <= 0 {
		cfg.LostAfter = DefaultLostAfter
	}
	if cfg.HangAfter <= 0 {
		cfg.HangAfter = DefaultHangAfter
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Store{
		cfg: cfg,
		now: cfg.Now,
		avail: Availability{
			Effective: StateUnknown,
			Since:     FormatTime(cfg.Now()),
			Process:   ProcessUnknown,
		},
	}
}

// AgentID returns the configured agent ID.
func (s *Store) AgentID() string { return s.cfg.AgentID }

// Version returns a monotonic counter that changes whenever the snapshot
// changes.
func (s *Store) Version() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.version
}

func (s *Store) inputsLocked(now time.Time) Inputs {
	return Inputs{
		Now:             now,
		Gone:            s.gone,
		PID:             s.pid,
		ExpectedStart:   s.expectedStart,
		ObservedStart:   s.observedStart,
		Process:         s.process,
		HeartbeatAt:     s.heartbeatAt,
		ReportedState:   s.reportedState,
		StartedAt:       s.startedAt,
		LastOutputAt:    s.lastOutputAt,
		LastCPUChangeAt: s.lastCPUChangeAt,
		HangAfter:       s.cfg.HangAfter,
		StaleAfter:      s.cfg.StaleAfter,
		LostAfter:       s.cfg.LostAfter,
	}
}

func (s *Store) refreshLocked(now time.Time) bool {
	if s.gone {
		return false
	}
	ev := Evaluate(s.inputsLocked(now))
	changed := false
	if s.avail.Effective == "" || ev.Effective != s.avail.Effective {
		s.avail.Effective = ev.Effective
		s.avail.Since = FormatTime(now)
		changed = true
	}
	if ev.Process != s.avail.Process {
		s.avail.Process = ev.Process
		changed = true
	}
	if ev.HangSuspected != s.avail.HangSuspected {
		s.avail.HangSuspected = ev.HangSuspected
		changed = true
	}
	s.avail.HeartbeatAgeMS = ev.HeartbeatAgeMS
	if changed {
		s.version++
	}
	return changed
}

// SetProcess records the launched child PID and its process start time token.
func (s *Store) SetProcess(pid int, startTime string, startedAt time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone {
		return
	}
	if startedAt.IsZero() {
		startedAt = s.now()
	}
	changed := false
	if s.pid != pid {
		s.pid = pid
		changed = true
	}
	if s.expectedStart != startTime {
		s.expectedStart = startTime
		changed = true
	}
	if s.observedStart != startTime {
		s.observedStart = startTime
		changed = true
	}
	if !s.startedAt.Equal(startedAt) {
		s.startedAt = startedAt
		changed = true
	}
	observation := ProcessObservationUnknown
	if startTime != "" {
		observation = ProcessObservationAlive
	}
	if s.process != observation {
		s.process = observation
		changed = true
	}
	if s.runtime.PID != pid {
		s.runtime.PID = pid
		changed = true
	}
	if st := FormatTime(startedAt); s.runtime.StartedAt != st {
		s.runtime.StartedAt = st
		changed = true
	}
	if s.refreshLocked(s.now()) {
		changed = true
	}
	if changed {
		s.version++
	}
}

// SetRuntimeInfo updates the static runtime fields. Zero fields are ignored.
func (s *Store) SetRuntimeInfo(rt Runtime) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone {
		return
	}
	changed := false
	if rt.Harness != "" && s.runtime.Harness != rt.Harness {
		s.runtime.Harness = rt.Harness
		changed = true
	}
	if rt.HarnessVersion != "" && s.runtime.HarnessVersion != rt.HarnessVersion {
		s.runtime.HarnessVersion = rt.HarnessVersion
		changed = true
	}
	if rt.Model != "" && s.runtime.Model != rt.Model {
		s.runtime.Model = rt.Model
		changed = true
	}
	if rt.Host != "" && s.runtime.Host != rt.Host {
		s.runtime.Host = rt.Host
		changed = true
	}
	if rt.PID != 0 && s.runtime.PID != rt.PID {
		s.runtime.PID = rt.PID
		changed = true
	}
	if rt.StartedAt != "" && s.runtime.StartedAt != rt.StartedAt {
		s.runtime.StartedAt = rt.StartedAt
		changed = true
	}
	if rt.RSSBytes != 0 && s.runtime.RSSBytes != rt.RSSBytes {
		s.runtime.RSSBytes = rt.RSSBytes
		changed = true
	}
	if rt.ExitCode != nil {
		v := *rt.ExitCode
		if s.runtime.ExitCode == nil || *s.runtime.ExitCode != v {
			s.runtime.ExitCode = &v
			changed = true
		}
	}
	if rt.Signal != nil {
		v := *rt.Signal
		if s.runtime.Signal == nil || *s.runtime.Signal != v {
			s.runtime.Signal = &v
			changed = true
		}
	}
	if changed {
		s.version++
	}
}

// SetProgress updates the progress block.
func (s *Store) SetProgress(p Progress) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone {
		return
	}
	changed := false
	if s.progress.Phase != p.Phase {
		s.progress.Phase = p.Phase
		changed = true
	}
	if !equalInt64Ptr(s.progress.Step, p.Step) {
		s.progress.Step = cloneInt64Ptr(p.Step)
		changed = true
	}
	if !equalInt64Ptr(s.progress.StepsTotal, p.StepsTotal) {
		s.progress.StepsTotal = cloneInt64Ptr(p.StepsTotal)
		changed = true
	}
	if !equalInt64Ptr(s.progress.LastProgressAgeMS, p.LastProgressAgeMS) {
		s.progress.LastProgressAgeMS = cloneInt64Ptr(p.LastProgressAgeMS)
		changed = true
	}
	if changed {
		s.version++
	}
}

func equalInt64Ptr(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func cloneInt64Ptr(p *int64) *int64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// Heartbeat applies a heartbeat message from the wrapper.
func (s *Store) Heartbeat(h Heartbeat) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone {
		return
	}
	at := h.At
	if at.IsZero() {
		at = s.now()
	}
	changed := false
	if !s.heartbeatAt.Equal(at) {
		s.heartbeatAt = at
		changed = true
	}
	if h.State != "" && s.reportedState != h.State {
		s.reportedState = h.State
		changed = true
	}
	if !h.LastOutputAt.IsZero() && !s.lastOutputAt.Equal(h.LastOutputAt) {
		s.lastOutputAt = h.LastOutputAt
		changed = true
	}
	if !h.LastCPUChangeAt.IsZero() && !s.lastCPUChangeAt.Equal(h.LastCPUChangeAt) {
		s.lastCPUChangeAt = h.LastCPUChangeAt
		changed = true
	}
	if h.OutputBytes != s.outputBytes {
		s.outputBytes = h.OutputBytes
		changed = true
	}
	if h.CPUTimeTicks != s.cpuTicks {
		s.cpuTicks = h.CPUTimeTicks
		changed = true
	}
	if h.RSSBytes != 0 && s.runtime.RSSBytes != h.RSSBytes {
		s.runtime.RSSBytes = h.RSSBytes
		changed = true
	}
	if s.refreshLocked(at) {
		changed = true
	}
	if changed {
		s.version++
	}
}

// ObserveProcess records a periodic process observation by PID and start time.
// Only confirmed absence or a start-time mismatch marks the agent gone; an
// unverifiable observation leaves the agent unknown rather than gone.
func (s *Store) ObserveProcess(obs ProcessObservation, observedStart string, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone {
		return
	}
	if at.IsZero() {
		at = s.now()
	}
	switch obs {
	case ProcessObservationGone:
		s.markGoneLocked(at, nil, nil)
		return
	case ProcessObservationAlive:
		if observedStart == "" || s.expectedStart == "" {
			obs = ProcessObservationUnknown
		} else if observedStart != s.expectedStart {
			s.markGoneLocked(at, nil, nil)
			return
		}
	default:
		obs = ProcessObservationUnknown
	}
	changed := false
	if obs == ProcessObservationAlive && observedStart != "" && s.observedStart != observedStart {
		s.observedStart = observedStart
		changed = true
	}
	if s.process != obs {
		s.process = obs
		changed = true
	}
	if s.refreshLocked(at) {
		changed = true
	}
	if changed {
		s.version++
	}
}

// MarkGone freezes the last snapshot and marks the agent gone with the child's
// exit code and signal when known.
func (s *Store) MarkGone(at time.Time, exitCode *int, signal *int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.markGoneLocked(at, exitCode, signal)
}

func (s *Store) markGoneLocked(at time.Time, exitCode *int, signal *int) {
	if at.IsZero() {
		at = s.now()
	}
	if !s.gone {
		s.gone = true
		s.goneAt = at
		s.process = ProcessObservationGone
		s.avail.Effective = StateGone
		s.avail.Since = FormatTime(at)
		s.avail.Process = ProcessGone
		s.avail.HangSuspected = false
		s.avail.HeartbeatAgeMS = Evaluate(s.inputsLocked(at)).HeartbeatAgeMS
		if exitCode != nil {
			v := *exitCode
			s.runtime.ExitCode = &v
		}
		if signal != nil {
			v := *signal
			s.runtime.Signal = &v
		}
		s.version++
		return
	}
	changed := false
	if exitCode != nil {
		v := *exitCode
		if s.runtime.ExitCode == nil || *s.runtime.ExitCode != v {
			s.runtime.ExitCode = &v
			changed = true
		}
	}
	if signal != nil {
		v := *signal
		if s.runtime.Signal == nil || *s.runtime.Signal != v {
			s.runtime.Signal = &v
			changed = true
		}
	}
	if changed {
		s.version++
	}
}

// Refresh re-evaluates the state at the given time (or now when zero) and
// updates the transition timestamp. It is safe to call from a ticker.
func (s *Store) Refresh(at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone {
		return
	}
	if at.IsZero() {
		at = s.now()
	}
	_ = s.refreshLocked(at)
}

// Snapshot returns the full unfiltered snapshot at the current time.
func (s *Store) Snapshot() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if !s.gone {
		_ = s.refreshLocked(now)
	}
	evalNow := now
	if s.gone {
		evalNow = s.goneAt
	}
	ev := Evaluate(s.inputsLocked(evalNow))
	effective := ev.Effective
	since := s.avail.Since
	if s.gone {
		effective = StateGone
		if since == "" {
			since = FormatTime(s.goneAt)
		}
	} else if s.avail.Effective != "" {
		effective = s.avail.Effective
		if since == "" {
			since = FormatTime(evalNow)
		}
	}
	rt := s.runtime
	if rt.ExitCode != nil {
		v := *rt.ExitCode
		rt.ExitCode = &v
	}
	if rt.Signal != nil {
		v := *rt.Signal
		rt.Signal = &v
	}
	return Snapshot{
		Schema:  SchemaVersion,
		AgentID: s.cfg.AgentID,
		Level:   "",
		Availability: Availability{
			Effective:      effective,
			Since:          since,
			HeartbeatAgeMS: ev.HeartbeatAgeMS,
			Process:        ev.Process,
			HangSuspected:  ev.HangSuspected,
		},
		Progress: Progress{
			Phase:             s.progress.Phase,
			Step:              cloneInt64Ptr(s.progress.Step),
			StepsTotal:        cloneInt64Ptr(s.progress.StepsTotal),
			LastProgressAgeMS: cloneInt64Ptr(s.progress.LastProgressAgeMS),
		},
		Runtime:   rt,
		Sensitive: nil,
		Withheld:  []string{},
	}
}
