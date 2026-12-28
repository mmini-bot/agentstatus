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

	// M2 adapter-aware inputs. When AdapterTracking is false, Evaluate keeps
	// the M1 fail-closed behaviour used by the embedded generic wrapper and
	// its tests. When it is true, the full M2 state machine applies.
	AdapterTracking      bool
	Hello                bool
	AdapterAlive         bool
	ProgressDeclared     bool
	ActivityDeclared     bool
	BusySince            time.Time
	LastProgressChangeAt time.Time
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
// applied in pessimistic order so that no combination of stale, missing or
// disconnected inputs can yield available or busy. In legacy mode (used by the
// M1 embedded wrapper) stale heartbeats map to unknown; in M2 adapter mode
// stale heartbeats map to unknown until lost, then unresponsive, and a dead or
// disconnected adapter maps to unobserved.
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
	if in.AdapterTracking {
		return evaluateAdapter(in, now, age, ageMS)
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
	return reportedAvailability(in, now, ageMS)
}

func evaluateAdapter(in Inputs, now time.Time, age time.Duration, ageMS int64) Availability {
	if !in.Hello {
		// The adapter has not introduced itself yet.
		return Availability{
			Effective:      StateUnknown,
			HeartbeatAgeMS: ageMS,
			Process:        ProcessRunning,
			HangSuspected:  false,
		}
	}
	if !in.AdapterAlive {
		// Process verification has passed, so the agent is alive; a dead or
		// disconnected adapter is unobserved rather than healthy or gone.
		return Availability{
			Effective:      StateUnobserved,
			HeartbeatAgeMS: ageMS,
			Process:        ProcessRunning,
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
	if age > in.LostAfter {
		return Availability{
			Effective:      StateUnresponsive,
			HeartbeatAgeMS: ageMS,
			Process:        ProcessRunning,
			HangSuspected:  false,
		}
	}
	if age > in.StaleAfter {
		// Stale but not yet lost. Fail closed: a stale heartbeat must never
		// yield available or busy; heartbeat_age_ms tells level-2 callers how
		// old the last heartbeat is.
		return Availability{
			Effective:      StateUnknown,
			HeartbeatAgeMS: ageMS,
			Process:        ProcessRunning,
			HangSuspected:  false,
		}
	}
	return reportedAvailability(in, now, ageMS)
}

func reportedAvailability(in Inputs, now time.Time, ageMS int64) Availability {
	if in.AdapterTracking {
		return reportedAdapterAvailability(in, now, ageMS)
	}
	// Legacy M1 behaviour: hang detection applies to both busy and idle
	// reported states using the original started_at/output/CPU activity rule.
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

// hangSuspected is the original M1 generic-wrapper rule.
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

// reportedAdapterAvailability implements the M2 adapter-aware rules. Hang
// detection is scoped to a reported busy interval.
func reportedAdapterAvailability(in Inputs, now time.Time, ageMS int64) Availability {
	switch in.ReportedState {
	case ReportedBusy:
		if adapterHangSuspected(in, now) {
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
		// An idle adapter is never hung: hang detection applies only while
		// the adapter reports a busy interval.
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

func adapterHangSuspected(in Inputs, now time.Time) bool {
	// Hang detection is only meaningful during a reported busy interval.
	if in.ReportedState != ReportedBusy {
		return false
	}
	if in.ProgressDeclared {
		// A declared progress signal starts its timer at the beginning of the
		// current busy interval, not at hello or at a previous idle period.
		// The timer is reset only by an actual progress change.
		ref := laterTime(in.BusySince, in.LastProgressChangeAt)
		if ref.IsZero() {
			ref = in.HeartbeatAt
		}
		if ref.IsZero() {
			return false
		}
		return now.Sub(ref) > in.HangAfter
	}
	// Generic wrapper activity rule. It requires explicit activity evidence
	// (output and CPU timestamps). An adapter that only declared heartbeat (or
	// otherwise has no usable activity signal) can never be marked stalled.
	if !in.ActivityDeclared {
		return false
	}
	if in.LastOutputAt.IsZero() || in.LastCPUChangeAt.IsZero() {
		return false
	}
	outRef := laterTime(in.LastOutputAt, in.BusySince)
	cpuRef := laterTime(in.LastCPUChangeAt, in.BusySince)
	outAge := now.Sub(outRef)
	cpuAge := now.Sub(cpuRef)
	if outAge < 0 {
		outAge = 0
	}
	if cpuAge < 0 {
		cpuAge = 0
	}
	return outAge > in.HangAfter && cpuAge > in.HangAfter
}

func laterTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// Config configures a Store.
type Config struct {
	AgentID    string
	StaleAfter time.Duration
	LostAfter  time.Duration
	HangAfter  time.Duration
	Now        func() time.Time
	// AdapterTracking enables the full M2 adapter-aware state machine
	// (unresponsive, unobserved, declared progress hang detection). The M1
	// embedded wrapper leaves it false to keep its fail-closed behaviour.
	AdapterTracking bool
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

	adapterHello     bool
	adapterAlive     bool
	adapterPID       int
	progressDeclared bool
	activityDeclared bool
	busySince        time.Time
	lastProgressAt   time.Time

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

		AdapterTracking:      s.cfg.AdapterTracking,
		Hello:                s.adapterHello,
		AdapterAlive:         s.adapterAlive,
		ProgressDeclared:     s.progressDeclared,
		ActivityDeclared:     s.activityDeclared,
		BusySince:            s.busySince,
		LastProgressChangeAt: s.lastProgressAt,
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
// The token is only an expectation until a process observation verifies it
// against the OS, so live availability stays unknown after this call.
func (s *Store) SetProcess(pid int, startTime string, startedAt time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone {
		return
	}
	if startedAt.IsZero() {
		startedAt = s.now()
	}
	identityChanged := s.pid != pid || s.expectedStart != startTime
	changed := false
	if s.pid != pid {
		s.pid = pid
		changed = true
	}
	if s.expectedStart != startTime {
		s.expectedStart = startTime
		changed = true
	}
	if !s.startedAt.Equal(startedAt) {
		s.startedAt = startedAt
		changed = true
	}
	if s.observedStart != "" {
		s.observedStart = ""
		changed = true
	}
	if s.process != ProcessObservationUnknown {
		s.process = ProcessObservationUnknown
		changed = true
	}
	if !s.heartbeatAt.IsZero() {
		s.heartbeatAt = time.Time{}
		changed = true
	}
	if !s.busySince.IsZero() {
		s.busySince = time.Time{}
		changed = true
	}
	if identityChanged {
		if s.adapterHello {
			s.adapterHello = false
			changed = true
		}
		if s.adapterAlive {
			s.adapterAlive = false
			changed = true
		}
		if s.progressDeclared {
			s.progressDeclared = false
			changed = true
		}
		if s.activityDeclared {
			s.activityDeclared = false
			changed = true
		}
		if !s.lastProgressAt.IsZero() {
			s.lastProgressAt = time.Time{}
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
// The verified process identity (PID and start time) is authoritative and is
// never overwritten by runtime messages; conflicting values are ignored here
// and rejected by the endpoint before they reach the store. Exit metadata is
// still accepted after the agent is marked gone so a late wrapper report is
// not lost, but once recorded it is never replaced by a conflicting value.
func (s *Store) SetRuntimeInfo(rt Runtime) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.runtimeConflictLocked(rt) != "" {
		return
	}
	s.applyRuntimeInfoLocked(rt)
}

// SetRuntimeInfoChecked applies rt unless it would replace an already recorded
// exit code or signal with a different value. On conflict it applies nothing
// and returns the rejected field path (runtime.exit_code or runtime.signal).
func (s *Store) SetRuntimeInfoChecked(rt Runtime) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if field := s.runtimeConflictLocked(rt); field != "" {
		return field
	}
	s.applyRuntimeInfoLocked(rt)
	return ""
}

func (s *Store) runtimeConflictLocked(rt Runtime) string {
	if rt.ExitCode != nil && s.runtime.ExitCode != nil && *rt.ExitCode != *s.runtime.ExitCode {
		return "runtime.exit_code"
	}
	if rt.Signal != nil && s.runtime.Signal != nil && *rt.Signal != *s.runtime.Signal {
		return "runtime.signal"
	}
	return ""
}

func (s *Store) applyRuntimeInfoLocked(rt Runtime) {
	changed := false
	setExit := func() {
		if rt.ExitCode != nil && s.runtime.ExitCode == nil {
			v := *rt.ExitCode
			s.runtime.ExitCode = &v
			changed = true
		}
		if rt.Signal != nil && s.runtime.Signal == nil {
			v := *rt.Signal
			s.runtime.Signal = &v
			changed = true
		}
	}
	if s.gone {
		setExit()
		if changed {
			s.version++
		}
		return
	}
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
	identityStarted := FormatTime(s.startedAt)
	if rt.PID != 0 && s.pid > 0 && rt.PID == s.pid && s.runtime.PID != rt.PID {
		s.runtime.PID = rt.PID
		changed = true
	}
	if rt.StartedAt != "" && !s.startedAt.IsZero() && rt.StartedAt == identityStarted && s.runtime.StartedAt != rt.StartedAt {
		s.runtime.StartedAt = rt.StartedAt
		changed = true
	}
	if rt.RSSBytes != 0 && s.runtime.RSSBytes != rt.RSSBytes {
		s.runtime.RSSBytes = rt.RSSBytes
		changed = true
	}
	setExit()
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
	if !s.cfg.AdapterTracking {
		// Preserve the original M1 generic-wrapper heartbeat semantics.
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
	} else {
		if h.State != "" {
			oldState := s.reportedState
			if oldState != h.State {
				s.reportedState = h.State
				changed = true
			}
			if h.State == ReportedBusy {
				if oldState != ReportedBusy || s.busySince.IsZero() {
					s.busySince = at
					changed = true
				}
			} else if !s.busySince.IsZero() {
				s.busySince = time.Time{}
				changed = true
			}
		}
		if s.activityDeclared {
			if !h.LastOutputAt.IsZero() && (s.lastOutputAt.IsZero() || h.LastOutputAt.After(s.lastOutputAt)) {
				s.lastOutputAt = h.LastOutputAt
				changed = true
			}
			if !h.LastCPUChangeAt.IsZero() && (s.lastCPUChangeAt.IsZero() || h.LastCPUChangeAt.After(s.lastCPUChangeAt)) {
				s.lastCPUChangeAt = h.LastCPUChangeAt
				changed = true
			}
		}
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
		if exitCode != nil && s.runtime.ExitCode == nil {
			v := *exitCode
			s.runtime.ExitCode = &v
		}
		if signal != nil && s.runtime.Signal == nil {
			v := *signal
			s.runtime.Signal = &v
		}
		s.version++
		return
	}
	changed := false
	if exitCode != nil && s.runtime.ExitCode == nil {
		v := *exitCode
		s.runtime.ExitCode = &v
		changed = true
	}
	if signal != nil && s.runtime.Signal == nil {
		v := *signal
		s.runtime.Signal = &v
		changed = true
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
	return s.snapshotLocked(s.now())
}

func (s *Store) snapshotLocked(now time.Time) Snapshot {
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
	progress := Progress{
		Phase:             s.progress.Phase,
		Step:              cloneInt64Ptr(s.progress.Step),
		StepsTotal:        cloneInt64Ptr(s.progress.StepsTotal),
		LastProgressAgeMS: cloneInt64Ptr(s.progress.LastProgressAgeMS),
	}
	if !s.lastProgressAt.IsZero() && !s.gone {
		age := now.Sub(s.lastProgressAt)
		if age < 0 {
			age = 0
		}
		ms := age.Milliseconds()
		progress.LastProgressAgeMS = &ms
	} else if !s.lastProgressAt.IsZero() && s.gone {
		age := s.goneAt.Sub(s.lastProgressAt)
		if age < 0 {
			age = 0
		}
		ms := age.Milliseconds()
		progress.LastProgressAgeMS = &ms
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
		Progress:  progress,
		Runtime:   rt,
		Sensitive: nil,
		Withheld:  []string{},
	}
}
