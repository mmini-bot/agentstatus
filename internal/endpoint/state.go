package endpoint

import (
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mmini-bot/agentstatus/internal/redact"
)

// Default thresholds from DESIGN-v2 section 7.
const (
	DefaultStaleAfter    = 15 * time.Second
	DefaultLostAfter     = 60 * time.Second
	DefaultHangAfter     = 10 * time.Minute
	DefaultToolHangAfter = 30 * time.Minute
	MaxToolHangAfter     = 2 * time.Hour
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
	ToolHangAfter   time.Duration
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
	ProgressPhase        string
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
	if in.ToolHangAfter <= 0 {
		in.ToolHangAfter = DefaultToolHangAfter
	}
	if in.ToolHangAfter > MaxToolHangAfter {
		in.ToolHangAfter = MaxToolHangAfter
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
		threshold := in.HangAfter
		if isToolPhase(in.ProgressPhase) {
			threshold = in.ToolHangAfter
		}
		return now.Sub(ref) > threshold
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

func isToolPhase(phase string) bool {
	return phase == "tool" || strings.HasPrefix(phase, "tool:")
}

func laterTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// Config configures a Store.
type Config struct {
	AgentID       string
	StaleAfter    time.Duration
	LostAfter     time.Duration
	HangAfter     time.Duration
	ToolHangAfter time.Duration
	Now           func() time.Time
	// AdapterTracking enables the full M2 adapter-aware state machine
	// (unresponsive, unobserved, declared progress hang detection). The M1
	// embedded wrapper leaves it false to keep its fail-closed behaviour.
	AdapterTracking bool
	// Redactor is the ingestion-time secret detector set. Nil selects the
	// default detector configuration.
	Redactor *redact.Redactor
	// Harness and Host are the configured runtime identity fields. They are
	// re-applied after an in-place elastic re-attach reset.
	Harness string
	Host    string
	// Retention is the gone retention window used to enforce the actual
	// re-attach deadline. Zero disables deadline-based expiry unless the
	// endpoint marks retirement explicitly.
	Retention time.Duration
	// ObserverGrace bounds how long an external-supervision observer may be
	// absent while the pinned harness still verifies live. Zero selects the
	// default (300 seconds).
	ObserverGrace time.Duration
}

// IngestResult reports the outcome of ingesting a sensitive adapter field.
type IngestResult int

const (
	// IngestAccepted means the field was accepted and stored in memory.
	IngestAccepted IngestResult = iota
	// IngestRedactionRejected means a detector matched and the whole field
	// was rejected and recorded in withheld.
	IngestRedactionRejected
	// IngestGone means the agent is already gone, so sensitive data is
	// dropped instead of stored.
	IngestGone
)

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
	red *redact.Redactor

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

	gone      bool
	goneAt    time.Time
	retired   bool
	retention time.Duration
	runtime   Runtime
	progress  Progress

	adapterHello     bool
	adapterAlive     bool
	adapterPID       int
	progressDeclared bool
	activityDeclared bool
	busySince        time.Time
	lastProgressAt   time.Time

	sensitive      *Sensitive
	withheld       map[string]struct{}
	withheldReason string

	avail   Availability
	version uint64
	changes chan struct{}

	keys        [5][32]byte
	keysVersion uint64
	keysSet     bool

	// Attach-mode external supervision state. All snapshot additions are
	// derived from these fields and remain absent in parent mode.
	externalSupervision bool
	observation         string
	identitySource      string
	observerConnected   bool
	hasObserverConn     bool
	observerLastSeenAt  time.Time
	generation          int64
	hasGeneration       bool
	observerState       string
	shimConnected       *bool
	shimMissing         *bool
	droppedEvents       *int64
	harnessRestarts     int64
	observerControl     *Observer

	observerDown       bool
	observerDownAt     time.Time
	observerGraceUntil time.Time
	observerReverifyAt time.Time
	externalExitSeen   bool

	// Monotonic transition counters and the last observer-down entry record.
	// They let callers observe transitions that happened between snapshots.
	goneTransitions           uint64
	observerDownTransitions   uint64
	lastObserverDownAt        time.Time
	lastObserverDownEffective string
	lastObserverDownState     string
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
	if cfg.ToolHangAfter <= 0 {
		cfg.ToolHangAfter = DefaultToolHangAfter
	}
	if cfg.ToolHangAfter > MaxToolHangAfter {
		cfg.ToolHangAfter = MaxToolHangAfter
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	red := cfg.Redactor
	if red == nil {
		red = redact.Default()
	}
	return &Store{
		cfg:       cfg,
		now:       cfg.Now,
		red:       red,
		retention: cfg.Retention,
		changes:   make(chan struct{}),
		withheld:  make(map[string]struct{}),
		avail: Availability{
			Effective: StateUnknown,
			Since:     FormatTime(cfg.Now()),
			Process:   ProcessUnknown,
		},
	}
}

// AgentID returns the configured agent ID.
func (s *Store) AgentID() string { return s.cfg.AgentID }

// Now returns the store's current clock time.
func (s *Store) Now() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.now()
}

// Version returns a monotonic counter that changes whenever the snapshot
// changes.
func (s *Store) Version() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.version
}

// bumpVersionLocked increments the snapshot version and wakes every watcher.
// s.mu must be held.
func (s *Store) bumpVersionLocked() {
	s.version++
	if s.changes != nil {
		close(s.changes)
	}
	s.changes = make(chan struct{})
}

// ChangeNotify returns a channel that is closed the next time the snapshot
// version advances. Callers should read Version after obtaining the channel
// and wait on the channel in a loop to avoid missing a change.
func (s *Store) ChangeNotify() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.changes == nil {
		s.changes = make(chan struct{})
	}
	return s.changes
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
		ToolHangAfter:   s.cfg.ToolHangAfter,
		StaleAfter:      s.cfg.StaleAfter,
		LostAfter:       s.cfg.LostAfter,

		AdapterTracking:      s.cfg.AdapterTracking,
		Hello:                s.adapterHello,
		AdapterAlive:         s.adapterAlive,
		ProgressDeclared:     s.progressDeclared,
		ActivityDeclared:     s.activityDeclared,
		BusySince:            s.busySince,
		LastProgressChangeAt: s.lastProgressAt,
		ProgressPhase:        s.progress.Phase,
	}
}

func (s *Store) refreshLocked(now time.Time) bool {
	if s.gone {
		return false
	}
	if s.externalSupervision && s.observerDown {
		// Observer-down grace freezes the last published availability state.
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
	oldBand := HeartbeatBand(s.avail.HeartbeatAgeMS, s.cfg.StaleAfter, s.cfg.LostAfter)
	newBand := HeartbeatBand(ev.HeartbeatAgeMS, s.cfg.StaleAfter, s.cfg.LostAfter)
	if oldBand != newBand {
		// The heartbeat age itself is volatile, but the derived band is part of
		// the level >= 2 change key. Publish band transitions as new versions
		// even when the effective availability state is unchanged.
		changed = true
	}
	s.avail.HeartbeatAgeMS = ev.HeartbeatAgeMS
	if changed {
		s.bumpVersionLocked()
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
	if startTime != "" && !s.validStartToken(startTime) {
		startTime = ""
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
		s.bumpVersionLocked()
	}
}

// ValidStartToken reports whether token is a plausible, non-secret process
// start-time token. Linux emits a numeric jiffies token and Darwin emits ps
// lstart text, so whitespace and a few punctuation characters are allowed, but
// control characters, URL/email delimiters, and detector matches are rejected.
func (s *Store) ValidStartToken(token string) bool {
	return s.validStartToken(token)
}

// RedactionReject reports whether text matches the active secret detector
// policy. It lets adapter ingress distinguish redaction from other validation
// failures without exposing detector internals.
func (s *Store) RedactionReject(text string) bool {
	return s.red.Reject(text)
}

// RecordWithheld records path in the snapshot's withheld list without storing
// any rejected value. It is used for ingestion rejections of protocol fields
// that have no dedicated store setter, such as hello identity fields.
func (s *Store) RecordWithheld(path string) {
	if path == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.markWithheldLocked(path) {
		s.bumpVersionLocked()
	}
}

// ClearWithheld removes path from the snapshot's withheld list after a later
// accepted value for the same field.
func (s *Store) ClearWithheld(path string) {
	if path == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.clearWithheldLocked(path) {
		s.bumpVersionLocked()
	}
}

func (s *Store) validStartToken(token string) bool {
	if token == "" || len(token) > redactMaxStartToken {
		return false
	}
	if token[0] == ' ' || token[len(token)-1] == ' ' {
		return false
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == ' ' || c == '-' || c == '_' || c == ':' || c == '.' || c == '+':
		default:
			return false
		}
	}
	return !s.red.Reject(token)
}

const redactMaxStartToken = 128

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
			s.bumpVersionLocked()
		}
		return
	}
	applyText := func(path, incoming string, dst *string) {
		if incoming == "" {
			return
		}
		if s.red.Reject(incoming) {
			if s.clearRuntimeFieldLocked(path) {
				changed = true
			}
			if s.markWithheldLocked(path) {
				changed = true
			}
			return
		}
		if *dst != incoming {
			*dst = incoming
			changed = true
		}
		if s.clearWithheldLocked(path) {
			changed = true
		}
	}
	applyText("runtime.harness", rt.Harness, &s.runtime.Harness)
	applyText("runtime.harness_version", rt.HarnessVersion, &s.runtime.HarnessVersion)
	applyText("runtime.model", rt.Model, &s.runtime.Model)
	applyText("runtime.host", rt.Host, &s.runtime.Host)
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
		s.bumpVersionLocked()
	}
}

// SetProgress updates the progress block.
func (s *Store) SetProgress(p Progress) {
	phaseRejected := p.Phase != "" && s.red.Reject(p.Phase)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone {
		return
	}
	changed := false
	if phaseRejected {
		p.Phase = ""
		if s.progress.Phase != "" {
			s.progress.Phase = ""
			changed = true
		}
		if s.markWithheldLocked("progress.phase") {
			changed = true
		}
	} else if s.progress.Phase != p.Phase {
		s.progress.Phase = p.Phase
		changed = true
	}
	if !phaseRejected && p.Phase != "" && s.clearWithheldLocked("progress.phase") {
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
		s.bumpVersionLocked()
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

func cloneSensitive(in *Sensitive) *Sensitive {
	if in == nil {
		return nil
	}
	out := &Sensitive{
		ConversationSummary: in.ConversationSummary,
		Operator:            in.Operator,
	}
	if len(in.WorkItems) > 0 {
		out.WorkItems = append([]string(nil), in.WorkItems...)
	}
	return out
}

func (s *Store) normalizeSensitiveLocked() bool {
	if s.sensitive == nil {
		return false
	}
	if s.sensitive.ConversationSummary == "" && len(s.sensitive.WorkItems) == 0 && s.sensitive.Operator == "" {
		s.sensitive = nil
		return true
	}
	return false
}

func (s *Store) markWithheldLocked(path string) bool {
	if s.withheld == nil {
		s.withheld = make(map[string]struct{})
	}
	if _, exists := s.withheld[path]; exists {
		return false
	}
	s.withheld[path] = struct{}{}
	return true
}

func (s *Store) clearWithheldLocked(path string) bool {
	if s.withheld == nil {
		return false
	}
	if _, exists := s.withheld[path]; !exists {
		return false
	}
	delete(s.withheld, path)
	return true
}

func (s *Store) withheldListLocked() []string {
	if len(s.withheld) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(s.withheld))
	for path := range s.withheld {
		out = append(out, path)
	}
	sort.Strings(out)
	return out
}

// SetConversationSummary redacts and stores the conversation summary field.
// A detector match rejects the whole field, clears any previous value, and
// records sensitive.conversation_summary in withheld.
func (s *Store) SetConversationSummary(text string) IngestResult {
	rejected := text != "" && s.red.Reject(text)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone {
		return IngestGone
	}
	const path = "sensitive.conversation_summary"
	changed := false
	if rejected {
		if s.sensitive != nil && s.sensitive.ConversationSummary != "" {
			s.sensitive.ConversationSummary = ""
			changed = true
		}
		if s.markWithheldLocked(path) {
			changed = true
		}
		if s.normalizeSensitiveLocked() {
			changed = true
		}
		if changed {
			s.bumpVersionLocked()
		}
		return IngestRedactionRejected
	}
	if s.clearWithheldLocked(path) {
		changed = true
	}
	if text == "" {
		if s.sensitive != nil && s.sensitive.ConversationSummary != "" {
			s.sensitive.ConversationSummary = ""
			changed = true
		}
		if s.normalizeSensitiveLocked() {
			changed = true
		}
		if changed {
			s.bumpVersionLocked()
		}
		return IngestAccepted
	}
	if s.sensitive == nil {
		s.sensitive = &Sensitive{}
		changed = true
	}
	if s.sensitive.ConversationSummary != text {
		s.sensitive.ConversationSummary = text
		changed = true
	}
	if changed {
		s.bumpVersionLocked()
	}
	return IngestAccepted
}

// SetWorkItems redacts and stores the work-items field. If any item is
// rejected, the whole list is rejected and the previous list is cleared.
func (s *Store) SetWorkItems(items []string) IngestResult {
	rejected := false
	for _, item := range items {
		if item != "" && s.red.Reject(item) {
			rejected = true
			break
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone {
		return IngestGone
	}
	const path = "sensitive.work_items"
	changed := false
	if rejected {
		if s.sensitive != nil && len(s.sensitive.WorkItems) > 0 {
			s.sensitive.WorkItems = nil
			changed = true
		}
		if s.markWithheldLocked(path) {
			changed = true
		}
		if s.normalizeSensitiveLocked() {
			changed = true
		}
		if changed {
			s.bumpVersionLocked()
		}
		return IngestRedactionRejected
	}
	if s.clearWithheldLocked(path) {
		changed = true
	}
	if len(items) == 0 {
		if s.sensitive != nil && len(s.sensitive.WorkItems) > 0 {
			s.sensitive.WorkItems = nil
			changed = true
		}
		if s.normalizeSensitiveLocked() {
			changed = true
		}
		if changed {
			s.bumpVersionLocked()
		}
		return IngestAccepted
	}
	if s.sensitive == nil {
		s.sensitive = &Sensitive{}
		changed = true
	}
	cloned := append([]string(nil), items...)
	if !equalStrings(s.sensitive.WorkItems, cloned) {
		s.sensitive.WorkItems = cloned
		changed = true
	}
	if changed {
		s.bumpVersionLocked()
	}
	return IngestAccepted
}

// SetOperator redacts and stores the operator field.
func (s *Store) SetOperator(name string) IngestResult {
	rejected := name != "" && s.red.Reject(name)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone {
		return IngestGone
	}
	const path = "sensitive.operator"
	changed := false
	if rejected {
		if s.sensitive != nil && s.sensitive.Operator != "" {
			s.sensitive.Operator = ""
			changed = true
		}
		if s.markWithheldLocked(path) {
			changed = true
		}
		if s.normalizeSensitiveLocked() {
			changed = true
		}
		if changed {
			s.bumpVersionLocked()
		}
		return IngestRedactionRejected
	}
	if s.clearWithheldLocked(path) {
		changed = true
	}
	if name == "" {
		if s.sensitive != nil && s.sensitive.Operator != "" {
			s.sensitive.Operator = ""
			changed = true
		}
		if s.normalizeSensitiveLocked() {
			changed = true
		}
		if changed {
			s.bumpVersionLocked()
		}
		return IngestAccepted
	}
	if s.sensitive == nil {
		s.sensitive = &Sensitive{}
		changed = true
	}
	if s.sensitive.Operator != name {
		s.sensitive.Operator = name
		changed = true
	}
	if changed {
		s.bumpVersionLocked()
	}
	return IngestAccepted
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// RedactRuntimeForIngestion applies the detector set to the free-text runtime
// fields, clears rejected fields, records their paths in withheld, and
// returns the cleaned runtime block plus the rejected paths.
func (s *Store) RedactRuntimeForIngestion(rt Runtime) (Runtime, []string) {
	checks := []struct {
		path string
		val  *string
	}{
		{"runtime.harness", &rt.Harness},
		{"runtime.harness_version", &rt.HarnessVersion},
		{"runtime.model", &rt.Model},
		{"runtime.host", &rt.Host},
		{"runtime.started_at", &rt.StartedAt},
	}
	rejected := make(map[string]bool)
	present := make(map[string]bool)
	var rejectedPaths []string
	for _, c := range checks {
		if *c.val == "" {
			continue
		}
		present[c.path] = true
		if s.red.Reject(*c.val) {
			rejected[c.path] = true
			rejectedPaths = append(rejectedPaths, c.path)
			*c.val = ""
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for _, c := range checks {
		if rejected[c.path] {
			if s.clearRuntimeFieldLocked(c.path) {
				changed = true
			}
			if s.markWithheldLocked(c.path) {
				changed = true
			}
		} else if present[c.path] && !s.gone {
			if s.clearWithheldLocked(c.path) {
				changed = true
			}
		}
	}
	if changed {
		s.bumpVersionLocked()
	}
	return rt, rejectedPaths
}

func (s *Store) clearRuntimeFieldLocked(path string) bool {
	switch path {
	case "runtime.harness":
		if s.runtime.Harness != "" {
			s.runtime.Harness = ""
			return true
		}
	case "runtime.harness_version":
		if s.runtime.HarnessVersion != "" {
			s.runtime.HarnessVersion = ""
			return true
		}
	case "runtime.model":
		if s.runtime.Model != "" {
			s.runtime.Model = ""
			return true
		}
	case "runtime.host":
		if s.runtime.Host != "" {
			s.runtime.Host = ""
			return true
		}
	case "runtime.started_at":
		if s.runtime.StartedAt != "" {
			s.runtime.StartedAt = ""
			return true
		}
	}
	return false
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
		s.bumpVersionLocked()
	}
}

// ObserveProcess records a periodic process observation by PID and start time.
// Only confirmed absence or a start-time mismatch marks the agent gone; an
// unverifiable observation leaves the agent unknown rather than gone.
func (s *Store) ObserveProcess(obs ProcessObservation, observedStart string, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.applyProcessObservationLocked(obs, observedStart, at)
}

// ObserveProcessForIdentity applies a process observation only when the
// sampled (pid, expectedStart) still matches the store's current identity.
// A stale monitor sample for an old incarnation is ignored after re-attach.
func (s *Store) ObserveProcessForIdentity(pid int, expectedStart string, obs ProcessObservation, observedStart string, at time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone {
		return false
	}
	if s.pid != pid || s.expectedStart != expectedStart {
		return false
	}
	s.applyProcessObservationLocked(obs, observedStart, at)
	return true
}

func (s *Store) applyProcessObservationLocked(obs ProcessObservation, observedStart string, at time.Time) {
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
		s.bumpVersionLocked()
	}
}

// MarkRetentionExpired records that the endpoint's gone retention period has
// elapsed and the endpoint is retiring. Re-attach hellos are rejected after
// this point even if shutdown has not completed. It never retires an endpoint
// that has already left the gone state through an in-place re-attach.
func (s *Store) MarkRetentionExpired() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.gone {
		return
	}
	s.retired = true
}

func (s *Store) retentionElapsedLocked(now time.Time) bool {
	if s.retention <= 0 || s.goneAt.IsZero() {
		return false
	}
	return !now.Before(s.goneAt.Add(s.retention))
}

// RetentionExpired reports whether the retention period has elapsed.
func (s *Store) RetentionExpired() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.retentionExpiredLocked(s.now())
}

// RetentionExpiredAt reports whether the retention period has elapsed at now,
// including the actual deadline before a timer tick records retirement.
func (s *Store) RetentionExpiredAt(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.IsZero() {
		now = s.now()
	}
	return s.retentionExpiredLocked(now)
}

func (s *Store) retentionExpiredLocked(now time.Time) bool {
	if s.retired {
		return true
	}
	return s.gone && s.retentionElapsedLocked(now)
}

// ExpireRetention atomically retires the endpoint only if it is still gone and
// its actual retention deadline has elapsed. A re-attached endpoint is never
// retired by a stale expiry tick.
func (s *Store) ExpireRetention(now time.Time) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.gone {
		return time.Time{}, false
	}
	if now.IsZero() {
		now = s.now()
	}
	if s.retired || s.retentionElapsedLocked(now) {
		s.retired = true
		return s.goneAt, true
	}
	return s.goneAt, false
}

// ReattachResult reports the outcome of an atomic elastic re-attach attempt.
type ReattachResult int

const (
	// ReattachAccepted means the old gone identity was replaced in place.
	ReattachAccepted ReattachResult = iota
	// ReattachIdentityChanged means the store identity no longer matches the
	// identity sampled by the hello handler.
	ReattachIdentityChanged
	// ReattachRetentionExpired means the actual retention deadline elapsed or
	// retirement was already recorded.
	ReattachRetentionExpired
)

// TryResetForReattach atomically checks retirement, the actual gone deadline
// and the current identity against the sampled old identity, then resets the
// store to the newly verified live identity. Expiry and replacement are
// mutually exclusive under the store lock. The retention deadline is evaluated
// against the store clock sampled while holding the lock, not a timestamp
// sampled before process verification; at is the new process-start timestamp.
// The final now parameter is retained for caller compatibility and ignored.
func (s *Store) TryResetForReattach(oldPID int, oldStart string, newPID int, newStart string, at, now time.Time) ReattachResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retired {
		return ReattachRetentionExpired
	}
	if s.pid != oldPID || s.expectedStart != oldStart {
		return ReattachIdentityChanged
	}
	if s.gone && s.retentionElapsedLocked(s.now()) {
		s.retired = true
		return ReattachRetentionExpired
	}
	s.resetForReattachLocked(newPID, newStart, at)
	return ReattachAccepted
}

// ResetForReattach replaces the gone process identity with a freshly verified
// live identity in place. It clears gone state, process evidence,
// heartbeat/activity, progress, process-derived runtime and exit metadata, and
// all sensitive and withheld state. Configured harness and host fields are
// retained. Availability starts unknown until a fresh heartbeat arrives. It
// refuses when the endpoint is already retired or past its retention deadline.
// The retention deadline is evaluated against the store clock, not the process
// start timestamp in at, so a future at cannot expire retention early.
func (s *Store) ResetForReattach(pid int, start string, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retired {
		return
	}
	if s.gone && s.retentionElapsedLocked(s.now()) {
		s.retired = true
		return
	}
	s.resetForReattachLocked(pid, start, at)
}

func (s *Store) resetForReattachLocked(pid int, start string, at time.Time) {
	if start != "" && !s.validStartToken(start) {
		start = ""
	}
	if at.IsZero() {
		at = s.now()
	}
	harness := s.runtime.Harness
	if strings.TrimSpace(s.cfg.Harness) != "" {
		harness = s.cfg.Harness
	}
	host := s.runtime.Host
	if strings.TrimSpace(s.cfg.Host) != "" {
		host = s.cfg.Host
	}
	s.gone = false
	s.goneAt = time.Time{}
	s.pid = pid
	s.expectedStart = start
	s.observedStart = ""
	s.process = ProcessObservationUnknown
	s.startedAt = at
	s.heartbeatAt = time.Time{}
	s.reportedState = ""
	s.lastOutputAt = time.Time{}
	s.lastCPUChangeAt = time.Time{}
	s.outputBytes = 0
	s.cpuTicks = 0
	s.busySince = time.Time{}
	s.lastProgressAt = time.Time{}
	s.runtime = Runtime{
		Harness:   harness,
		Host:      host,
		PID:       pid,
		StartedAt: FormatTime(at),
	}
	s.progress = Progress{}
	s.adapterHello = false
	s.adapterAlive = false
	s.adapterPID = 0
	s.progressDeclared = false
	s.activityDeclared = false
	s.sensitive = nil
	s.withheld = make(map[string]struct{})
	s.withheldReason = ""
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
	s.avail = Availability{
		Effective: StateUnknown,
		Since:     FormatTime(at),
		Process:   ProcessUnknown,
	}
	s.bumpVersionLocked()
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
		s.goneTransitions++
		s.goneAt = at
		s.observerDown = false
		if s.externalSupervision || s.hasObserverConn {
			s.observerConnected = false
			s.hasObserverConn = true
		}
		s.process = ProcessObservationGone
		// Sensitive data is memory-only and is dropped at the moment the
		// agent is observed gone. Holders see only the withheld path.
		s.sensitive = nil
		s.withheld = map[string]struct{}{"sensitive": {}}
		s.withheldReason = "agent_gone"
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
		s.bumpVersionLocked()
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
		s.bumpVersionLocked()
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
	if s.expireObserverGraceLocked(at) {
		return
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
	s.expireObserverGraceLocked(now)
	holding := !s.gone && s.externalSupervision && s.observerDown
	if !s.gone && !holding {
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
	if holding {
		effective = s.avail.Effective
		since = s.avail.Since
		ev.HeartbeatAgeMS = s.avail.HeartbeatAgeMS
		ev.Process = s.avail.Process
		ev.HangSuspected = s.avail.HangSuspected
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
	progressNow := now
	if holding && !s.observerDownAt.IsZero() {
		progressNow = s.observerDownAt
	}
	if !s.lastProgressAt.IsZero() && !s.gone {
		age := progressNow.Sub(s.lastProgressAt)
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
	snap := Snapshot{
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
		Progress:       progress,
		Runtime:        rt,
		Sensitive:      cloneSensitive(s.sensitive),
		Withheld:       s.withheldListLocked(),
		WithheldReason: s.withheldReason,
	}
	if s.externalSupervision {
		snap.Supervision = "external"
		snap.Observation = s.observation
		snap.IdentitySource = s.identitySource
		if s.hasObserverConn {
			v := s.observerConnected
			snap.ObserverConnected = &v
		}
		if !s.observerLastSeenAt.IsZero() {
			snap.ObserverLastSeenAt = FormatTime(s.observerLastSeenAt)
		}
		if s.hasGeneration {
			v := s.generation
			snap.Generation = &v
		}
		snap.ObserverState = s.observerState
		if s.shimConnected != nil {
			v := *s.shimConnected
			snap.ShimConnected = &v
		}
		if s.shimMissing != nil {
			v := *s.shimMissing
			snap.ShimMissing = &v
		}
		if s.droppedEvents != nil {
			v := *s.droppedEvents
			snap.DroppedEvents = &v
		}
		restarts := s.harnessRestarts
		snap.HarnessRestarts = &restarts
	}
	if s.externalSupervision && s.observerControl != nil {
		snap.Observer = cloneObserver(s.observerControl)
	}
	return snap
}
