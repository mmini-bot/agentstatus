package hermes

import (
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/endpoint"
)

// IdentityReader supplies harness process identity and liveness. Tests inject
// a fake implementation to simulate token changes and dead processes.
type IdentityReader interface {
	StartToken(pid int) (string, error)
	Alive(pid int) bool
}

// ExitWatcher is an optional capability of an IdentityReader that can block
// on a process handle (Windows WaitForSingleObject) and report an observed
// exit immediately. Readers without it are checked by the 1 s poll loop.
type ExitWatcher interface {
	WaitExit(pid int, startToken string, stop <-chan struct{}) bool
}

// OSIdentityReader uses the existing sidecar process identity functions.
type OSIdentityReader struct{}

func (OSIdentityReader) StartToken(pid int) (string, error) {
	return adapter.ProcessStartTime(pid)
}

func (OSIdentityReader) Alive(pid int) bool {
	return adapter.PIDAlive(pid)
}

// AttachIdentity is the verified harness identity tuple carried by hello.
type AttachIdentity struct {
	PID        int
	StartToken string
	StartedAt  time.Time
}

func (i AttachIdentity) sameProcess(other AttachIdentity) bool {
	return i.PID == other.PID && i.StartToken == other.StartToken
}

func persistedIdentityFor(id AttachIdentity) *PersistedIdentity {
	return &PersistedIdentity{
		PID:        id.PID,
		StartToken: id.StartToken,
		StartedAt:  endpoint.FormatTime(id.StartedAt),
	}
}

func parsePersistedStartedAt(value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, nil
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("malformed persisted started_at %q: %w", value, err)
	}
	return parsed, nil
}

type attachBinding struct {
	Identity     AttachIdentity
	Source       string
	Corroborated bool
	// supervisorDerived records that Identity was discovered through the
	// native supervisor and has not yet been directly verified by a same-PID
	// shim connection. It gates only the initial descendant admission.
	supervisorDerived bool
	// acceptedDescendant is the pid and start token of the single descendant
	// shim process accepted for a supervisor-bound wrapper. It is recorded on
	// first descendant admission and persists across shim disconnects until
	// the binding exits or is replaced; only this exact process may reconnect.
	acceptedDescendant *AttachIdentity
}

type attachExitNotice struct {
	Identity AttachIdentity
	At       time.Time
	Via      string
}

type bindOutcome int

const (
	bindNew bindOutcome = iota
	bindReconnect
	bindUpgrade
	bindConflict
	bindReplaced
	bindPersistFailed
	bindInvalidState
	bindSkipped
)

type attachSnapshot struct {
	ObserverID       string
	Instance         string
	Generation       int64
	Bound            *attachBinding
	Conflict         bool
	ShimConnected    bool
	ShimSession      string
	LastShimEventAt  time.Time
	EventsStale      bool
	ShimSeq          int64
	HasShimSeq       bool
	DroppedEvents    int64
	EventsStaleAfter time.Duration
}

type attachCore struct {
	mu   sync.Mutex
	log  *slog.Logger
	now  func() time.Time
	read IdentityReader

	statePath          string
	persist            func(ObserverStateFile) error
	parentOf           func(int) (int, error)
	observerID         string
	instance           string
	observerPID        int
	observerStart      string
	generation         int64
	lastIdentity       *PersistedIdentity
	acceptedDescendant *PersistedIdentity
	bound              *attachBinding
	conflict           bool
	sessionSeq         int64
	shimConnected      bool
	shimSession        string
	shimConnID         uint64
	shimConnIdentity   AttachIdentity // bound identity attributed to the connection
	shimPeerIdentity   AttachIdentity // actual verified shim process identity
	lastShimEventAt    time.Time
	shimSeq            int64
	hasShimSeq         bool
	droppedEvents      int64
	eventsStaleAfter   time.Duration
	exitNotices        []attachExitNotice
	notify             func()
}

func newAttachCore(cfg *AttachConfig, log *slog.Logger, state ObserverStateFile) (*attachCore, error) {
	if log == nil {
		log = slog.Default()
	}
	instance, err := randomHexBytes(16)
	if err != nil {
		return nil, fmt.Errorf("hermes attach: generating observer instance: %w", err)
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	reader := cfg.IdentityReader
	if reader == nil {
		reader = OSIdentityReader{}
	}
	startToken, err := adapter.ProcessStartTime(osGetpid())
	if err != nil {
		return nil, fmt.Errorf("hermes attach: reading observer start token: %w", err)
	}
	staleAfter := cfg.EventsStaleAfter
	if staleAfter <= 0 {
		staleAfter = 15 * time.Second
	}
	statePath := cfg.statePath()
	parentOf := cfg.testParentOf
	if parentOf == nil {
		if launchd, ok := cfg.Supervisor.(*LaunchdSupervisorReader); ok && launchd.ParentOf != nil {
			parentOf = launchd.ParentOf
		}
	}
	if parentOf == nil {
		parentOf = readParentPID
	}
	c := &attachCore{
		log:                log,
		now:                nowFn,
		read:               reader,
		statePath:          statePath,
		parentOf:           parentOf,
		observerID:         state.ObserverID,
		instance:           instance,
		observerPID:        osGetpid(),
		observerStart:      startToken,
		generation:         state.Generation,
		lastIdentity:       state.LastIdentity,
		acceptedDescendant: state.AcceptedDescendant,
		eventsStaleAfter:   staleAfter,
		notify:             cfg.Notify,
	}
	c.persist = func(st ObserverStateFile) error {
		return writeObserverState(c.statePath, st)
	}
	return c, nil
}

func (c *attachCore) notifyChange() {
	if c.notify != nil {
		c.notify()
	}
}

func (c *attachCore) persistState(generation int64, last, accepted *PersistedIdentity) error {
	return c.persist(ObserverStateFile{
		ObserverID:         c.observerID,
		Generation:         generation,
		LastIdentity:       last,
		AcceptedDescendant: accepted,
	})
}

func (c *attachCore) liveLocked(b AttachIdentity) bool {
	tok, err := c.read.StartToken(b.PID)
	if err != nil || tok == "" || tok != b.StartToken {
		return false
	}
	return c.read.Alive(b.PID)
}

// captureShimIdentity records T0 immediately after OS peer credentials are
// obtained and before the shim_hello line is read.
func (c *attachCore) captureShimIdentity(pid int) (string, bool) {
	t0, err := c.read.StartToken(pid)
	if err != nil || t0 == "" {
		return "", false
	}
	if !c.read.Alive(pid) {
		return "", false
	}
	return t0, true
}

// confirmShimIdentity compares T1 after validating shim_hello with T0.
func (c *attachCore) confirmShimIdentity(pid int, t0 string) bool {
	if t0 == "" {
		return false
	}
	t1, err := c.read.StartToken(pid)
	if err != nil || t1 == "" || t1 != t0 {
		return false
	}
	return c.read.Alive(pid)
}

// verifyShimIdentity runs the double start-token read required before binding.
func (c *attachCore) verifyShimIdentity(pid int) (string, bool) {
	t0, ok := c.captureShimIdentity(pid)
	if !ok || !c.confirmShimIdentity(pid, t0) {
		return "", false
	}
	return t0, true
}

type shimInstall struct {
	connID        uint64
	nonce         string
	now           time.Time
	corroborated  bool
	reset         func()
	noteConnected func()
}

// admitShimLocked applies admission, optional connection install and optional
// event reset in one critical section. Persistence is checked before any
// generation or binding is published, so a failed write cannot make an
// unpersisted generation visible.
func (c *attachCore) admitShimLocked(id AttachIdentity, source string, install *shimInstall) (bindOutcome, uint64, bool) {
	corroborated := false
	if install != nil {
		corroborated = install.corroborated
	}
	var outcome bindOutcome
	resetCounters := false
	if c.bound == nil {
		restored := c.lastIdentity != nil &&
			c.lastIdentity.PID == id.PID &&
			c.lastIdentity.StartToken == id.StartToken
		if restored {
			// The same surviving harness was persisted before an observer
			// restart. Reuse the persisted start time so the endpoint sees a
			// stable agent_started_at for the same identity, and re-attach
			// without bumping the generation.
			started, err := parsePersistedStartedAt(c.lastIdentity.StartedAt)
			if err != nil {
				c.log.Error("observer state has an invalid persisted started_at; refusing binding", "error", err)
				return bindInvalidState, 0, false
			}
			if !started.IsZero() {
				id.StartedAt = started
			} else {
				// Legacy state written before StartedAt was persisted has an
				// unknown start time. Do not invent a new bind time: omit
				// agent_started_at so an endpoint that already fixed a value
				// keeps it, and leave the persisted value unknown for later
				// restarts.
				id.StartedAt = time.Time{}
			}
			c.bound = &attachBinding{
				Identity: id, Source: source, Corroborated: corroborated,
				supervisorDerived: source == "supervisor",
			}
			if c.acceptedDescendant != nil &&
				c.acceptedDescendant.PID != id.PID &&
				c.acceptedDescendant.StartToken != "" {
				accepted := AttachIdentity{
					PID:        c.acceptedDescendant.PID,
					StartToken: c.acceptedDescendant.StartToken,
				}
				c.bound.acceptedDescendant = &accepted
			}
			c.conflict = false
			outcome = bindNew
			resetCounters = true
		} else {
			newGeneration := c.generation + 1
			newLast := persistedIdentityFor(id)
			if err := c.persistState(newGeneration, newLast, nil); err != nil {
				c.log.Warn("observer state persist failed; refusing binding", "error", err)
				return bindPersistFailed, 0, false
			}
			c.generation = newGeneration
			c.lastIdentity = newLast
			c.acceptedDescendant = nil
			c.bound = &attachBinding{
				Identity: id, Source: source, Corroborated: corroborated,
				supervisorDerived: source == "supervisor",
			}
			c.conflict = false
			outcome = bindNew
			resetCounters = true
		}
	} else {
		cur := c.bound.Identity
		if cur.sameProcess(id) {
			if c.bound.Source == "supervisor" && (source == "peer_cred" || source == "token") {
				// A same-identity shim upgrades the source in-session without a
				// new generation: the monitored identity did not change.
				c.bound.Source = source
				c.bound.Corroborated = corroborated
				// A directly verified equal-PID shim consumes the initial
				// supervisor descendant exception; later descendants are conflicts.
				c.bound.supervisorDerived = false
				outcome = bindUpgrade
			} else {
				if install != nil {
					c.bound.Corroborated = corroborated
				}
				outcome = bindReconnect
			}
		} else if c.bound.acceptedDescendant != nil && id.sameProcess(*c.bound.acceptedDescendant) && c.liveLocked(cur) {
			// The accepted descendant reconnected after a shim disconnect.
			// Keep the bound wrapper identity and accepted association; this
			// is the same-H reconnect path without a new hello or generation.
			// A dead bound wrapper takes the normal dead-binding replacement
			// path below instead of keeping a dead identity bound.
			if c.bound.Source == "supervisor" && c.bound.supervisorDerived &&
				(source == "peer_cred" || source == "token") {
				// The accepted descendant was restored from persisted state
				// after an observer restart. Its verified connection upgrades
				// the supervisor-derived binding to the direct source without
				// changing the bound wrapper identity or generation.
				c.bound.Source = source
				c.bound.Corroborated = corroborated
				c.bound.supervisorDerived = false
			} else if install != nil {
				c.bound.Corroborated = corroborated
			}
			outcome = bindReconnect
		} else if c.bound.acceptedDescendant != nil && id.PID == c.bound.acceptedDescendant.PID && c.liveLocked(cur) {
			// PID reuse of the accepted descendant while the bound wrapper is
			// still live: same pid with a different start token is a different
			// process and must not replace the live binding. If the bound
			// wrapper is dead, fall through to dead-binding replacement.
			c.conflict = true
			return bindConflict, 0, false
		} else if c.bound.Source == "supervisor" && c.bound.supervisorDerived &&
			c.bound.acceptedDescendant == nil && source == "peer_cred" &&
			c.liveLocked(cur) && c.descendantOfBoundLocked(id) {
			// Supervisor discovery can bind a launcher/wrapper process whose
			// child is the harness that owns the shim. Keep the bound wrapper
			// identity and attach the verified descendant shim to it. The
			// first shim connection upgrades the reported source and records
			// the single accepted descendant for later same-H reconnects.
			accepted := id
			persistedAccepted := &PersistedIdentity{PID: id.PID, StartToken: id.StartToken}
			last := c.lastIdentity
			if last == nil {
				last = persistedIdentityFor(cur)
			}
			if err := c.persistState(c.generation, last, persistedAccepted); err != nil {
				c.log.Warn("observer state persist failed; refusing descendant acceptance", "error", err)
				return bindPersistFailed, 0, false
			}
			c.acceptedDescendant = persistedAccepted
			c.bound.acceptedDescendant = &accepted
			c.bound.Source = "peer_cred"
			c.bound.Corroborated = corroborated
			c.bound.supervisorDerived = false
			outcome = bindUpgrade
		} else if c.liveLocked(cur) {
			c.conflict = true
			return bindConflict, 0, false
		} else {
			newGeneration := c.generation + 2
			newLast := persistedIdentityFor(id)
			if err := c.persistState(newGeneration, newLast, nil); err != nil {
				c.log.Warn("observer state persist failed; refusing replacement", "error", err)
				return bindPersistFailed, 0, false
			}
			now := c.now()
			old := *c.bound
			c.exitNotices = append(c.exitNotices, attachExitNotice{Identity: old.Identity, At: now, Via: "poll"})
			c.generation = newGeneration
			c.lastIdentity = newLast
			c.acceptedDescendant = nil
			c.bound = &attachBinding{
				Identity: id, Source: source, Corroborated: corroborated,
				supervisorDerived: source == "supervisor",
			}
			c.conflict = false
			outcome = bindReplaced
			resetCounters = true
		}
	}
	if resetCounters {
		c.shimSeq = 0
		c.hasShimSeq = false
		c.droppedEvents = 0
	}
	var oldID uint64
	var hadOld bool
	if install != nil {
		oldID, hadOld = c.shimConnID, c.shimConnID != 0
		c.shimConnID = install.connID
		c.shimSession = install.nonce
		c.shimConnected = true
		c.shimConnIdentity = c.bound.Identity
		c.shimPeerIdentity = id
		c.lastShimEventAt = install.now
		if install.reset != nil && (outcome == bindNew || outcome == bindReplaced) {
			install.reset()
		}
		if install.noteConnected != nil {
			install.noteConnected()
		}
	}
	return outcome, oldID, hadOld
}

// descendantOfBoundLocked reports whether candidate is a bounded parent-pid
// descendant of the currently bound supervisor-discovered process. Equal PIDs
// are handled by sameProcess before this check so a PID-reuse token change is
// never treated as an alias.
func (c *attachCore) descendantOfBoundLocked(candidate AttachIdentity) bool {
	if c.bound == nil {
		return false
	}
	boundPID := c.bound.Identity.PID
	if candidate.PID <= 0 || candidate.PID == boundPID {
		return false
	}
	parentOf := c.parentOf
	if parentOf == nil {
		parentOf = readParentPID
	}
	ok, err := IsDescendantWithin(candidate.PID, boundPID, parentOf, maxDescendantHops)
	if err != nil {
		c.log.Debug("descendant check failed; treating shim identity as unrelated",
			"peer_pid", candidate.PID, "bound_pid", boundPID, "error", err)
		return false
	}
	return ok
}

func (c *attachCore) admitShimIdentity(id AttachIdentity, source string) bindOutcome {
	c.mu.Lock()
	outcome, _, _ := c.admitShimLocked(id, source, nil)
	c.mu.Unlock()
	return outcome
}

func (c *attachCore) admitShimConnection(id AttachIdentity, source string, connID uint64, nonce string, now time.Time, reset func(), noteConnected func()) (bindOutcome, uint64, bool) {
	return c.admitShimConnectionCorroborated(id, source, connID, nonce, now, false, reset, noteConnected)
}

func (c *attachCore) admitShimConnectionCorroborated(id AttachIdentity, source string, connID uint64, nonce string, now time.Time, corroborated bool, reset func(), noteConnected func()) (bindOutcome, uint64, bool) {
	c.mu.Lock()
	outcome, oldID, hadOld := c.admitShimLocked(id, source, &shimInstall{
		connID:        connID,
		nonce:         nonce,
		now:           now,
		corroborated:  corroborated,
		reset:         reset,
		noteConnected: noteConnected,
	})
	c.mu.Unlock()
	return outcome, oldID, hadOld
}

// bindSupervisor binds a live identity learned from the supervisor source
// without requiring the observer to be unbound. Production discovery uses
// admitSupervisorIfUnbound.
func (c *attachCore) bindSupervisor(id AttachIdentity) bindOutcome {
	return c.admitShimIdentity(id, "supervisor")
}

// admitSupervisorIfUnbound binds a supervisor-discovered identity only while
// no identity is bound, so a concurrent shim bind cannot be replaced or
// turned into a conflict by a stale supervisor scan. reset runs under the core
// lock on a new binding, matching the shim admission path.
func (c *attachCore) admitSupervisorIfUnbound(id AttachIdentity, reset func()) bindOutcome {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.admitSupervisorIfUnboundLocked(id, reset)
}

// admitSupervisorIfUnboundAtGeneration binds a supervisor-discovered identity
// only while no identity is bound and the observer generation still matches
// the generation observed when the scan started. A shim that binds and exits
// mid-scan advances the generation, so its stale scan cannot admit an old
// candidate after the intervening identity change.
func (c *attachCore) admitSupervisorIfUnboundAtGeneration(id AttachIdentity, expectedGeneration int64, reset func()) bindOutcome {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.generation != expectedGeneration {
		return bindSkipped
	}
	return c.admitSupervisorIfUnboundLocked(id, reset)
}

func (c *attachCore) admitSupervisorIfUnboundLocked(id AttachIdentity, reset func()) bindOutcome {
	if c.bound != nil {
		return bindSkipped
	}
	outcome, _, _ := c.admitShimLocked(id, "supervisor", nil)
	if (outcome == bindNew || outcome == bindReplaced) && reset != nil {
		reset()
	}
	return outcome
}

func (c *attachCore) pollExitAndReset(now time.Time, reset func(), onShimDisconnected ...func()) (bool, uint64) {
	c.mu.Lock()
	if c.bound == nil {
		c.mu.Unlock()
		return false, 0
	}
	cur := c.bound.Identity
	if c.liveLocked(cur) {
		c.mu.Unlock()
		return false, 0
	}
	newLast := c.lastIdentity
	if newLast == nil || newLast.PID != cur.PID || newLast.StartToken != cur.StartToken {
		newLast = persistedIdentityFor(cur)
	} else if !cur.StartedAt.IsZero() && newLast.StartedAt != endpoint.FormatTime(cur.StartedAt) {
		updated := *newLast
		updated.StartedAt = endpoint.FormatTime(cur.StartedAt)
		newLast = &updated
	}
	newGeneration := c.generation + 1
	if err := c.persistState(newGeneration, newLast, nil); err != nil {
		c.log.Warn("observer state persist failed; deferring exit publication", "error", err)
		c.mu.Unlock()
		return false, 0
	}
	activeID := c.shimConnID
	activeIdentity := c.shimConnIdentity
	activeShimCurrent := activeID != 0 && activeIdentity.sameProcess(cur)
	c.exitNotices = append(c.exitNotices, attachExitNotice{Identity: cur, At: now, Via: "poll"})
	c.generation = newGeneration
	c.lastIdentity = newLast
	c.acceptedDescendant = nil
	c.bound = nil
	c.conflict = false
	c.shimConnected = false
	c.shimSession = ""
	c.shimConnID = 0
	c.shimConnIdentity = AttachIdentity{}
	c.shimPeerIdentity = AttachIdentity{}
	c.shimSeq = 0
	c.hasShimSeq = false
	c.droppedEvents = 0
	if reset != nil {
		reset()
	}
	if activeShimCurrent {
		for _, fn := range onShimDisconnected {
			if fn != nil {
				fn()
			}
		}
	}
	c.mu.Unlock()
	c.notifyChange()
	return true, activeID
}

func (c *attachCore) pollExit(now time.Time) bool {
	exited, _ := c.pollExitAndReset(now, nil)
	return exited
}

func (c *attachCore) setShimConnection(connID uint64, nonce string, now time.Time) (oldID uint64, hadOld bool) {
	c.mu.Lock()
	oldID, hadOld = c.shimConnID, c.shimConnID != 0
	c.shimConnID = connID
	c.shimSession = nonce
	c.shimConnected = true
	if c.bound != nil {
		c.shimConnIdentity = c.bound.Identity
		if c.bound.acceptedDescendant != nil {
			c.shimPeerIdentity = *c.bound.acceptedDescendant
		} else {
			c.shimPeerIdentity = c.bound.Identity
		}
	} else {
		c.shimConnIdentity = AttachIdentity{}
		c.shimPeerIdentity = AttachIdentity{}
	}
	c.lastShimEventAt = now
	c.mu.Unlock()
	return oldID, hadOld
}

func (c *attachCore) shimDisconnected(connID uint64) bool {
	c.mu.Lock()
	ok := c.disconnectShimLocked(connID, c.shimConnIdentity, nil)
	c.mu.Unlock()
	if ok {
		c.notifyChange()
	}
	return ok
}

// disconnectShim clears the active shim connection only when connID still
// names the current connection and that connection's identity matches the
// current bound identity. onDisconnected runs inside the same critical
// section so an old disconnect cannot clear sidecar state after a newer
// connection has been installed.
func (c *attachCore) disconnectShim(connID uint64, identity AttachIdentity, onDisconnected func()) bool {
	c.mu.Lock()
	ok := c.disconnectShimLocked(connID, identity, onDisconnected)
	c.mu.Unlock()
	if ok {
		c.notifyChange()
	}
	return ok
}

func (c *attachCore) disconnectShimLocked(connID uint64, identity AttachIdentity, onDisconnected func()) bool {
	if c.shimConnID != connID || c.bound == nil ||
		!c.shimConnIdentity.sameProcess(c.bound.Identity) ||
		(!identity.sameProcess(c.shimPeerIdentity) && !identity.sameProcess(c.shimConnIdentity)) {
		return false
	}
	c.shimConnID = 0
	c.shimSession = ""
	c.shimConnected = false
	c.shimConnIdentity = AttachIdentity{}
	c.shimPeerIdentity = AttachIdentity{}
	if onDisconnected != nil {
		onDisconnected()
	}
	return true
}

func (c *attachCore) isActiveShim(connID uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.shimConnID == connID && c.bound != nil && c.shimConnIdentity.sameProcess(c.bound.Identity)
}

func (c *attachCore) activeShimConnID() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.shimConnID
}

func (c *attachCore) noteShimPing(connID uint64, seq int64, dropped int64, now time.Time) {
	c.mu.Lock()
	if c.shimConnID != connID || c.bound == nil || !c.shimConnIdentity.sameProcess(c.bound.Identity) {
		c.mu.Unlock()
		return
	}
	c.lastShimEventAt = now
	c.shimSeq = seq
	c.hasShimSeq = true
	if dropped > c.droppedEvents {
		c.droppedEvents = dropped
	}
	c.mu.Unlock()
}

// commitShimEvent fences one shim event commit to the active connection and
// its bound identity. fn runs while the binding cannot change.
func (c *attachCore) commitShimEvent(connID uint64, now time.Time, refreshActivity bool, fn func()) bool {
	c.mu.Lock()
	if c.bound == nil || c.shimConnID != connID || !c.shimConnIdentity.sameProcess(c.bound.Identity) {
		c.mu.Unlock()
		return false
	}
	if refreshActivity {
		c.lastShimEventAt = now
	}
	if fn != nil {
		fn()
	}
	c.mu.Unlock()
	return true
}

func (c *attachCore) noteShimEvent(connID uint64, now time.Time) {
	c.mu.Lock()
	if c.shimConnID == connID && c.bound != nil && c.shimConnIdentity.sameProcess(c.bound.Identity) {
		c.lastShimEventAt = now
	}
	c.mu.Unlock()
}

func (c *attachCore) takeExitNotices() []attachExitNotice {
	c.mu.Lock()
	if len(c.exitNotices) == 0 {
		c.mu.Unlock()
		return nil
	}
	out := append([]attachExitNotice(nil), c.exitNotices...)
	c.exitNotices = nil
	c.mu.Unlock()
	return out
}

// consumeExitForOrClose atomically consumes a pending exit notice for identity,
// or runs closeFn under the core lock when none is pending. Running closeFn
// under the lock closes the race where a poll exit is queued between checking
// the binding and closing the pinned endpoint session.
func (c *attachCore) consumeExitForOrClose(identity AttachIdentity, closeFn func()) (attachExitNotice, bool) {
	c.mu.Lock()
	for i, notice := range c.exitNotices {
		if notice.Identity.sameProcess(identity) {
			out := notice
			c.exitNotices = append(c.exitNotices[:i], c.exitNotices[i+1:]...)
			c.mu.Unlock()
			return out, true
		}
	}
	if closeFn != nil {
		closeFn()
	}
	c.mu.Unlock()
	return attachExitNotice{}, false
}

func (c *attachCore) nextSessionSeq() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sessionSeq++
	return c.sessionSeq
}

// withPinnedSnapshot runs fn under the core lock only when the current binding
// still matches the endpoint session's pinned identity.
func (c *attachCore) withPinnedSnapshot(pinned AttachIdentity, fn func(attachSnapshot)) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.bound == nil || !c.bound.Identity.sameProcess(pinned) {
		return false
	}
	fn(c.snapshotLocked())
	return true
}

func (c *attachCore) snapshotLocked() attachSnapshot {
	s := attachSnapshot{
		ObserverID:       c.observerID,
		Instance:         c.instance,
		Generation:       c.generation,
		Conflict:         c.conflict,
		ShimConnected:    c.shimConnected,
		ShimSession:      c.shimSession,
		LastShimEventAt:  c.lastShimEventAt,
		ShimSeq:          c.shimSeq,
		HasShimSeq:       c.hasShimSeq,
		DroppedEvents:    c.droppedEvents,
		EventsStaleAfter: c.eventsStaleAfter,
	}
	if c.bound != nil {
		b := *c.bound
		s.Bound = &b
	}
	if c.shimConnected && !c.lastShimEventAt.IsZero() {
		s.EventsStale = c.now().Sub(c.lastShimEventAt) > c.eventsStaleAfter
	}
	return s
}

func (c *attachCore) snapshot() attachSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.snapshotLocked()
}

// tests find these helpers convenient without depending on os directly.
var osGetpid = func() int { return currentPID() }
