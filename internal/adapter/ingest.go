package adapter

import (
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
)

// IngestConfig configures the shared adapter ingestion validator.
type IngestConfig struct {
	Store *endpoint.Store
	// AgentPID and AgentStart describe an optional pre-registered agent
	// identity, as supplied by an endpoint's configuration.
	AgentPID   int
	AgentStart string
	// StartedAtFixed reports whether a persisted non-zero process start time
	// is already authoritative.
	StartedAtFixed bool
	// ReattachOnGone enables elastic static re-attach: a new verified live
	// process identity may replace a gone identity during gone retention.
	ReattachOnGone bool
	// ObserverGrace bounds external-supervision observer-down grace. Zero
	// selects endpoint.DefaultObserverGrace.
	ObserverGrace time.Duration
}

// Ingest validates adapter messages against an endpoint store and applies
// accepted values. It is the validator shared by the real endpoint ingestion
// path and adapter-check, so both produce the same verdict.
type Ingest struct {
	mu       sync.Mutex
	store    *endpoint.Store
	cfgPID   int
	cfgStart string

	adapterGen     uint64
	startedAtFixed bool
	reattachOnGone bool
	observerGrace  time.Duration

	// checkProcess is an optional test hook replacing CheckProcess.
	checkProcess func(pid int, expectedStart string) (endpoint.ProcessObservation, string)
}

// NewIngest creates a shared ingestion validator for store.
func NewIngest(cfg IngestConfig) *Ingest {
	// Re-attachment is only valid for an unbound elastic endpoint. Explicit
	// configured identity fields pin the endpoint even if the caller also set
	// ReattachOnGone.
	reattach := cfg.ReattachOnGone &&
		cfg.AgentPID == 0 && strings.TrimSpace(cfg.AgentStart) == ""
	grace := cfg.ObserverGrace
	if grace <= 0 {
		grace = endpoint.DefaultObserverGrace
	}
	return &Ingest{
		store:          cfg.Store,
		cfgPID:         cfg.AgentPID,
		cfgStart:       cfg.AgentStart,
		startedAtFixed: cfg.StartedAtFixed,
		reattachOnGone: reattach,
		observerGrace:  grace,
		checkProcess:   CheckProcess,
	}
}

func (v *Ingest) observeProcess(pid int, expectedStart string) (endpoint.ProcessObservation, string) {
	if v.checkProcess != nil {
		return v.checkProcess(pid, expectedStart)
	}
	return CheckProcess(pid, expectedStart)
}

func (v *Ingest) currentAdapter(peer Peer) bool {
	if peer.Generation != 0 {
		return peer.Generation == v.adapterGen
	}
	pid := v.store.AdapterPID()
	return pid == 0 || pid == peer.PID
}

// redactedField pairs one incoming string field path with its value. The value
// is checked only for a detector match and is never retained or logged.
type redactedField struct {
	path  string
	value string
}

// rejectRedacted rejects the message when any incoming string field matches
// the active detector set. Every matching path is recorded in withheld without
// retaining the rejected value.
func (v *Ingest) rejectRedacted(fields []redactedField) error {
	var paths []string
	seen := make(map[string]bool)
	for _, field := range fields {
		if field.value == "" || seen[field.path] {
			continue
		}
		if v.store.RedactionReject(field.value) {
			seen[field.path] = true
			paths = append(paths, field.path)
		}
	}
	if len(paths) == 0 {
		return nil
	}
	for _, path := range paths {
		v.store.RecordWithheld(path)
	}
	return &RejectError{Rejected: paths, Reason: "redaction"}
}

func (v *Ingest) clearHelloWithheld(msg *Hello) {
	if msg.Adapter != "" {
		v.store.ClearWithheld("adapter")
	}
	if msg.Version != "" {
		v.store.ClearWithheld("hello.version")
	}
	if len(msg.Signals) > 0 {
		v.store.ClearWithheld("signals")
	}
	if msg.AgentStart != "" {
		v.store.ClearWithheld("hello.agent_start")
	}
	if msg.AgentStartedAt != "" {
		v.store.ClearWithheld("hello.agent_started_at")
	}
}

func (v *Ingest) acceptHello(peer Peer, msg *Hello, at time.Time, prevPID int, prevStart string) {
	v.clearHelloWithheld(msg)
	external := msg.Supervision == "external"
	if external {
		v.store.ClearExternalObserverDown()
	} else {
		// A parent-mode hello is an accepted mode transition: drop every
		// attach-mode field, grace timer and observer control object so nothing
		// leaks into the parent session.
		v.store.ClearExternalMode()
	}
	v.store.SetAdapterHello(peer.PID, msg.Signals, at)
	v.adapterGen = peer.Generation
	if external {
		v.store.SetExternalHello(msg.IdentitySource, msg.Generation, at, prevPID, prevStart)
	}
}

// OnAdapterHello implements MessageSink.
func (v *Ingest) OnAdapterHello(peer Peer, msg *Hello, at time.Time) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	fields := []redactedField{
		{path: "adapter", value: msg.Adapter},
		{path: "hello.version", value: msg.Version},
		{path: "hello.agent_start", value: msg.AgentStart},
		{path: "hello.agent_started_at", value: msg.AgentStartedAt},
	}
	for _, sig := range msg.Signals {
		fields = append(fields, redactedField{path: "signals", value: sig})
	}
	if err := v.rejectRedacted(fields); err != nil {
		return err
	}
	if msg.AgentStart != "" {
		if !v.store.ValidStartToken(msg.AgentStart) {
			return &RejectError{Rejected: []string{"hello.agent_start"}, Reason: "invalid start token"}
		}
	}
	var helloStarted time.Time
	if msg.AgentStartedAt != "" {
		parsed, err := time.Parse(time.RFC3339, msg.AgentStartedAt)
		if err != nil {
			return &RejectError{Rejected: []string{"hello.agent_started_at"}, Reason: "must be an RFC3339 timestamp"}
		}
		helloStarted = parsed
	}
	external := msg.Supervision == "external"
	if external && (msg.ObserverPIDSet || msg.ObserverPID != 0) {
		if msg.ObserverPID <= 0 || msg.ObserverPID != peer.PID {
			return &RejectError{Rejected: []string{"hello.observer_pid"}, Reason: "observer_pid does not match peer"}
		}
		if msg.ObserverStartToken == "" || !v.store.ValidStartToken(msg.ObserverStartToken) {
			return &RejectError{Rejected: []string{"hello.observer_start_token"}, Reason: "cannot verify observer process identity"}
		}
		obs, observed := v.observeProcess(msg.ObserverPID, msg.ObserverStartToken)
		if obs != endpoint.ProcessObservationAlive || observed == "" || observed != msg.ObserverStartToken {
			return &RejectError{Rejected: []string{"hello.observer_start_token"}, Reason: "cannot verify observer process identity"}
		}
	}
	curPID, curStart := v.store.ProcessIdentity()
	prevPID, prevStart := curPID, curStart
	cfgPID := v.cfgPID
	monitoredPID, monitoredStart := curPID, curStart
	if monitoredPID == 0 && cfgPID > 0 {
		monitoredPID = cfgPID
	}
	if monitoredStart == "" && strings.TrimSpace(v.cfgStart) != "" {
		monitoredStart = v.cfgStart
	}
	reqPID, reqStart := msg.AgentPID, msg.AgentStart
	if reqPID < 0 {
		return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "must not be negative"}
	}
	gone, _ := v.store.IsGone()
	if gone && v.store.RetentionExpiredAt(at) {
		return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "re-attach not allowed after retention expired"}
	}
	reattachOnGone := v.reattachOnGone
	pinned := cfgPID > 0 || strings.TrimSpace(v.cfgStart) != ""
	if external && !pinned {
		// Attach mode auto-enables elasticity only for an unbound endpoint;
		// explicit configured PID or start-token pins always win.
		reattachOnGone = true
	}

	if external {
		// Configured registration pins are enforced independently of attach-mode
		// elasticity or conflict fencing.
		if cfgPID > 0 && reqPID > 0 && reqPID != cfgPID {
			if gone {
				return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "re-attach not allowed for pinned agent identity"}
			}
			return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "agent_pid does not match registration"}
		}
		if strings.TrimSpace(v.cfgStart) != "" && reqStart != "" && reqStart != v.cfgStart {
			if gone {
				return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "re-attach not allowed for pinned agent identity"}
			}
			return &RejectError{Rejected: []string{"hello.agent_start"}, Reason: "agent_start does not match monitored process"}
		}
		differs := curPID > 0 && reqPID > 0 &&
			(reqPID != curPID || (reqStart != "" && curStart != "" && reqStart != curStart))
		if v.store.AdapterConnected() && !differs {
			live := true
			if curPID > 0 {
				obs, observed := v.observeProcess(curPID, curStart)
				live = obs == endpoint.ProcessObservationAlive &&
					(curStart == "" || (observed != "" && observed == curStart))
			}
			if live {
				return &RejectError{Rejected: []string{"hello"}, Reason: "duplicate hello"}
			}
		}
		if differs {
			// An observer assertion (including exit_observed) never substitutes
			// for the live-process and start-token check of the old identity.
			obsOld, oldObserved := v.observeProcess(curPID, curStart)
			oldLive := obsOld == endpoint.ProcessObservationAlive &&
				(curStart == "" || (oldObserved != "" && oldObserved == curStart))
			if oldLive {
				return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "identity_conflict"}
			}
			if !reattachOnGone {
				if gone {
					return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "re-attach not allowed for pinned agent identity"}
				}
				// Pinned endpoints fall through to the existing mismatch checks
				// below instead of taking the elastic replacement branch.
			} else {
				obsNew, observedNew := v.observeProcess(reqPID, "")
				switch obsNew {
				case endpoint.ProcessObservationGone:
					return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "new agent process is not alive for re-attach"}
				case endpoint.ProcessObservationAlive:
					if observedNew == "" {
						return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "cannot verify agent process identity"}
					}
					if reqStart != "" && reqStart != observedNew {
						return &RejectError{Rejected: []string{"hello.agent_start"}, Reason: "agent_start does not match process"}
					}
					started := at
					if !helloStarted.IsZero() {
						started = helloStarted
					}
					switch v.store.TryResetForReattach(curPID, curStart, reqPID, observedNew, started, time.Time{}) {
					case endpoint.ReattachRetentionExpired:
						return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "re-attach not allowed after retention expired"}
					case endpoint.ReattachIdentityChanged:
						return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "cannot confirm monitored process is gone for re-attach"}
					case endpoint.ReattachAccepted:
						v.startedAtFixed = !helloStarted.IsZero()
						v.store.ObserveProcess(endpoint.ProcessObservationAlive, observedNew, at)
						v.acceptHello(peer, msg, at, prevPID, prevStart)
						return nil
					}
				default:
					return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "cannot verify agent process identity"}
				}
			}
		}
		if reattachOnGone && gone && curPID > 0 && reqPID == curPID && (reqStart == "" || reqStart == curStart) {
			obsNew, observedNew := v.observeProcess(reqPID, "")
			if obsNew == endpoint.ProcessObservationAlive && observedNew != "" && observedNew == curStart {
				if reqStart != "" && reqStart != observedNew {
					return &RejectError{Rejected: []string{"hello.agent_start"}, Reason: "agent_start does not match process"}
				}
				started := at
				if !helloStarted.IsZero() {
					started = helloStarted
				}
				switch v.store.TryResetForReattach(curPID, curStart, reqPID, observedNew, started, time.Time{}) {
				case endpoint.ReattachRetentionExpired:
					return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "re-attach not allowed after retention expired"}
				case endpoint.ReattachIdentityChanged:
					return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "cannot confirm monitored process is gone for re-attach"}
				case endpoint.ReattachAccepted:
					v.startedAtFixed = !helloStarted.IsZero()
					v.store.ObserveProcess(endpoint.ProcessObservationAlive, observedNew, at)
					v.acceptHello(peer, msg, at, prevPID, prevStart)
					return nil
				}
			}
		}
	}

	// Decide whether this hello attempts to replace a monitored identity with
	// a new process incarnation. Terminal hellos for the old identity are left
	// to the v1 gone path below.
	reattachCandidate := false
	if reqPID > 0 && monitoredPID > 0 {
		if reqPID != monitoredPID {
			reattachCandidate = true
		} else if reqStart != "" && reqStart != monitoredStart {
			obsNew, observedNew := v.observeProcess(reqPID, "")
			if obsNew == endpoint.ProcessObservationAlive &&
				observedNew != "" && observedNew != monitoredStart &&
				reqStart == observedNew {
				reattachCandidate = true
			}
		} else if reqStart == "" && reattachOnGone {
			obsOld, _ := v.observeProcess(monitoredPID, monitoredStart)
			obsNew, observedNew := v.observeProcess(reqPID, "")
			if obsOld == endpoint.ProcessObservationGone &&
				obsNew == endpoint.ProcessObservationAlive &&
				observedNew != "" && observedNew != monitoredStart {
				reattachCandidate = true
			}
		}
	}
	if reattachCandidate {
		if !reattachOnGone {
			if gone {
				// Pinned identity: a published gone slot never releases to a
				// new process incarnation.
				return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "re-attach not allowed for pinned agent identity"}
			}
			// While alive, pinned endpoints keep the existing v1 mismatch
			// rejection paths below.
		} else {
			if monitoredPID <= 0 {
				return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "cannot confirm monitored process is gone for re-attach"}
			}
			obsOld, _ := v.observeProcess(monitoredPID, monitoredStart)
			switch obsOld {
			case endpoint.ProcessObservationGone:
				obsNew, observedNew := v.observeProcess(reqPID, "")
				switch obsNew {
				case endpoint.ProcessObservationGone:
					return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "new agent process is not alive for re-attach"}
				case endpoint.ProcessObservationAlive:
					if observedNew == "" {
						return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "cannot verify agent process identity"}
					}
					if reqStart != "" && reqStart != observedNew {
						return &RejectError{Rejected: []string{"hello.agent_start"}, Reason: "agent_start does not match process"}
					}
					started := at
					if !helloStarted.IsZero() {
						started = helloStarted
					}
					switch v.store.TryResetForReattach(monitoredPID, monitoredStart, reqPID, observedNew, started, time.Time{}) {
					case endpoint.ReattachRetentionExpired:
						return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "re-attach not allowed after retention expired"}
					case endpoint.ReattachIdentityChanged:
						return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "cannot confirm monitored process is gone for re-attach"}
					case endpoint.ReattachAccepted:
						v.startedAtFixed = !helloStarted.IsZero()
						v.store.ObserveProcess(endpoint.ProcessObservationAlive, observedNew, at)
						v.acceptHello(peer, msg, at, prevPID, prevStart)
						return nil
					}
				default:
					return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "cannot verify agent process identity"}
				}
			case endpoint.ProcessObservationAlive:
				// Old process is still alive: keep the existing v1 live mismatch
				// rejection paths below.
			default:
				return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "cannot confirm monitored process is gone for re-attach"}
			}
		}
	}

	pid, start := monitoredPID, monitoredStart
	if reqPID > 0 {
		if cfgPID > 0 && reqPID != cfgPID {
			return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "agent_pid does not match registration"}
		}
		if monitoredPID > 0 && reqPID != monitoredPID {
			return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "agent_pid does not match monitored process"}
		}
		pid = reqPID
	}
	if gone {
		// The endpoint may have observed the agent's death during startup,
		// before the adapter connected. A terminal hello must present the
		// monitored identity so an unrelated adapter cannot become current and
		// inject late runtime metadata.
		if monitoredPID <= 0 {
			return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "no monitored process identity for terminal hello"}
		}
		if reqPID == 0 {
			return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "agent_pid is required after the agent is gone"}
		}
		if monitoredStart == "" || reqStart == "" {
			return &RejectError{Rejected: []string{"hello.agent_start"}, Reason: "agent_start is required after the agent is gone"}
		}
		if reqStart != monitoredStart {
			return &RejectError{Rejected: []string{"hello.agent_start"}, Reason: "agent_start does not match monitored process"}
		}
		if !helloStarted.IsZero() && v.startedAtFixed {
			existing := v.store.ProcessStartedAt()
			if existing.IsZero() || endpoint.FormatTime(existing) != endpoint.FormatTime(helloStarted) {
				return &RejectError{Rejected: []string{"hello.agent_started_at"}, Reason: "agent_started_at does not match monitored process"}
			}
		}
		v.acceptHello(peer, msg, at, prevPID, prevStart)
		return nil
	}
	if pid > 0 {
		obs, observed := v.observeProcess(pid, "")
		if obs == endpoint.ProcessObservationGone {
			// The adapter declared an agent identity whose process is already
			// absent (or was observed gone while verifying it). The identity can
			// never be verified now, but confirmed absence must converge to gone
			// rather than leaving the endpoint at unknown forever. Record the
			// declared identity first so late exit metadata can still be matched.
			if curPID == pid && curStart != "" {
				if reqStart != "" && reqStart != curStart {
					return &RejectError{Rejected: []string{"hello.agent_start"}, Reason: "agent_start does not match monitored process"}
				}
			} else {
				token := reqStart
				if token == "" {
					token = observed
				}
				if curPID != pid || token != curStart {
					started := at
					if !helloStarted.IsZero() {
						started = helloStarted
					}
					v.store.SetProcess(pid, token, started)
					v.startedAtFixed = !helloStarted.IsZero()
				}
			}
			if !helloStarted.IsZero() {
				existing := v.store.ProcessStartedAt()
				if existing.IsZero() || endpoint.FormatTime(existing) != endpoint.FormatTime(helloStarted) {
					if v.startedAtFixed {
						return &RejectError{Rejected: []string{"hello.agent_started_at"}, Reason: "agent_started_at does not match monitored process"}
					}
					v.store.SetProcessStartedAt(helloStarted)
				}
				v.startedAtFixed = true
			}
			v.store.ObserveProcess(endpoint.ProcessObservationGone, observed, at)
			// Accept the hello so the adapter can deliver the exit metadata it
			// knows about; the store is already frozen in the gone state.
			v.acceptHello(peer, msg, at, prevPID, prevStart)
			return nil
		}
		if obs != endpoint.ProcessObservationAlive || observed == "" {
			return &RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "cannot verify agent process identity"}
		}
		if reqStart != "" && reqStart != observed {
			return &RejectError{Rejected: []string{"hello.agent_start"}, Reason: "agent_start does not match process"}
		}
		if start != "" && start != observed {
			return &RejectError{Rejected: []string{"hello.agent_start"}, Reason: "agent_start does not match monitored process"}
		}
		identityChanged := curPID != pid || curStart != observed
		if identityChanged {
			started := at
			if !helloStarted.IsZero() {
				started = helloStarted
			}
			v.store.SetProcess(pid, observed, started)
			v.startedAtFixed = !helloStarted.IsZero()
		} else if !helloStarted.IsZero() {
			existing := v.store.ProcessStartedAt()
			if existing.IsZero() || endpoint.FormatTime(existing) != endpoint.FormatTime(helloStarted) {
				if v.startedAtFixed {
					return &RejectError{Rejected: []string{"hello.agent_started_at"}, Reason: "agent_started_at does not match monitored process"}
				}
				v.store.SetProcessStartedAt(helloStarted)
			}
			v.startedAtFixed = true
		}
		v.store.ObserveProcess(endpoint.ProcessObservationAlive, observed, at)
	} else {
		// No verified identity yet: a hello may still declare an adapter but
		// cannot make the agent healthy.
		if reqStart != "" && start != "" && reqStart != start {
			return &RejectError{Rejected: []string{"hello.agent_start"}, Reason: "agent_start does not match monitored process"}
		}
	}
	v.acceptHello(peer, msg, at, prevPID, prevStart)
	return nil
}

// OnAdapterHeartbeat implements MessageSink.
func (v *Ingest) OnAdapterHeartbeat(peer Peer, msg *Heartbeat, at time.Time) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.currentAdapter(peer) {
		return errors.New("stale adapter connection")
	}
	if err := v.rejectRedacted([]redactedField{
		{path: "state", value: msg.State},
		{path: "heartbeat.last_output_at", value: msg.LastOutputAt},
		{path: "heartbeat.last_cpu_change_at", value: msg.LastCPUChangeAt},
	}); err != nil {
		return err
	}
	var lastOut, lastCPU time.Time
	if msg.LastOutputAt != "" {
		if t, err := time.Parse(time.RFC3339, msg.LastOutputAt); err == nil {
			lastOut = t
		}
	}
	if msg.LastCPUChangeAt != "" {
		if t, err := time.Parse(time.RFC3339, msg.LastCPUChangeAt); err == nil {
			lastCPU = t
		}
	}
	v.store.Heartbeat(endpoint.Heartbeat{
		At:              at,
		State:           msg.State,
		LastOutputAt:    lastOut,
		LastCPUChangeAt: lastCPU,
	})
	if v.store.ExternalSupervision() {
		eventsStale := msg.EventsStale != nil && *msg.EventsStale
		conflict := msg.Conflict != nil && *msg.Conflict
		v.store.UpdateExternalHeartbeat(msg.ShimConnected, msg.DroppedEvents, eventsStale, conflict, at)
	}
	v.store.ClearWithheld("state")
	if msg.LastOutputAt != "" {
		v.store.ClearWithheld("heartbeat.last_output_at")
	}
	if msg.LastCPUChangeAt != "" {
		v.store.ClearWithheld("heartbeat.last_cpu_change_at")
	}
	return nil
}

// OnAdapterProgress implements MessageSink.
func (v *Ingest) OnAdapterProgress(peer Peer, msg *Progress, at time.Time) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.currentAdapter(peer) {
		return errors.New("stale adapter connection")
	}
	p := endpoint.Progress{Phase: msg.Phase}
	if msg.Step != nil {
		value := *msg.Step
		p.Step = &value
	}
	if msg.StepsTotal != nil {
		value := *msg.StepsTotal
		p.StepsTotal = &value
	}
	if rejected := v.store.SetProgressFromAdapterChecked(p, at); len(rejected) > 0 {
		return &RejectError{Rejected: rejected, Reason: "redaction"}
	}
	v.store.TouchExternalObserver(at)
	return nil
}

// OnAdapterRuntime implements MessageSink. Runtime identity fields must agree
// with the verified process identity; they are never allowed to overwrite it.
func (v *Ingest) OnAdapterRuntime(peer Peer, msg *Runtime, at time.Time) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.currentAdapter(peer) {
		return errors.New("stale adapter connection")
	}
	if msg.StartedAt != "" && v.store.RedactionReject(msg.StartedAt) {
		// Identity fields reject the whole runtime message. Record the path and
		// clear any previously stored value without retaining the rejected one.
		_, _ = v.store.RedactRuntimeForIngestion(endpoint.Runtime{StartedAt: msg.StartedAt})
		return &RejectError{Rejected: []string{"runtime.started_at"}, Reason: "redaction"}
	}
	pid, _ := v.store.ProcessIdentity()
	startedAt := v.store.ProcessStartedAt()
	if msg.PID != 0 {
		if pid <= 0 || msg.PID != pid {
			return &RejectError{Rejected: []string{"runtime.pid"}, Reason: "does not match verified process identity"}
		}
	}
	if msg.StartedAt != "" {
		if startedAt.IsZero() || msg.StartedAt != endpoint.FormatTime(startedAt) {
			return &RejectError{Rejected: []string{"runtime.started_at"}, Reason: "does not match verified process identity"}
		}
	}
	rt, redactionRejected := v.store.RedactRuntimeForIngestion(endpoint.Runtime{
		Harness:        msg.Harness,
		HarnessVersion: msg.HarnessVersion,
		Model:          msg.Model,
		Host:           msg.Host,
		PID:            msg.PID,
		StartedAt:      msg.StartedAt,
		RSSBytes:       msg.RSSBytes,
		ExitCode:       msg.ExitCode,
		Signal:         msg.Signal,
	})
	if rejected := v.store.SetRuntimeInfoChecked(rt); rejected != "" {
		return &RejectError{Rejected: []string{rejected}, Reason: "does not match recorded exit metadata"}
	}
	if v.store.ExternalSupervision() {
		v.store.UpdateExternalRuntime(msg.Observation, msg.IdentitySource, msg.ShimMissing, at)
		if msg.ExitObserved != nil {
			// Endpoint receipt time owns lifecycle deadlines; a reported
			// exit_observed.at is observer-supplied and must not extend or
			// exhaust gone retention.
			v.store.ApplyExternalExitObserved(at)
		}
	}
	if len(redactionRejected) > 0 {
		return &RejectError{Rejected: redactionRejected, Reason: "redaction"}
	}
	return nil
}

// OnAdapterSummary implements MessageSink. The summary is redacted at
// ingestion and stored in memory in the sensitive block.
func (v *Ingest) OnAdapterSummary(peer Peer, msg *Summary, at time.Time) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.currentAdapter(peer) {
		return errors.New("stale adapter connection")
	}
	switch v.store.SetConversationSummary(msg.Text) {
	case endpoint.IngestRedactionRejected:
		return &RejectError{Rejected: []string{"sensitive.conversation_summary"}, Reason: "redaction"}
	case endpoint.IngestGone:
		return nil
	}
	v.store.TouchExternalObserver(at)
	return nil
}

// OnAdapterWorkItems implements MessageSink. The whole list is rejected if any
// item matches a detector.
func (v *Ingest) OnAdapterWorkItems(peer Peer, msg *WorkItems, at time.Time) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.currentAdapter(peer) {
		return errors.New("stale adapter connection")
	}
	switch v.store.SetWorkItems(msg.Items) {
	case endpoint.IngestRedactionRejected:
		return &RejectError{Rejected: []string{"sensitive.work_items"}, Reason: "redaction"}
	case endpoint.IngestGone:
		return nil
	}
	v.store.TouchExternalObserver(at)
	return nil
}

// OnAdapterOperator implements MessageSink. The operator field is redacted at
// ingestion and stored in memory in the sensitive block.
func (v *Ingest) OnAdapterOperator(peer Peer, msg *Operator, at time.Time) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.currentAdapter(peer) {
		return errors.New("stale adapter connection")
	}
	switch v.store.SetOperator(msg.Name) {
	case endpoint.IngestRedactionRejected:
		return &RejectError{Rejected: []string{"sensitive.operator"}, Reason: "redaction"}
	case endpoint.IngestGone:
		return nil
	}
	v.store.TouchExternalObserver(at)
	return nil
}

// OnAdapterDisconnect implements MessageSink. Connection generation, not PID,
// identifies which connection disconnected.
func (v *Ingest) OnAdapterDisconnect(peer Peer) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if peer.Generation != 0 {
		if peer.Generation != v.adapterGen {
			return
		}
	} else if v.store.AdapterPID() != peer.PID {
		return
	}
	v.adapterGen = 0
	now := v.store.Now()
	if v.store.ExternalSupervision() {
		if gone, _ := v.store.IsGone(); gone {
			v.store.SetAdapterDisconnected(now)
			return
		}
		pid, start := v.store.ProcessIdentity()
		if pid > 0 {
			obs, observed := v.observeProcess(pid, start)
			if obs == endpoint.ProcessObservationAlive && start != "" && observed == start {
				v.store.EnterExternalObserverGrace(now, v.observerGrace)
				return
			}
		}
		v.store.FinishExternalObserverGrace(now)
		return
	}
	v.store.SetAdapterDisconnected(now)
}

// CheckObserverGrace advances external-supervision observer-down grace. The
// endpoint calls it periodically: it re-verifies the pinned harness identity
// every ObserverReverifyInterval and falls back to gone when the process no
// longer verifies or the grace window expires.
func (v *Ingest) CheckObserverGrace(now time.Time) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.store.InExternalObserverGrace() {
		return
	}
	if now.IsZero() {
		now = v.store.Now()
	}
	if v.store.ObserverGraceExpiredAt(now) {
		v.store.FinishExternalObserverGrace(now)
		return
	}
	if !v.store.ObserverReverifyDue(now) {
		return
	}
	pid, start := v.store.ProcessIdentity()
	if pid <= 0 {
		v.store.FinishExternalObserverGrace(now)
		return
	}
	obs, observed := v.observeProcess(pid, start)
	if obs != endpoint.ProcessObservationAlive || start == "" || observed != start {
		v.store.FinishExternalObserverGrace(now)
		return
	}
	v.store.MarkObserverReverified(now)
}
