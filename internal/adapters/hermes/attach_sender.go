package hermes

import (
	"errors"
	"strconv"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/endpoint"
)

var errAttachSessionStale = errors.New("attach endpoint session identity changed")

func (s *Sidecar) buildAttachHello(snap attachSnapshot, full bool) adapter.Hello {
	signals := []string{adapter.SignalHeartbeat, adapter.SignalProcess, adapter.SignalRuntime}
	if full {
		signals = []string{adapter.SignalHeartbeat, adapter.SignalProcess, adapter.SignalProgress, adapter.SignalRuntime}
	}
	var h adapter.Hello
	h.Adapter = AdapterName
	h.Version = s.cfg.AdapterVersion
	h.Signals = signals
	if snap.Bound != nil {
		h.AgentPID = snap.Bound.Identity.PID
		h.AgentStart = snap.Bound.Identity.StartToken
		h.AgentStartedAt = endpoint.FormatTime(snap.Bound.Identity.StartedAt)
		h.IdentitySource = snap.Bound.Source
	}
	h.Supervision = "external"
	corroborated := false
	if snap.Bound != nil {
		corroborated = snap.Bound.Corroborated
	}
	h.IdentityCorroborated = &corroborated
	h.ObserverPID = s.attach.observerPID
	h.ObserverStartToken = s.attach.observerStart
	h.ObserverInstance = snap.Instance
	h.SessionSeq = s.attach.nextSessionSeq()
	h.Generation = snap.Generation
	return h
}

func attachSourceFull(source string) bool {
	return source == "peer_cred" || source == "token"
}

func attachObservation(snap attachSnapshot) string {
	if snap.Bound != nil && snap.ShimConnected && attachSourceFull(snap.Bound.Source) {
		return "full"
	}
	return "liveness_only"
}

func attachShimMissing(snap attachSnapshot) bool {
	return snap.Bound != nil && !snap.ShimConnected
}

func (ss *sender) resetAttachSenderRuntime() {
	ss.runtimeBaseSent = false
	ss.triedVersion = ""
	ss.triedModel = ""
	ss.triedSource = ""
	ss.triedObservation = ""
	ss.triedShimMissing = false
}

func (ss *sender) closeAttachSession() {
	if ss.conn != nil {
		ss.conn.close()
		ss.conn = nil
	}
	ss.attachPinned = AttachIdentity{}
	ss.hasAttachPinned = false
	ss.connSource = ""
	ss.attachObservationFull = false
	ss.resetAttachSenderRuntime()
}

func (ss *sender) maybeSendAttachRuntime(now time.Time) (bool, error) {
	if ss.conn == nil || !ss.hasAttachPinned {
		return false, errAttachSessionStale
	}
	pinned := ss.attachPinned
	var rt *adapter.Runtime
	var attempted map[string]string
	matched := ss.s.attach.withPinnedSnapshot(pinned, func(snap attachSnapshot) {
		s := ss.s
		harnessVersion, model := s.RuntimeSnapshotPair()
		if !validVersionIdentifier(harnessVersion) {
			harnessVersion = ""
		}
		if !validModelIdentifier(model) {
			model = ""
		}
		host := s.cfg.Hostname
		pid := snap.Bound.Identity.PID
		started := endpoint.FormatTime(snap.Bound.Identity.StartedAt)
		obs := attachObservation(snap)
		source := snap.Bound.Source
		shimMissing := attachShimMissing(snap)

		if !ss.runtimeBaseSent {
			var msg adapter.Runtime
			attemptedNow := make(map[string]string)
			if ss.rejectedRuntime["runtime.harness"] != AdapterName {
				msg.Harness = AdapterName
				attemptedNow["runtime.harness"] = AdapterName
			}
			if host != "" && ss.rejectedRuntime["runtime.host"] != host {
				msg.Host = host
				attemptedNow["runtime.host"] = host
			}
			if pid > 0 && ss.rejectedRuntime["runtime.pid"] != strconv.Itoa(pid) {
				msg.PID = pid
				attemptedNow["runtime.pid"] = strconv.Itoa(pid)
			}
			if started != "" && ss.rejectedRuntime["runtime.started_at"] != started {
				msg.StartedAt = started
				attemptedNow["runtime.started_at"] = started
			}
			if harnessVersion != "" && ss.rejectedRuntime["runtime.harness_version"] != harnessVersion {
				msg.HarnessVersion = harnessVersion
				attemptedNow["runtime.harness_version"] = harnessVersion
			}
			if model != "" && ss.rejectedRuntime["runtime.model"] != model {
				msg.Model = model
				attemptedNow["runtime.model"] = model
			}
			if obs != "" && ss.rejectedRuntime["runtime.observation"] != obs {
				msg.Observation = obs
				attemptedNow["runtime.observation"] = obs
			}
			if source != "" && ss.rejectedRuntime["runtime.identity_source"] != source {
				msg.IdentitySource = source
				attemptedNow["runtime.identity_source"] = source
			}
			if ss.rejectedRuntime["runtime.shim_missing"] != strconv.FormatBool(shimMissing) {
				missing := shimMissing
				msg.ShimMissing = &missing
				attemptedNow["runtime.shim_missing"] = strconv.FormatBool(missing)
			}
			ss.runtimeBaseSent = true
			ss.triedVersion = harnessVersion
			ss.triedModel = model
			ss.triedObservation = obs
			ss.triedSource = source
			ss.triedShimMissing = shimMissing
			if len(attemptedNow) > 0 {
				rt = &msg
				attempted = attemptedNow
			}
			return
		}

		var msg adapter.Runtime
		attemptedNow := make(map[string]string)
		if harnessVersion != ss.triedVersion {
			ss.triedVersion = harnessVersion
			if harnessVersion != "" && ss.rejectedRuntime["runtime.harness_version"] != harnessVersion {
				msg.HarnessVersion = harnessVersion
				attemptedNow["runtime.harness_version"] = harnessVersion
			}
		}
		if model != ss.triedModel {
			ss.triedModel = model
			if model != "" && ss.rejectedRuntime["runtime.model"] != model {
				msg.Model = model
				attemptedNow["runtime.model"] = model
			}
		}
		if obs != ss.triedObservation {
			ss.triedObservation = obs
			if obs != "" && ss.rejectedRuntime["runtime.observation"] != obs {
				msg.Observation = obs
				attemptedNow["runtime.observation"] = obs
			}
		}
		if source != ss.triedSource {
			ss.triedSource = source
			if source != "" && ss.rejectedRuntime["runtime.identity_source"] != source {
				msg.IdentitySource = source
				attemptedNow["runtime.identity_source"] = source
			}
		}
		if shimMissing != ss.triedShimMissing {
			ss.triedShimMissing = shimMissing
			if ss.rejectedRuntime["runtime.shim_missing"] != strconv.FormatBool(shimMissing) {
				missing := shimMissing
				msg.ShimMissing = &missing
				attemptedNow["runtime.shim_missing"] = strconv.FormatBool(missing)
			}
		}
		if len(attemptedNow) > 0 {
			rt = &msg
			attempted = attemptedNow
		}
	})
	if !matched {
		return false, errAttachSessionStale
	}
	if rt == nil || len(attempted) == 0 {
		return false, nil
	}
	reply, err := ss.conn.send(rt)
	if err != nil {
		return true, err
	}
	if reply != nil && !reply.OK {
		ss.s.recordRejection("runtime", reply, now)
		ss.recordRejectedValues(reply, attempted)
	}
	return true, nil
}

func (ss *sender) maybeSendAttachHeartbeat(now time.Time) (bool, error) {
	if ss.conn == nil || !ss.hasAttachPinned {
		return false, errAttachSessionStale
	}
	if !ss.lastHB.IsZero() && now.Sub(ss.lastHB) < ss.s.cfg.HeartbeatInterval {
		return false, nil
	}
	pinned := ss.attachPinned
	var hb *adapter.Heartbeat
	matched := ss.s.attach.withPinnedSnapshot(pinned, func(snap attachSnapshot) {
		ss.lastHB = now
		ss.hbSeq++
		lastOut, lastCPU := ss.s.activity.snapshot()
		msg := &adapter.Heartbeat{
			Seq:   ss.hbSeq,
			State: ss.s.heartbeatState(now),
		}
		if !lastOut.IsZero() {
			msg.LastOutputAt = lastOut.UTC().Format(time.RFC3339Nano)
		}
		if !lastCPU.IsZero() {
			msg.LastCPUChangeAt = lastCPU.UTC().Format(time.RFC3339Nano)
		}
		shim := snap.ShimConnected
		msg.ShimConnected = &shim
		stale := snap.EventsStale
		msg.EventsStale = &stale
		conflict := snap.Conflict
		msg.Conflict = &conflict
		if !snap.LastShimEventAt.IsZero() {
			msg.LastShimEventAt = snap.LastShimEventAt.UTC().Format(time.RFC3339)
		}
		if snap.ShimSession != "" {
			msg.ShimSession = snap.ShimSession
		}
		if snap.HasShimSeq {
			v := snap.ShimSeq
			msg.ShimSeq = &v
		}
		d := snap.DroppedEvents
		msg.DroppedEvents = &d
		hb = msg
	})
	if !matched {
		return false, errAttachSessionStale
	}
	reply, err := ss.conn.send(hb)
	if err != nil {
		return true, err
	}
	if reply != nil && !reply.OK {
		ss.s.recordRejection("heartbeat", reply, now)
	}
	return true, nil
}

func (ss *sender) maybeSendAttachProgress(now time.Time) (bool, error) {
	if ss.conn == nil || !ss.hasAttachPinned {
		return false, errAttachSessionStale
	}
	pinned := ss.attachPinned
	var msg *adapter.Progress
	var phase string
	matched := ss.s.attach.withPinnedSnapshot(pinned, func(attachSnapshot) {
		if !ss.progressDue() {
			return
		}
		if !ss.lastProgressSent.IsZero() && now.Sub(ss.lastProgressSent) < ss.s.cfg.ProgressMinInterval {
			return
		}
		ph, step := ss.effectiveProgress()
		var p adapter.Progress
		if ph != "" {
			p.Phase = ph
		}
		stepCopy := step
		p.Step = &stepCopy
		ss.lastProgressSent = now
		ss.lastPhase = ph
		ss.lastStep = step
		ss.haveProgress = true
		ss.forceProgress = false
		msg = &p
		phase = ph
	})
	if !matched {
		return false, errAttachSessionStale
	}
	if msg == nil {
		return false, nil
	}
	reply, err := ss.conn.send(msg)
	if err != nil {
		return true, err
	}
	if reply != nil && !reply.OK {
		ss.s.recordRejection("progress", reply, now)
		for _, path := range reply.Rejected {
			if path == "progress.phase" && phase != "" {
				ss.rejectedPhases[phase] = true
			}
		}
	}
	return true, nil
}

// closeAttachSessionCheckingExit consumes a pending exit notice matching the
// pinned session before closing it. If none is pending, it closes the session
// while holding the core lock so a concurrent poll exit cannot be queued after
// the check and lose its endpoint notification.
func (ss *sender) closeAttachSessionCheckingExit(now time.Time) {
	if ss.conn != nil && ss.hasAttachPinned {
		pinned := ss.attachPinned
		if notice, ok := ss.s.attach.consumeExitForOrClose(pinned, ss.closeAttachSession); ok {
			ss.finishAttachExit(now, notice)
		}
		return
	}
	ss.closeAttachSession()
}

func (ss *sender) finishAttachExit(now time.Time, notice attachExitNotice) {
	if ss.conn == nil || !ss.hasAttachPinned {
		return
	}
	if !ss.attachPinned.sameProcess(notice.Identity) {
		// A pending exit from a previous harness must never close or publish
		// over a session pinned to a different identity.
		return
	}
	via := notice.Via
	if via == "" {
		via = "poll"
	}
	at := notice.At
	if at.IsZero() {
		at = now
	}
	rt := adapter.Runtime{
		ExitObserved: &adapter.ExitObserved{At: at.UTC().Format(time.RFC3339), Via: via},
	}
	reply, err := ss.conn.send(&rt)
	if err == nil && reply != nil && !reply.OK {
		ss.s.recordRejection("runtime", reply, now)
	}
	ss.closeAttachSession()
}

func (s *Sidecar) attachEndpointLoop() {
	ss := newSender(s)
	for {
		select {
		case <-s.senderStop:
			if ss.conn != nil {
				ss.conn.close()
			}
			return
		default:
		}
		now := time.Now()
		if notices := s.attach.takeExitNotices(); len(notices) > 0 {
			for _, notice := range notices {
				ss.finishAttachExit(now, notice)
			}
			continue
		}
		if s.attachAfterDrain != nil {
			s.attachAfterDrain()
		}
		snap := s.attach.snapshot()
		if snap.Bound == nil {
			if ss.conn != nil || ss.hasAttachPinned {
				ss.closeAttachSessionCheckingExit(now)
			}
			if !s.waitUntil(now.Add(500 * time.Millisecond)) {
				return
			}
			continue
		}
		if ss.conn != nil {
			if !ss.hasAttachPinned || !ss.attachPinned.sameProcess(snap.Bound.Identity) {
				// Never publish another harness's state over this session. A
				// matching exit notice for the pinned identity must still be
				// delivered before this session is closed.
				ss.closeAttachSessionCheckingExit(now)
				continue
			}
			observationFull := attachSourceFull(snap.Bound.Source) && snap.ShimConnected
			if observationFull && !ss.attachObservationFull {
				ss.attachObservationFull = true
				if ss.connSource != "supervisor" && !ss.conn.full {
					// The endpoint session was negotiated while the shim was
					// disconnected and therefore lacks progress. A same-H shim
					// reconnect does not re-hello by itself, so refresh the session.
					s.log.Info("shim reconnected; reconnecting endpoint with progress signals")
					ss.closeAttachSessionCheckingExit(now)
					ss.nextAttempt = time.Time{}
					ss.backoff = s.cfg.ReconnectBase
					continue
				}
				// A same-H shim connection upgrades a supervisor-only binding to
				// peer_cred/token in-session: no new adapter hello. The hello
				// negotiated no progress capability, so conn.full stays false;
				// only the runtime observation state becomes full.
			}
		}
		if ss.conn == nil {
			if now.Before(ss.nextAttempt) {
				if !s.waitUntil(ss.nextAttempt) {
					return
				}
				continue
			}
			full := snap.ShimConnected && attachSourceFull(snap.Bound.Source)
			pinned := snap.Bound.Identity
			hello := s.buildAttachHello(snap, full)
			ec, reply, err := dialEndpoint(s.adapterSocket, &hello, s.cfg.DialTimeout)
			if err != nil {
				s.log.Warn("adapter endpoint connect failed; will retry", "error", err)
				ss.scheduleRetry(now)
				continue
			}
			if reply != nil && !reply.OK {
				s.recordRejection("hello", reply, now)
				ss.scheduleRetry(now)
				continue
			}
			if cur := s.attach.snapshot(); cur.Bound == nil || !cur.Bound.Identity.sameProcess(pinned) {
				ec.close()
				ss.scheduleRetry(now)
				continue
			}
			ec.full = full
			ss.conn = ec
			ss.attachPinned = pinned
			ss.hasAttachPinned = true
			ss.connSource = snap.Bound.Source
			ss.attachObservationFull = full
			ss.lastHB = time.Time{}
			ss.hbSeq = 0
			ss.resetAttachSenderRuntime()
			ss.forceProgress = true
			if ss.everConnected {
				s.mu.Lock()
				s.stats.Reconnects++
				s.mu.Unlock()
			} else {
				ss.everConnected = true
			}
			ss.backoff = s.cfg.ReconnectBase
			continue
		}
		if acted, err := ss.maybeSendAttachHeartbeat(now); err != nil {
			if errors.Is(err, errAttachSessionStale) {
				ss.closeAttachSessionCheckingExit(now)
				continue
			}
			ss.failConn(err)
			continue
		} else if acted {
			continue
		}
		if acted, err := ss.maybeSendAttachRuntime(now); err != nil {
			if errors.Is(err, errAttachSessionStale) {
				ss.closeAttachSessionCheckingExit(now)
				continue
			}
			ss.failConn(err)
			continue
		} else if acted {
			continue
		}
		if acted, err := ss.maybeSendAttachProgress(now); err != nil {
			if errors.Is(err, errAttachSessionStale) {
				ss.closeAttachSessionCheckingExit(now)
				continue
			}
			ss.failConn(err)
			continue
		} else if acted {
			continue
		}
		deadline := now.Add(time.Second)
		if !ss.lastHB.IsZero() {
			deadline = ss.lastHB.Add(s.cfg.HeartbeatInterval)
		}
		if ss.progressDue() {
			pd := now
			if !ss.lastProgressSent.IsZero() {
				pd = ss.lastProgressSent.Add(s.cfg.ProgressMinInterval)
			}
			if pd.Before(deadline) {
				deadline = pd
			}
		}
		if !deadline.After(now) {
			deadline = now.Add(5 * time.Millisecond)
		}
		if !s.waitUntil(deadline) {
			if ss.conn != nil {
				ss.conn.close()
			}
			return
		}
	}
}
