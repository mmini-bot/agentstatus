package hermes

import (
	"strconv"
	"strings"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/endpoint"
)

type sender struct {
	s *Sidecar

	conn          *endpointConn
	backoff       time.Duration
	nextAttempt   time.Time
	everConnected bool
	exitAttempted bool

	lastHB time.Time
	hbSeq  int64

	lastProgressSent time.Time
	haveProgress     bool
	lastPhase        string
	lastStep         int64
	forceProgress    bool

	runtimeBaseSent  bool
	triedVersion     string
	triedModel       string
	triedSource      string
	triedObservation string
	triedShimMissing bool
	rejectedRuntime  map[string]string

	attachPinned    AttachIdentity
	hasAttachPinned bool
	// connSource records the identity_source negotiated by the current endpoint
	// hello. A supervisor-to-shim source upgrade stays in-session without a new
	// adapter hello.
	connSource string
	// attachObservationFull records whether the current attach session has
	// observed a full (shim-connected) attachment state for its pinned
	// identity. It is separate from conn.full, which records only the
	// capabilities negotiated by hello.
	attachObservationFull bool

	rejectedPhases   map[string]bool
	rejectedOperator string
	operatorTried    bool
	fallbackLogged   bool
}

func newSender(s *Sidecar) *sender {
	return &sender{
		s:               s,
		backoff:         s.cfg.ReconnectBase,
		rejectedRuntime: make(map[string]string),
		rejectedPhases:  make(map[string]bool),
	}
}

func (s *Sidecar) waitUntil(deadline time.Time) bool {
	d := time.Until(deadline)
	if d <= 0 {
		d = time.Millisecond
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-s.senderStop:
		return false
	case <-s.wakeCh:
		return true
	case <-timer.C:
		return true
	}
}

func (s *Sidecar) buildHello(full bool) adapter.Hello {
	pid, start, startedAt, _ := s.childInfo()
	signals := []string{adapter.SignalHeartbeat, adapter.SignalProcess}
	if full {
		signals = append(signals, adapter.SignalProgress)
	}
	signals = append(signals, adapter.SignalRuntime)
	if full && s.cfg.Operator != "" {
		signals = append(signals, adapter.SignalOperator)
	}
	return adapter.Hello{
		Adapter:        AdapterName,
		Version:        s.cfg.AdapterVersion,
		Signals:        signals,
		AgentPID:       pid,
		AgentStart:     start,
		AgentStartedAt: endpoint.FormatTime(startedAt),
	}
}

func (s *Sidecar) endpointLoop() {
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
		if ss.conn == nil {
			_, _, _, exitInfo := s.childInfo()
			if exitInfo != nil && ss.exitAttempted {
				return
			}
			ready, full := s.helloReady(now)
			if exitInfo != nil {
				ready = true
				full = s.shimConnectedNow()
			}
			if !ready {
				_, _, startedAt, _ := s.childInfo()
				if !s.waitUntil(startedAt.Add(s.cfg.ShimWait)) {
					return
				}
				continue
			}
			if exitInfo == nil && now.Before(ss.nextAttempt) {
				if !s.waitUntil(ss.nextAttempt) {
					return
				}
				continue
			}
			if exitInfo != nil {
				if ss.exitAttempted {
					return
				}
				ss.exitAttempted = true
			}
			hello := s.buildHello(full)
			ec, reply, err := dialEndpoint(s.adapterSocket, &hello, s.cfg.DialTimeout)
			if err != nil {
				if exitInfo != nil {
					s.log.Warn("final endpoint connect failed", "error", err)
					return
				}
				s.log.Warn("adapter endpoint connect failed; will retry", "error", err)
				ss.scheduleRetry(now)
				continue
			}
			if reply != nil && !reply.OK {
				s.recordRejection("hello", reply, now)
				if exitInfo != nil {
					return
				}
				ss.scheduleRetry(now)
				continue
			}
			if !full && !ss.fallbackLogged {
				ss.fallbackLogged = true
				s.log.Warn("shim not connected; using generic-wrapper fallback signals")
			}
			ec.full = full
			ss.conn = ec
			ss.lastHB = time.Time{}
			ss.hbSeq = 0
			ss.runtimeBaseSent = false
			ss.triedVersion = ""
			ss.triedModel = ""
			ss.operatorTried = false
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

		_, _, _, exitInfo := s.childInfo()
		if exitInfo != nil {
			ss.finishExit(now, exitInfo)
			return
		}
		if s.shimConnectedNow() && !ss.conn.full {
			s.log.Info("shim connected after fallback hello; reconnecting with full signals")
			ss.conn.close()
			ss.conn = nil
			ss.nextAttempt = time.Time{}
			ss.backoff = s.cfg.ReconnectBase
			continue
		}
		if acted, err := ss.maybeSendHeartbeat(now); err != nil {
			ss.failConn(err)
			continue
		} else if acted {
			continue
		}
		if acted, err := ss.maybeSendRuntime(now); err != nil {
			ss.failConn(err)
			continue
		} else if acted {
			continue
		}
		if acted, err := ss.maybeSendOperator(now); err != nil {
			ss.failConn(err)
			continue
		} else if acted {
			continue
		}
		if acted, err := ss.maybeSendProgress(now); err != nil {
			ss.failConn(err)
			continue
		} else if acted {
			continue
		}

		deadline := now.Add(time.Second)
		hbDeadline := now
		if !ss.lastHB.IsZero() {
			hbDeadline = ss.lastHB.Add(ss.s.cfg.HeartbeatInterval)
		}
		deadline = hbDeadline
		if ss.progressDue() {
			pd := now
			if !ss.lastProgressSent.IsZero() {
				pd = ss.lastProgressSent.Add(ss.s.cfg.ProgressMinInterval)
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

func (ss *sender) scheduleRetry(now time.Time) {
	ss.nextAttempt = now.Add(ss.backoff)
	ss.backoff *= 2
	if ss.backoff > ss.s.cfg.ReconnectMax {
		ss.backoff = ss.s.cfg.ReconnectMax
	}
}

func (ss *sender) failConn(err error) {
	if ss.conn != nil {
		ss.conn.close()
		ss.conn = nil
	}
	ss.s.log.Warn("adapter endpoint send failed; reconnecting", "error", err)
	ss.nextAttempt = time.Now().Add(ss.backoff)
	ss.backoff *= 2
	if ss.backoff > ss.s.cfg.ReconnectMax {
		ss.backoff = ss.s.cfg.ReconnectMax
	}
}

func (ss *sender) recordRejectedValues(reply *adapter.Reply, attempted map[string]string) {
	if reply == nil || reply.OK {
		return
	}
	for _, path := range reply.Rejected {
		if v, ok := attempted[path]; ok {
			if strings.HasPrefix(path, "runtime.") {
				ss.rejectedRuntime[path] = v
			}
		}
	}
}

func (s *Sidecar) recordRejection(msgType string, reply *adapter.Reply, now time.Time) {
	if reply == nil {
		return
	}
	paths := reply.Rejected
	if len(paths) == 0 {
		paths = []string{msgType}
	}
	logged := make([]string, 0, len(paths))
	s.mu.Lock()
	s.stats.Rejections++
	for _, path := range paths {
		key := path + "\x00" + reply.Reason
		if last, ok := s.rejLog[key]; ok && now.Sub(last) < time.Minute {
			continue
		}
		s.rejLog[key] = now
		logged = append(logged, path)
	}
	s.mu.Unlock()
	for _, path := range logged {
		if isSchemaReason(reply.Reason) {
			s.log.Error("adapter message rejected", "type", msgType, "path", path, "reason", reply.Reason)
		} else {
			s.log.Warn("adapter message rejected", "type", msgType, "path", path, "reason", reply.Reason)
		}
	}
}

func isSchemaReason(reason string) bool {
	switch reason {
	case "redaction", "injected rejection":
		return false
	}
	return true
}

func (ss *sender) maybeSendRuntime(now time.Time) (bool, error) {
	if ss.s.attach != nil {
		return ss.maybeSendAttachRuntime(now)
	}
	s := ss.s
	harnessVersion, model := s.RuntimeSnapshotPair()
	if !validVersionIdentifier(harnessVersion) {
		harnessVersion = ""
	}
	if !validModelIdentifier(model) {
		model = ""
	}
	pid, _, startedAt, _ := s.childInfo()
	host := s.cfg.Hostname
	started := endpoint.FormatTime(startedAt)
	if !ss.runtimeBaseSent {
		var rt adapter.Runtime
		attempted := make(map[string]string)
		if ss.rejectedRuntime["runtime.harness"] != AdapterName {
			rt.Harness = AdapterName
			attempted["runtime.harness"] = AdapterName
		}
		if host != "" && ss.rejectedRuntime["runtime.host"] != host {
			rt.Host = host
			attempted["runtime.host"] = host
		}
		if pid > 0 && ss.rejectedRuntime["runtime.pid"] != strconv.Itoa(pid) {
			rt.PID = pid
			attempted["runtime.pid"] = strconv.Itoa(pid)
		}
		if started != "" && ss.rejectedRuntime["runtime.started_at"] != started {
			rt.StartedAt = started
			attempted["runtime.started_at"] = started
		}
		if harnessVersion != "" && ss.rejectedRuntime["runtime.harness_version"] != harnessVersion {
			rt.HarnessVersion = harnessVersion
			attempted["runtime.harness_version"] = harnessVersion
		}
		if model != "" && ss.rejectedRuntime["runtime.model"] != model {
			rt.Model = model
			attempted["runtime.model"] = model
		}
		ss.runtimeBaseSent = true
		ss.triedVersion = harnessVersion
		ss.triedModel = model
		if len(attempted) == 0 {
			return false, nil
		}
		reply, err := ss.conn.send(&rt)
		if err != nil {
			return true, err
		}
		if !reply.OK {
			s.recordRejection("runtime", reply, now)
			ss.recordRejectedValues(reply, attempted)
		}
		return true, nil
	}
	var rt adapter.Runtime
	attempted := make(map[string]string)
	if harnessVersion != ss.triedVersion {
		ss.triedVersion = harnessVersion
		if harnessVersion != "" && ss.rejectedRuntime["runtime.harness_version"] != harnessVersion {
			rt.HarnessVersion = harnessVersion
			attempted["runtime.harness_version"] = harnessVersion
		}
	}
	if model != ss.triedModel {
		ss.triedModel = model
		if model != "" && ss.rejectedRuntime["runtime.model"] != model {
			rt.Model = model
			attempted["runtime.model"] = model
		}
	}
	if len(attempted) == 0 {
		return false, nil
	}
	reply, err := ss.conn.send(&rt)
	if err != nil {
		return true, err
	}
	if !reply.OK {
		s.recordRejection("runtime", reply, now)
		ss.recordRejectedValues(reply, attempted)
	}
	return true, nil
}

func (ss *sender) maybeSendOperator(now time.Time) (bool, error) {
	if ss.conn == nil || !ss.conn.full || ss.operatorTried || ss.s.cfg.Operator == "" {
		return false, nil
	}
	ss.operatorTried = true
	val := ss.s.cfg.Operator
	if ss.rejectedOperator == val {
		return false, nil
	}
	reply, err := ss.conn.send(&adapter.Operator{Name: val})
	if err != nil {
		return true, err
	}
	if !reply.OK {
		ss.s.recordRejection("operator", reply, now)
		ss.rejectedOperator = val
	}
	return true, nil
}

func (ss *sender) effectiveProgress() (string, int64) {
	desired := ss.s.progressSnapshot()
	phase := desired.Phase
	if ss.rejectedPhases[phase] && phase != "tool" {
		phase = "tool"
	}
	if ss.rejectedPhases[phase] {
		phase = ""
	}
	return phase, desired.Step
}

func (ss *sender) progressDue() bool {
	if ss.conn == nil || !ss.conn.full || !ss.s.shimConnectedNow() {
		return false
	}
	phase, step := ss.effectiveProgress()
	if ss.forceProgress {
		return true
	}
	if phase == "" && step == ss.lastStep {
		return false
	}
	if !ss.haveProgress {
		return true
	}
	return phase != ss.lastPhase || step != ss.lastStep
}

func (ss *sender) maybeSendProgress(now time.Time) (bool, error) {
	if !ss.progressDue() {
		return false, nil
	}
	if !ss.lastProgressSent.IsZero() && now.Sub(ss.lastProgressSent) < ss.s.cfg.ProgressMinInterval {
		return false, nil
	}
	phase, step := ss.effectiveProgress()
	var p adapter.Progress
	if phase != "" {
		p.Phase = phase
	}
	stepCopy := step
	p.Step = &stepCopy
	ss.lastProgressSent = now
	ss.lastPhase = phase
	ss.lastStep = step
	ss.haveProgress = true
	ss.forceProgress = false
	reply, err := ss.conn.send(&p)
	if err != nil {
		return true, err
	}
	if !reply.OK {
		ss.s.recordRejection("progress", reply, now)
		for _, path := range reply.Rejected {
			if path == "progress.phase" && phase != "" {
				ss.rejectedPhases[phase] = true
			}
		}
	}
	return true, nil
}

func (ss *sender) maybeSendHeartbeat(now time.Time) (bool, error) {
	if ss.s.attach != nil {
		return ss.maybeSendAttachHeartbeat(now)
	}
	if !ss.lastHB.IsZero() && now.Sub(ss.lastHB) < ss.s.cfg.HeartbeatInterval {
		return false, nil
	}
	ss.lastHB = now
	ss.hbSeq++
	lastOut, lastCPU := ss.s.activity.snapshot()
	hb := &adapter.Heartbeat{
		Seq:   ss.hbSeq,
		State: ss.s.heartbeatState(now),
	}
	if !lastOut.IsZero() {
		hb.LastOutputAt = lastOut.UTC().Format(time.RFC3339Nano)
	}
	if !lastCPU.IsZero() {
		hb.LastCPUChangeAt = lastCPU.UTC().Format(time.RFC3339Nano)
	}
	reply, err := ss.conn.send(hb)
	if err != nil {
		return true, err
	}
	if !reply.OK {
		ss.s.recordRejection("heartbeat", reply, now)
	}
	return true, nil
}

func (ss *sender) finishExit(now time.Time, result *adapter.Result) {
	if ss.conn == nil {
		return
	}
	if !ss.runtimeBaseSent {
		if _, err := ss.maybeSendRuntime(now); err != nil {
			ss.conn.close()
			ss.conn = nil
			return
		}
	}
	var rt adapter.Runtime
	attempted := make(map[string]string)
	if result.Signaled && result.Signal > 0 {
		sig := result.Signal
		rt.Signal = &sig
		attempted["runtime.signal"] = strconv.Itoa(sig)
	} else {
		code := result.ExitCode
		if code < 0 {
			code = 1
		}
		rt.ExitCode = &code
		attempted["runtime.exit_code"] = strconv.Itoa(code)
	}
	reply, err := ss.conn.send(&rt)
	if err == nil && !reply.OK {
		ss.s.recordRejection("runtime", reply, now)
		for _, path := range reply.Rejected {
			if v, ok := attempted[path]; ok {
				ss.rejectedRuntime[path] = v
			}
		}
	}
	ss.conn.close()
	ss.conn = nil
}

// RuntimeSnapshotPair returns the current harness version and model.
func (s *Sidecar) RuntimeSnapshotPair() (string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.harnessVersion, s.model
}
