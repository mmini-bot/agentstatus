package hermes

import (
	"strings"
	"time"
)

// State and event limits from design section 3.2.
const (
	MaxShimEventsPerSecond = 200
	ProgressMinInterval    = time.Second
	MaxToolNameLength      = 48
	MaxRetainedSessions    = 512
	MaxActiveToolsPerTurn  = 64
)

// Stats counts shim ingestion and adapter protocol events for diagnostics.
type Stats struct {
	ShimConnections uint64
	ShimEvents      uint64
	AppliedEvents   uint64
	UnknownEvents   uint64
	MalformedLines  uint64
	ThrottledEvents uint64
	Rejections      uint64
	Reconnects      uint64
}

type turnState struct {
	seq         uint64
	step        int64
	activeTools []string
	activeLLM   int
}

type sessionState struct {
	turn *turnState
}

// ProgressSnapshot is the sidecar's current progress view.
type ProgressSnapshot struct {
	Phase string
	Step  int64
	State string
}

// sanitizeToolName lowers and validates a tool name against
// [a-z0-9_.-]{1,48}. Anything else yields the empty string so the caller can
// fall back to the generic phase "tool".
func sanitizeToolName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-' {
			continue
		}
		return ""
	}
	if len(s) > MaxToolNameLength {
		s = s[:MaxToolNameLength]
	}
	return s
}

// toolPhase returns "tool:<name>" for a valid tool name and "tool" otherwise.
func toolPhase(raw string) string {
	if name := sanitizeToolName(raw); name != "" {
		return "tool:" + name
	}
	return "tool"
}

func (s *Sidecar) newTurnLocked() *turnState {
	s.nextTurnSeq++
	return &turnState{seq: s.nextTurnSeq}
}

// evictOldestSessionLocked bounds retained session state when turn_end or
// session_end events are lost.
func (s *Sidecar) evictOldestSessionLocked() {
	if len(s.sessions) < MaxRetainedSessions {
		return
	}
	var oldestKey string
	var oldestSeq uint64
	set := false
	for key, sess := range s.sessions {
		var seq uint64
		if sess != nil && sess.turn != nil {
			seq = sess.turn.seq
		}
		if !set || seq < oldestSeq {
			oldestKey = key
			oldestSeq = seq
			set = true
		}
	}
	if set {
		delete(s.sessions, oldestKey)
	}
}

func (s *Sidecar) mostRecentTurnLocked() *turnState {
	var best *turnState
	for _, sess := range s.sessions {
		if sess == nil || sess.turn == nil {
			continue
		}
		if best == nil || sess.turn.seq > best.seq {
			best = sess.turn
		}
	}
	return best
}

func (s *Sidecar) ensureTurnLocked(session string) *turnState {
	if sess := s.sessions[session]; sess != nil {
		if sess.turn == nil {
			sess.turn = s.newTurnLocked()
		}
		return sess.turn
	}
	s.evictOldestSessionLocked()
	turn := s.newTurnLocked()
	s.sessions[session] = &sessionState{turn: turn}
	return turn
}

func (s *Sidecar) applyEventLocked(ev Event) {
	s.stats.AppliedEvents++
	switch ev.Ev {
	case EvShimHello:
		if validVersionIdentifier(ev.HarnessVersion) {
			s.harnessVersion = ev.HarnessVersion
		}
		if ev.Mode == "cli" || ev.Mode == "gateway" {
			s.mode = ev.Mode
		}
	case EvSessionStart:
		s.evictOldestSessionLocked()
		s.sessions[ev.Session] = &sessionState{turn: s.newTurnLocked()}
	case EvTurnStart:
		if sess := s.sessions[ev.Session]; sess != nil {
			sess.turn = s.newTurnLocked()
		} else {
			s.evictOldestSessionLocked()
			s.sessions[ev.Session] = &sessionState{turn: s.newTurnLocked()}
		}
	case EvLLMStart:
		turn := s.ensureTurnLocked(ev.Session)
		turn.activeLLM++
		if validModelIdentifier(ev.Model) {
			s.model = ev.Model
		}
	case EvLLMEnd:
		if sess := s.sessions[ev.Session]; sess != nil && sess.turn != nil {
			if sess.turn.activeLLM > 0 {
				sess.turn.activeLLM--
			}
		}
		if validModelIdentifier(ev.Model) {
			s.model = ev.Model
		}
	case EvToolStart:
		turn := s.ensureTurnLocked(ev.Session)
		if len(turn.activeTools) >= MaxActiveToolsPerTurn {
			turn.activeTools = append(turn.activeTools[:0], turn.activeTools[1:]...)
		}
		turn.activeTools = append(turn.activeTools, ev.Tool)
	case EvToolEnd:
		if sess := s.sessions[ev.Session]; sess != nil && sess.turn != nil {
			turn := sess.turn
			if !ev.Blocked {
				for i := len(turn.activeTools) - 1; i >= 0; i-- {
					if turn.activeTools[i] == ev.Tool {
						turn.activeTools = append(turn.activeTools[:i], turn.activeTools[i+1:]...)
						break
					}
				}
			}
			// A blocked finish never started and must not consume a running
			// invocation, even one with the same tool name. An unmatched
			// tool_end from an older shim also leaves unrelated tools active.
			turn.step++
		}
	case EvTurnEnd, EvSessionEnd:
		delete(s.sessions, ev.Session)
	}
}

// progressSnapshot returns the progress phase/step and busy/idle state derived
// from the current event state. In gateway mode the most recently started open
// turn wins.
func (s *Sidecar) progressSnapshot() ProgressSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.progressSnapshotLocked()
}

func (s *Sidecar) progressSnapshotLocked() ProgressSnapshot {
	turn := s.mostRecentTurnLocked()
	if turn == nil {
		return ProgressSnapshot{Phase: "idle", Step: 0, State: "idle"}
	}
	phase := "thinking"
	if len(turn.activeTools) > 0 {
		phase = toolPhase(turn.activeTools[len(turn.activeTools)-1])
	}
	return ProgressSnapshot{Phase: phase, Step: turn.step, State: "busy"}
}

// heartbeatState derives the heartbeat busy/idle state. With a live shim it
// reflects whether any turn is open. After a shim disconnect it keeps the last
// event state for the grace period and then reports idle. Without a shim it
// uses the generic wrapper output/CPU heuristic.
func (s *Sidecar) heartbeatState(now time.Time) string {
	s.mu.Lock()
	connected := s.shimConnected
	ever := s.shimEverConnected
	lostIdle := s.shimLostIdle
	openTurn := len(s.sessions) > 0
	s.mu.Unlock()
	if connected {
		if openTurn {
			return "busy"
		}
		return "idle"
	}
	if ever {
		if lostIdle {
			return "idle"
		}
		if openTurn {
			return "busy"
		}
		return "idle"
	}
	lastOut, lastCPU := s.activity.snapshot()
	if now.Sub(latestTime(lastOut, lastCPU)) < s.cfg.IdleAfter {
		return "busy"
	}
	return "idle"
}

func latestTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// ingestLine parses, counts and applies one shim event line.
func (s *Sidecar) ingestLine(line []byte, now time.Time) {
	ev, result := DecodeEventLine(line)
	s.ingestDecoded(ev, result, now)
}

// ingestDecoded counts and applies an already validated event decode result.
// Callers that fence event commits check the result before refreshing activity.
func (s *Sidecar) ingestDecoded(ev Event, result EventDecodeResult, now time.Time) {
	s.mu.Lock()
	switch result {
	case EventMalformed:
		s.stats.MalformedLines++
	case EventUnknown:
		s.stats.UnknownEvents++
	case EventOK:
		s.stats.ShimEvents++
		s.offerEventLocked(ev, now)
	default:
		s.stats.MalformedLines++
	}
	s.mu.Unlock()
	if result == EventOK {
		s.notify()
	}
}

func (s *Sidecar) offerEventLocked(ev Event, now time.Time) {
	if s.windowStart.IsZero() || now.Sub(s.windowStart) >= time.Second {
		if s.pendingEvent != nil {
			pending := *s.pendingEvent
			s.pendingEvent = nil
			s.pendingScheduled = false
			s.pendingGen++
			s.applyEventLocked(pending)
		}
		s.windowStart = now
		s.windowCount = 0
	}
	s.windowCount++
	if s.windowCount <= MaxShimEventsPerSecond {
		s.applyEventLocked(ev)
		return
	}
	s.stats.ThrottledEvents++
	copyEv := ev
	s.pendingEvent = &copyEv
	s.pendingAt = s.windowStart.Add(time.Second)
	if !s.pendingScheduled {
		s.pendingScheduled = true
		gen := s.pendingGen
		delay := time.Until(s.pendingAt)
		if delay < 0 {
			delay = 0
		}
		time.AfterFunc(delay, func() { s.flushPending(gen) })
	}
}

func (s *Sidecar) flushPending(gen uint64) {
	s.mu.Lock()
	if gen != s.pendingGen || s.pendingEvent == nil {
		s.mu.Unlock()
		return
	}
	ev := *s.pendingEvent
	s.pendingEvent = nil
	s.pendingScheduled = false
	s.pendingGen++
	s.applyEventLocked(ev)
	s.mu.Unlock()
	s.notify()
}

// expireShimLoss clears event state after the shim-loss grace period and
// switches heartbeats to idle.
func (s *Sidecar) expireShimLoss(now time.Time) {
	s.mu.Lock()
	if !s.shimEverConnected || s.shimConnected || s.shimLostIdle || s.lastShimDisconnected.IsZero() {
		s.mu.Unlock()
		return
	}
	if now.Sub(s.lastShimDisconnected) < s.cfg.ShimIdleAfter {
		s.mu.Unlock()
		return
	}
	s.sessions = make(map[string]*sessionState)
	s.shimLostIdle = true
	s.mu.Unlock()
	s.log.Info("shim disconnected for shim idle grace; reporting idle", "grace", s.cfg.ShimIdleAfter.String())
	s.notify()
}

func (s *Sidecar) onShimConnect() {
	s.mu.Lock()
	s.stats.ShimConnections++
	s.shimConnected = true
	s.shimEverConnected = true
	s.shimLostIdle = false
	s.lastShimDisconnected = time.Time{}
	s.mu.Unlock()
	s.notify()
}

func (s *Sidecar) onShimDisconnect() {
	s.mu.Lock()
	if !s.shimConnected {
		s.mu.Unlock()
		return
	}
	s.shimConnected = false
	s.lastShimDisconnected = time.Now()
	s.mu.Unlock()
	s.log.Warn("shim disconnected; continuing with process-level signals")
	s.notify()
}
