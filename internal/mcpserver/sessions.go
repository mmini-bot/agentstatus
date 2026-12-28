package mcpserver

import (
	"context"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const stdioSessionKey = "stdio"

type reservationKey struct{}

// sessionReservation reserves one slot of the endpoint session cap while an
// initialize request is in flight.
type sessionReservation struct {
	m          *sessionManager
	registered bool
	released   bool
}

func (r *sessionReservation) release() {
	if r == nil {
		return
	}
	m := r.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.released {
		return
	}
	r.released = true
	if !r.registered && m.pending > 0 {
		m.pending--
	}
}

type sessionRecord struct {
	id         string
	key        string
	gen        uint64
	sdk        *mcp.ServerSession
	info       authInfo
	stdio      bool
	closed     bool
	streamOpen int
	writers    map[*deadlineWriter]struct{}
	stdioAbort func()
	lastActive time.Time
	idleTimer  *time.Timer
}

type sessionManager struct {
	mu          sync.Mutex
	nextGen     uint64
	sessions    map[string]*sessionRecord
	pending     int
	maxSessions int
	idleTimeout time.Duration
	svc         *Service
	watchWG     sync.WaitGroup
	closeWG     sync.WaitGroup
}

func newSessionManager(svc *Service, maxSessions int, idleTimeout time.Duration) *sessionManager {
	return &sessionManager{
		sessions:    make(map[string]*sessionRecord),
		maxSessions: maxSessions,
		idleTimeout: idleTimeout,
		svc:         svc,
	}
}

func (m *sessionManager) reserve() *sessionReservation {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.maxSessions > 0 && len(m.sessions)+m.pending >= m.maxSessions {
		return nil
	}
	m.pending++
	return &sessionReservation{m: m}
}

func (m *sessionManager) register(ss *mcp.ServerSession, info authInfo, reservation *sessionReservation) *sessionRecord {
	id := ss.ID()
	key := id
	stdio := false
	if key == "" {
		key = stdioSessionKey
		id = stdioSessionKey
		stdio = true
	}
	now := time.Now()
	m.mu.Lock()
	if reservation != nil {
		if !reservation.registered && m.pending > 0 {
			m.pending--
		}
		reservation.registered = true
	}
	// Replace any stale record for the same key (stdio reconnects or a
	// recycled key should not exist for HTTP).
	var oldAbort func()
	if old := m.sessions[key]; old != nil {
		old.closed = true
		oldAbort = old.stdioAbort
		if old.idleTimer != nil {
			old.idleTimer.Stop()
		}
	}
	var stdioAbort func()
	if stdio {
		stdioAbort = m.svc.currentStdioAbort()
	}
	m.nextGen++
	rec := &sessionRecord{
		id:         id,
		key:        key,
		gen:        m.nextGen,
		sdk:        ss,
		info:       info,
		stdio:      stdio,
		writers:    make(map[*deadlineWriter]struct{}),
		stdioAbort: stdioAbort,
		lastActive: now,
	}
	m.sessions[key] = rec
	// A stdio connection is active until EOF; it never has an idle timer.
	if !stdio && m.idleTimeout > 0 {
		rec.idleTimer = time.AfterFunc(m.idleTimeout, func() { m.idleExpired(rec) })
	}
	m.mu.Unlock()
	if oldAbort != nil {
		oldAbort()
	}
	m.watchWG.Add(1)
	go func() {
		defer m.watchWG.Done()
		m.watch(rec)
	}()
	return rec
}

func (m *sessionManager) watch(rec *sessionRecord) {
	err := rec.sdk.Wait()
	m.mu.Lock()
	closed := rec.closed
	var writers []*deadlineWriter
	if !closed {
		rec.closed = true
		if m.sessions[rec.key] == rec {
			delete(m.sessions, rec.key)
		}
		if rec.idleTimer != nil {
			rec.idleTimer.Stop()
			rec.idleTimer = nil
		}
		for w := range rec.writers {
			writers = append(writers, w)
		}
	}
	m.mu.Unlock()
	if !closed {
		for _, w := range writers {
			w.Abort()
		}
		if rec.stdioAbort != nil {
			rec.stdioAbort()
		}
		m.svc.onSessionEnded(rec, false, "disconnected", err, true)
	}
}

func (m *sessionManager) lookup(key string) *sessionRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec := m.sessions[key]
	if rec == nil || rec.closed {
		return nil
	}
	return rec
}

func (m *sessionManager) generation(key string) (uint64, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec := m.sessions[key]
	if rec == nil || rec.closed {
		return 0, false
	}
	return rec.gen, true
}

func (m *sessionManager) liveGeneration(key string, gen uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec := m.sessions[key]
	return rec != nil && !rec.closed && rec.gen == gen
}

func (m *sessionManager) matches(key string, info authInfo) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec := m.sessions[key]
	if rec == nil || rec.closed {
		return false
	}
	if rec.info.principal.ID != info.principal.ID {
		return false
	}
	// A different credential for the same principal is allowed. The backend
	// must match as well so principals from different backends cannot collide.
	if rec.info.binding.Backend != info.binding.Backend {
		return false
	}
	return true
}

func (m *sessionManager) matchesDeliveryBinding(key, principal, backend string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec := m.sessions[key]
	if rec == nil || rec.closed {
		return false
	}
	if rec.info.principal.ID != principal {
		return false
	}
	return rec.info.binding.Backend == backend
}

func (m *sessionManager) touch(key string) {
	if m.idleTimeout <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rec := m.sessions[key]
	if rec == nil || rec.closed {
		return
	}
	rec.lastActive = time.Now()
	if rec.streamOpen == 0 && rec.idleTimer != nil {
		rec.idleTimer.Reset(m.idleTimeout)
	}
}

func (m *sessionManager) streamOpened(key string, w *deadlineWriter) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec := m.sessions[key]
	if rec == nil || rec.closed {
		return
	}
	rec.streamOpen++
	if w != nil {
		if rec.writers == nil {
			rec.writers = make(map[*deadlineWriter]struct{})
		}
		rec.writers[w] = struct{}{}
	}
	rec.lastActive = time.Now()
	if rec.idleTimer != nil {
		rec.idleTimer.Stop()
	}
}

func (m *sessionManager) streamClosed(key string, w *deadlineWriter) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec := m.sessions[key]
	if rec == nil || rec.closed {
		return
	}
	if w != nil {
		delete(rec.writers, w)
	}
	if rec.streamOpen > 0 {
		rec.streamOpen--
	}
	if rec.streamOpen == 0 && m.idleTimeout > 0 {
		rec.lastActive = time.Now()
		if rec.idleTimer != nil && !rec.stdio {
			rec.idleTimer.Reset(m.idleTimeout)
		}
	}
}

func (m *sessionManager) abortWrites(key string) {
	m.mu.Lock()
	rec := m.sessions[key]
	var writers []*deadlineWriter
	if rec != nil {
		for w := range rec.writers {
			writers = append(writers, w)
		}
	}
	m.mu.Unlock()
	for _, w := range writers {
		w.Abort()
	}
}

func (m *sessionManager) idleExpired(rec *sessionRecord) {
	m.mu.Lock()
	if rec.closed || rec.stdio || m.sessions[rec.key] != rec || rec.streamOpen != 0 {
		m.mu.Unlock()
		return
	}
	elapsed := time.Since(rec.lastActive)
	if elapsed < m.idleTimeout {
		rec.idleTimer.Reset(m.idleTimeout - elapsed)
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()
	m.svc.closeSession(rec.key, "idle_timeout")
}

func (m *sessionManager) sessionDeliveryInfo(key string) (exists, closed, stdio bool, streamOpen int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec := m.sessions[key]
	if rec == nil {
		return false, true, false, 0
	}
	return true, rec.closed, rec.stdio, rec.streamOpen
}

func (m *sessionManager) closeByKey(key, reason string, notifyNotifier bool) {
	m.mu.Lock()
	rec := m.sessions[key]
	if rec == nil || rec.closed {
		m.mu.Unlock()
		return
	}
	rec.closed = true
	delete(m.sessions, key)
	if rec.idleTimer != nil {
		rec.idleTimer.Stop()
		rec.idleTimer = nil
	}
	var writers []*deadlineWriter
	for w := range rec.writers {
		writers = append(writers, w)
	}
	m.mu.Unlock()
	// Interrupt any transport write blocked on a stalled SSE response so
	// workers and SDK close operations can be reclaimed promptly.
	for _, w := range writers {
		w.Abort()
	}
	if rec.stdioAbort != nil {
		rec.stdioAbort()
	}
	m.svc.onSessionEnded(rec, true, reason, nil, notifyNotifier)
}

func (m *sessionManager) closeAll(reason string) {
	m.mu.Lock()
	keys := make([]string, 0, len(m.sessions))
	var writers []*deadlineWriter
	var aborts []func()
	for k, rec := range m.sessions {
		keys = append(keys, k)
		for w := range rec.writers {
			writers = append(writers, w)
		}
		if rec.stdioAbort != nil {
			aborts = append(aborts, rec.stdioAbort)
		}
	}
	m.mu.Unlock()
	// Interrupt every transport write before notifying the notifier. A
	// notifier callback may wait for a delivery admission lock held by a
	// worker blocked on one of these transports.
	for _, w := range writers {
		w.Abort()
	}
	for _, abort := range aborts {
		abort()
	}
	for _, k := range keys {
		m.closeByKey(k, reason, true)
	}
}

func (m *sessionManager) closeSDKAsync(rec *sessionRecord) {
	if rec == nil || rec.sdk == nil {
		return
	}
	m.closeWG.Add(1)
	go func() {
		defer m.closeWG.Done()
		_ = rec.sdk.Close()
	}()
}

func (m *sessionManager) waitBackground() {
	m.watchWG.Wait()
	m.closeWG.Wait()
}

func (m *sessionManager) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions)
}

func (m *sessionManager) removeStdio(key string) {
	m.closeByKey(key, "stdio_eof", true)
}

// closeSession closes a session by key. It is called from the notifier's
// session-close callback and from slow-consumer/idle timeout paths.
func (s *Service) closeSession(key, reason string) {
	s.sessions.closeByKey(key, reason, true)
}

// closeSessionFromNotifier closes a session after the notifier has already
// removed its subscription; it must not call back into the notifier loop.
func (s *Service) closeSessionFromNotifier(key, reason string) {
	s.sessions.closeByKey(key, reason, false)
}

func (s *Service) onSessionEnded(rec *sessionRecord, closeSDK bool, reason string, waitErr error, notifyNotifier bool) {
	s.invalidateAdmission(rec.key)
	if s.delivery != nil {
		s.delivery.cancel(rec.key)
	}
	if notifyNotifier && s.notifier != nil {
		_ = s.notifier.SessionClosed(context.Background(), rec.key)
	}
	if rec.stdio {
		s.clearLocalAuth()
	}
	args := []any{"session_id", rec.key, "reason", reason}
	if rec.info.principal.ID != "" {
		args = append(args, "principal", rec.info.principal.ID)
	}
	if waitErr != nil {
		args = append(args, "error", waitErr)
	}
	s.logger.Info("mcp session closed", args...)
	if closeSDK && rec.sdk != nil {
		// ServerSession.Close may wait for a blocked notification write; do
		// not block the HTTP handler or the notifier loop.
		s.sessions.closeSDKAsync(rec)
	}
}
