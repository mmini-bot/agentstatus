package mcpserver

import (
	"sync"
	"sync/atomic"
)

// sessionAdmission coordinates final send admission with invalidation for one
// session. Sends hold the read lock through the SDK write; invalidations take
// the write lock and advance the epoch so a check-then-send window is closed.
type sessionAdmission struct {
	mu    sync.RWMutex
	epoch atomic.Uint64
}

func (s *Service) admissionSnapshot(key string) (*sessionAdmission, uint64) {
	s.admissionMu.Lock()
	entry := s.admissions[key]
	if entry == nil {
		entry = &sessionAdmission{}
		s.admissions[key] = entry
	}
	s.admissionMu.Unlock()
	return entry, entry.epoch.Load()
}

func (s *Service) invalidateAdmission(key string) {
	s.admissionMu.Lock()
	entry := s.admissions[key]
	if entry != nil {
		delete(s.admissions, key)
	}
	s.admissionMu.Unlock()
	if entry == nil {
		return
	}
	entry.mu.Lock()
	entry.epoch.Add(1)
	entry.mu.Unlock()
}

func (s *Service) setStdioWriter(w *stdioWriter) {
	s.stdioMu.Lock()
	s.stdio = w
	s.stdioMu.Unlock()
}

func (s *Service) clearStdioWriter(w *stdioWriter) {
	s.stdioMu.Lock()
	if s.stdio == w {
		s.stdio = nil
	}
	s.stdioMu.Unlock()
}

func (s *Service) currentStdioAbort() func() {
	s.stdioMu.Lock()
	w := s.stdio
	s.stdioMu.Unlock()
	if w == nil {
		return nil
	}
	return w.Abort
}
