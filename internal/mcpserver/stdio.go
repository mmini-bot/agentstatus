package mcpserver

import (
	"errors"
	"io"
	"sync"
	"time"
)

type writeDeadliner interface {
	SetWriteDeadline(time.Time) error
}

// nonblockWriter performs writes on a descriptor that does not support
// deadlines without ever entering a blocking write.
type nonblockWriter interface {
	write(p []byte, timeout time.Duration, abort <-chan struct{}) (int, error)
}

var (
	errStdioAborted     = errors.New("stdio write aborted")
	errStdioUnsupported = errors.New("stdio writer does not support interruption")
)

// stdioWriter makes stdout writes bounded and abortable. The SDK ioConn does
// not observe context cancellation while blocked in a raw Write, so the
// endpoint supplies a writer whose deadlines interrupt a stalled peer.
type stdioWriter struct {
	mu        sync.Mutex
	writeMu   sync.Mutex
	w         io.Writer
	deadliner writeDeadliner
	fallback  nonblockWriter
	timeout   time.Duration
	aborted   bool
	abortCh   chan struct{}
	closeOnce sync.Once
	closeErr  error
	abortOnce sync.Once
}

func newStdioWriter(w io.Writer, timeout time.Duration) *stdioWriter {
	sw := &stdioWriter{w: w, timeout: timeout, abortCh: make(chan struct{})}
	if d, ok := w.(writeDeadliner); ok {
		if d.SetWriteDeadline(time.Time{}) == nil {
			sw.deadliner = d
		}
	}
	if sw.deadliner == nil {
		if fallback, ok := newNonblockFallback(w); ok {
			sw.fallback = fallback
		}
	}
	return sw
}

func (w *stdioWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	if w.aborted {
		w.mu.Unlock()
		return 0, errStdioAborted
	}
	d := w.deadliner
	fallback := w.fallback
	timeout := w.timeout
	abortCh := w.abortCh
	w.mu.Unlock()
	if d != nil {
		var deadline time.Time
		if timeout > 0 {
			deadline = time.Now().Add(timeout)
		}
		if err := d.SetWriteDeadline(deadline); err != nil {
			w.mu.Lock()
			if w.deadliner == d {
				w.deadliner = nil
			}
			w.mu.Unlock()
			d = nil
		} else {
			w.writeMu.Lock()
			n, err := w.w.Write(p)
			w.writeMu.Unlock()
			return w.finishWrite(n, err)
		}
	}
	if fallback != nil {
		w.writeMu.Lock()
		n, err := fallback.write(p, timeout, abortCh)
		w.writeMu.Unlock()
		return w.finishWrite(n, err)
	}
	// A deadline-only write path that failed cannot be bounded or aborted.
	// Closing an io.Closer does not reliably interrupt an inherited pipe.
	return 0, errStdioUnsupported
}

func (w *stdioWriter) finishWrite(n int, err error) (int, error) {
	w.mu.Lock()
	aborted := w.aborted
	w.mu.Unlock()
	if aborted {
		return n, errStdioAborted
	}
	return n, err
}

func (w *stdioWriter) Abort() {
	w.abortOnce.Do(func() {
		w.mu.Lock()
		w.aborted = true
		d := w.deadliner
		fallback := w.fallback
		w.mu.Unlock()
		close(w.abortCh)
		if d != nil {
			_ = d.SetWriteDeadline(time.Now().Add(-time.Second))
			return
		}
		if fallback != nil {
			return
		}
		if c, ok := w.w.(io.Closer); ok {
			_ = c.Close()
		}
	})
}

func (w *stdioWriter) Close() error {
	w.Abort()
	w.closeOnce.Do(func() {
		if c, ok := w.w.(io.Closer); ok {
			w.closeErr = c.Close()
		}
	})
	return w.closeErr
}

// stdioReader closes the underlying stdin when the connection closes so the
// SDK read loop is reclaimed as well.
type stdioReader struct {
	r    io.ReadCloser
	once sync.Once
	err  error
}

func (r *stdioReader) Read(p []byte) (int, error) { return r.r.Read(p) }

func (r *stdioReader) Close() error {
	r.once.Do(func() { r.err = r.r.Close() })
	return r.err
}
