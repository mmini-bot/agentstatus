//go:build linux || darwin

package mcpserver

import (
	"io"
	"os"
	"syscall"
	"time"
)

const stdioWritePollInterval = 5 * time.Millisecond

// fdNonblockWriter writes through a nonblocking descriptor so a stalled peer
// yields EAGAIN that can be polled together with abort and timeout signals.
type fdNonblockWriter struct {
	raw syscall.RawConn
}

func newNonblockFallback(w io.Writer) (nonblockWriter, bool) {
	f, ok := w.(*os.File)
	if !ok {
		return nil, false
	}
	raw, err := f.SyscallConn()
	if err != nil {
		return nil, false
	}
	var setErr error
	if err := raw.Control(func(fd uintptr) {
		setErr = syscall.SetNonblock(int(fd), true)
	}); err != nil || setErr != nil {
		return nil, false
	}
	return &fdNonblockWriter{raw: raw}, true
}

func (w *fdNonblockWriter) write(p []byte, timeout time.Duration, abort <-chan struct{}) (int, error) {
	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
	}
	var (
		n   int
		err error
	)
	if cerr := w.raw.Control(func(fd uintptr) {
		n, err = writeNonblockFD(int(fd), p, deadline, abort)
	}); cerr != nil {
		return 0, cerr
	}
	return n, err
}

func writeNonblockFD(fd int, p []byte, deadline time.Time, abort <-chan struct{}) (int, error) {
	written := 0
	for {
		select {
		case <-abort:
			return written, errStdioAborted
		default:
		}
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return written, os.ErrDeadlineExceeded
		}
		if written == len(p) {
			return written, nil
		}
		n, err := syscall.Write(fd, p[written:])
		if n > 0 {
			written += n
		}
		if written == len(p) {
			return written, nil
		}
		if err == nil {
			if n == 0 {
				return written, io.ErrShortWrite
			}
			continue
		}
		if err == syscall.EINTR {
			continue
		}
		if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK {
			wait := stdioWritePollInterval
			if !deadline.IsZero() {
				remaining := time.Until(deadline)
				if remaining <= 0 {
					return written, os.ErrDeadlineExceeded
				}
				if remaining < wait {
					wait = remaining
				}
			}
			timer := time.NewTimer(wait)
			select {
			case <-abort:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				return written, errStdioAborted
			case <-timer.C:
			}
			continue
		}
		return written, err
	}
}
