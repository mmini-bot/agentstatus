package policy

import (
	"errors"
	"io"
	"os"
	"time"
)

const (
	rosterFileReadTimeout  = 2 * time.Second
	rosterFileReadPoolSize = 4
)

var (
	errRosterFileNotRegular = errors.New("not a regular file")
	errRosterFileTooLarge   = errors.New("file exceeds maximum size")
	errRosterFileTimeout    = errors.New("file read timed out")
	errRosterFileReadBusy   = errors.New("roster file reader pool is busy")
)

type rosterFileReadResult struct {
	data []byte
	err  error
}

type rosterFileProbeResult struct {
	info os.FileInfo
	err  error
}

type rosterFileOps struct {
	open    func(string) (*os.File, error)
	stat    func(*os.File) (os.FileInfo, error)
	readAll func(io.Reader) ([]byte, error)
}

func defaultRosterFileOps() rosterFileOps {
	return rosterFileOps{
		open: openRosterFileNoBlock,
		stat: func(f *os.File) (os.FileInfo, error) {
			return f.Stat()
		},
		readAll: io.ReadAll,
	}
}

// rosterFileReadPool bounds concurrent roster file operations. A slot is
// acquired before any filesystem call starts and is held until the operation
// finishes, even if the caller has already returned on timeout. Timed-out
// operations therefore stay accounted for so repeated timeouts cannot
// accumulate unbounded goroutines or descriptors; once all slots are occupied,
// new reads fail closed immediately instead of queueing.
type rosterFileReadPool struct {
	slots   chan struct{}
	timeout time.Duration
	ops     rosterFileOps
}

func newRosterFileReadPool(size int, timeout time.Duration, ops rosterFileOps) *rosterFileReadPool {
	if size < 1 {
		size = 1
	}
	defaults := defaultRosterFileOps()
	if ops.open == nil {
		ops.open = defaults.open
	}
	if ops.stat == nil {
		ops.stat = defaults.stat
	}
	if ops.readAll == nil {
		ops.readAll = defaults.readAll
	}
	return &rosterFileReadPool{
		slots:   make(chan struct{}, size),
		timeout: timeout,
		ops:     ops,
	}
}

var rosterFilePool = newRosterFileReadPool(rosterFileReadPoolSize, rosterFileReadTimeout, rosterFileOps{})

// readRosterFileBounded reads a regular file with a size limit and a bounded
// wait for the entire operation. Non-regular files such as FIFOs and devices
// are rejected before any data is read.
func readRosterFileBounded(path string, maxSize int64) ([]byte, error) {
	return rosterFilePool.read(path, maxSize)
}

// probeRosterFileBounded stats a regular file through the same bounded pool as
// reads. The worker closes the file before releasing its slot, and saturated
// or stalled probes fail closed like reads.
func probeRosterFileBounded(path string) (os.FileInfo, error) {
	return rosterFilePool.probe(path)
}

func (p *rosterFileReadPool) read(path string, maxSize int64) ([]byte, error) {
	select {
	case p.slots <- struct{}{}:
	default:
		return nil, errRosterFileReadBusy
	}
	resultCh := make(chan rosterFileReadResult, 1)
	timer := time.NewTimer(p.timeout)
	defer timer.Stop()
	go func() {
		var result rosterFileReadResult
		func() {
			defer func() { <-p.slots }()
			result.data, result.err = p.readFile(path, maxSize)
		}()
		resultCh <- result
	}()
	select {
	case result := <-resultCh:
		return result.data, result.err
	case <-timer.C:
		return nil, errRosterFileTimeout
	}
}

func (p *rosterFileReadPool) probe(path string) (os.FileInfo, error) {
	select {
	case p.slots <- struct{}{}:
	default:
		return nil, errRosterFileReadBusy
	}
	resultCh := make(chan rosterFileProbeResult, 1)
	timer := time.NewTimer(p.timeout)
	defer timer.Stop()
	go func() {
		var result rosterFileProbeResult
		func() {
			defer func() { <-p.slots }()
			result.info, result.err = p.probeFile(path)
		}()
		resultCh <- result
	}()
	select {
	case result := <-resultCh:
		return result.info, result.err
	case <-timer.C:
		return nil, errRosterFileTimeout
	}
}

// readFile performs the entire open, stat, and read sequence on the worker
// goroutine so every filesystem call is covered by the caller's deadline.
func (p *rosterFileReadPool) readFile(path string, maxSize int64) ([]byte, error) {
	f, err := p.ops.open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := p.ops.stat(f)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errRosterFileNotRegular
	}
	if info.Size() > maxSize {
		return nil, errRosterFileTooLarge
	}
	data, err := p.ops.readAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxSize {
		return nil, errRosterFileTooLarge
	}
	return data, nil
}

// probeFile performs open, stat, and close on the worker goroutine so the
// metadata probe is covered by the caller's deadline and holds its slot until
// the file is closed.
func (p *rosterFileReadPool) probeFile(path string) (os.FileInfo, error) {
	f, err := p.ops.open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := p.ops.stat(f)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errRosterFileNotRegular
	}
	return info, nil
}
