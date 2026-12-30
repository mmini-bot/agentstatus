//go:build windows

package supervisor

import (
	"errors"
	"math"
	"os"
	"strconv"
	"syscall"
	"unsafe"
)

func ownProcessGroup() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{}
}

// killProcessGroup is a no-op on Windows. The caller still terminates the
// process leader through its os.Process handle.
func killProcessGroup(pid int) {}

const (
	processTerminate        = 0x0001
	processQueryLimitedInfo = 0x1000
	stillActiveExitCode     = 259
)

// verifiedProcess keeps one Windows process handle for creation-time
// verification, termination, and exit polling. Because every check and
// TerminateProcess call uses this handle, PID reuse cannot redirect a
// termination to an unrelated process.
type verifiedProcess struct {
	handle syscall.Handle
}

func openVerifiedProcess(pid int, start string) (*verifiedProcess, bool) {
	if pid <= 0 || start == "" || uint64(pid) > math.MaxUint32 {
		return nil, false
	}
	h, err := syscall.OpenProcess(
		processQueryLimitedInfo|syscall.SYNCHRONIZE|processTerminate,
		false,
		uint32(pid),
	)
	if err != nil {
		return nil, false
	}
	p := &verifiedProcess{handle: h}
	if !p.matches(start) {
		_ = syscall.CloseHandle(h)
		return nil, false
	}
	return p, true
}

func (p *verifiedProcess) matches(start string) bool {
	var creation, exit, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(p.handle, &creation, &exit, &kernel, &user); err != nil {
		return false
	}
	startTicks := uint64(creation.HighDateTime)<<32 | uint64(creation.LowDateTime)
	if startTicks == 0 || strconv.FormatUint(startTicks, 10) != start {
		return false
	}
	return processHandleAlive(p.handle)
}

func processHandleAlive(h syscall.Handle) bool {
	var exitCode uint32
	if err := syscall.GetExitCodeProcess(h, &exitCode); err != nil {
		return false
	}
	if exitCode != stillActiveExitCode {
		return false
	}
	event, err := syscall.WaitForSingleObject(h, 0)
	if err != nil {
		return false
	}
	switch event {
	case syscall.WAIT_TIMEOUT:
		return true
	case syscall.WAIT_OBJECT_0:
		// The process exited with code STILL_ACTIVE (259).
		return false
	default:
		return false
	}
}

func (p *verifiedProcess) alive() bool {
	return processHandleAlive(p.handle)
}

func (p *verifiedProcess) terminate() {
	_ = syscall.TerminateProcess(p.handle, 1)
}

func (p *verifiedProcess) kill() {
	_ = syscall.TerminateProcess(p.handle, 1)
}

func (p *verifiedProcess) close() {
	_ = syscall.CloseHandle(p.handle)
}

var (
	kernel32DLL    = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx = kernel32DLL.NewProc("LockFileEx")
)

const (
	lockfileFailImmediately = 0x00000001
	lockfileExclusiveLock   = 0x00000002
)

// lockExclusive takes an exclusive non-blocking byte-range lock on path using
// LockFileEx. The lock is owned by the open handle and is released by the
// kernel when the handle closes, including when the process crashes, so a
// stale lock file left on disk does not block a later supervisor.
func lockExclusive(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	var overlapped syscall.Overlapped
	r1, _, callErr := procLockFileEx.Call(
		uintptr(f.Fd()),
		lockfileExclusiveLock|lockfileFailImmediately,
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&overlapped)),
	)
	if r1 == 0 {
		_ = f.Close()
		if errno, ok := callErr.(syscall.Errno); !ok || errno == 0 {
			return nil, errors.New("LockFileEx failed")
		}
		return nil, callErr
	}
	return f, nil
}
