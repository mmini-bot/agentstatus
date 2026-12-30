//go:build windows

package serve

import (
	"errors"
	"os"
	"syscall"
	"unsafe"
)

var (
	kernel32DLL    = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx = kernel32DLL.NewProc("LockFileEx")
)

const (
	lockfileFailImmediately = 0x00000001
	lockfileExclusiveLock   = 0x00000002
)

// acquireFileLock takes an exclusive non-blocking byte-range lock on path
// using LockFileEx and returns the open file holding the lock. The kernel
// releases the lock when the handle closes, including on a crash, so an
// existing endpoint.lock file does not block a later endpoint.
func acquireFileLock(path string) (*os.File, error) {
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
