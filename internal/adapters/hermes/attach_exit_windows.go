//go:build windows

package hermes

import (
	"strconv"
	"syscall"
)

// WaitExit watches a verified process handle with WaitForSingleObject so a
// Windows harness exit is observed immediately. It returns false if a handle
// cannot be opened or watched, leaving the poll loop as the fallback.
func (OSIdentityReader) WaitExit(pid int, startToken string, stop <-chan struct{}) bool {
	if pid <= 0 || startToken == "" {
		return false
	}
	h, err := syscall.OpenProcess(processQueryLimited|syscall.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(h)
	var creation, exit, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		// The handle could not be verified; let polling confirm.
		return false
	}
	ticks := uint64(creation.HighDateTime)<<32 | uint64(creation.LowDateTime)
	if ticks == 0 || strconv.FormatUint(ticks, 10) != startToken {
		return true
	}
	for {
		select {
		case <-stop:
			return false
		default:
		}
		event, err := syscall.WaitForSingleObject(h, 200)
		if err != nil {
			return false
		}
		switch event {
		case syscall.WAIT_OBJECT_0:
			return true
		case syscall.WAIT_TIMEOUT:
			continue
		default:
			return false
		}
	}
}
