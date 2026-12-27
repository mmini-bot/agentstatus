//go:build !linux && !darwin && !windows

package adapter

import (
	"errors"
	"syscall"
)

// ProcessStartTime is not implemented on this platform.
func ProcessStartTime(pid int) (string, error) {
	return "", errors.New("process start time is not implemented on this platform")
}

// ProcessAlive fails closed because process identity cannot be verified here.
func ProcessAlive(pid int, expectedStart string) bool {
	return false
}

// ProcessMatches fails closed because process identity cannot be verified here.
func ProcessMatches(pid int, expectedStart string) bool {
	return false
}

func sampleProcess(pid int, expectedStart string) processSample {
	if pid <= 0 {
		return processSample{state: processSampleUnknown}
	}
	if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
		return processSample{state: processSampleGone}
	}
	return processSample{state: processSampleUnknown}
}
