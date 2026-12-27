//go:build windows

package adapter

import "errors"

// ProcessStartTime is not implemented on Windows; Windows support is after 1.0.
func ProcessStartTime(pid int) (string, error) {
	return "", errors.New("process start time is not supported on Windows")
}

// ProcessAlive is not implemented on Windows; Windows support is after 1.0.
func ProcessAlive(pid int, expectedStart string) bool {
	return false
}

// ProcessMatches is not implemented on Windows; Windows support is after 1.0.
func ProcessMatches(pid int, expectedStart string) bool {
	return false
}

func sampleProcess(pid int, expectedStart string) processSample {
	return processSample{state: processSampleUnknown}
}
