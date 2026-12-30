//go:build windows

package adapter

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"syscall"
)

const (
	// processQueryLimitedInformation is PROCESS_QUERY_LIMITED_INFORMATION.
	// It is enough to read process times, exit status and token information
	// for a same-user process without requesting full query access.
	processQueryLimitedInformation = 0x1000
	// errorInvalidParameter is Windows ERROR_INVALID_PARAMETER (87), which
	// OpenProcess returns for a PID that does not exist.
	errorInvalidParameter syscall.Errno = 87
	// stillActive is STILL_ACTIVE, returned by GetExitCodeProcess while a
	// process has not terminated. A process may also exit with code 259, so
	// WaitForSingleObject disambiguates the live case.
	stillActive = 259
)

// ProcessStartTime returns the Windows process creation time from
// GetProcessTimes as a decimal FILETIME value. The 100-nanosecond creation
// timestamp together with the PID identifies one process incarnation, so a
// reused PID is not mistaken for the original child.
func ProcessStartTime(pid int) (string, error) {
	if pid <= 0 {
		return "", fmt.Errorf("invalid pid %d", pid)
	}
	smp, err := readWindowsProcess(pid)
	if err != nil {
		return "", err
	}
	if smp.state != processSampleAlive || smp.start == "" {
		return "", fmt.Errorf("process %d is not running", pid)
	}
	return smp.start, nil
}

// ProcessAlive reports whether pid exists, is not terminated, and has the
// expected creation-time token. Without a recorded start time it fails closed.
func ProcessAlive(pid int, expectedStart string) bool {
	if pid <= 0 || expectedStart == "" {
		return false
	}
	smp, err := readWindowsProcess(pid)
	if err != nil {
		return false
	}
	return smp.state == processSampleAlive && smp.start != "" && smp.start == expectedStart
}

// ProcessMatches is an explicit alias for the PID plus start-time check.
func ProcessMatches(pid int, expectedStart string) bool {
	return ProcessAlive(pid, expectedStart)
}

func sampleProcess(pid int, expectedStart string) processSample {
	if pid <= 0 {
		return processSample{state: processSampleUnknown}
	}
	smp, err := readWindowsProcess(pid)
	if err != nil {
		return processSample{state: processSampleUnknown}
	}
	if smp.state == processSampleGone {
		return processSample{state: processSampleGone, start: smp.start}
	}
	if smp.start == "" {
		return processSample{state: processSampleUnknown}
	}
	if expectedStart != "" && smp.start != expectedStart {
		return processSample{state: processSampleGone, start: smp.start}
	}
	return smp
}

// openProcessHandle opens pid for identity and liveness checks. Only
// ERROR_INVALID_PARAMETER confirms that the PID does not exist; access denied
// and every other failure leave the state unknown rather than claiming death.
func openProcessHandle(pid int) (syscall.Handle, bool, error) {
	if pid <= 0 || uint64(pid) > math.MaxUint32 {
		return 0, false, fmt.Errorf("invalid pid %d", pid)
	}
	h, err := syscall.OpenProcess(processQueryLimitedInformation|syscall.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		if errors.Is(err, errorInvalidParameter) {
			return 0, true, nil
		}
		return 0, false, err
	}
	return h, false, nil
}

func readWindowsProcess(pid int) (processSample, error) {
	h, absent, err := openProcessHandle(pid)
	if err != nil {
		return processSample{state: processSampleUnknown}, err
	}
	if absent {
		return processSample{state: processSampleGone}, nil
	}
	defer syscall.CloseHandle(h)

	var creation, exit, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return processSample{state: processSampleUnknown}, fmt.Errorf("GetProcessTimes pid %d: %w", pid, err)
	}
	startTicks := uint64(creation.HighDateTime)<<32 | uint64(creation.LowDateTime)
	if startTicks == 0 {
		return processSample{state: processSampleUnknown}, fmt.Errorf("GetProcessTimes pid %d: zero creation time", pid)
	}
	start := strconv.FormatUint(startTicks, 10)

	state, err := windowsProcessState(h)
	if err != nil {
		return processSample{state: processSampleUnknown}, err
	}
	if state != processSampleAlive {
		return processSample{state: state, start: start}, nil
	}
	// CPU time is reported in 100-nanosecond units. RSS is left zero because
	// the standard library exposes no cheap working-set query here.
	kernelTicks := uint64(kernel.HighDateTime)<<32 | uint64(kernel.LowDateTime)
	userTicks := uint64(user.HighDateTime)<<32 | uint64(user.LowDateTime)
	return processSample{
		state:    processSampleAlive,
		start:    start,
		cpuTicks: kernelTicks + userTicks,
	}, nil
}

func windowsProcessState(h syscall.Handle) (processSampleState, error) {
	var exitCode uint32
	if err := syscall.GetExitCodeProcess(h, &exitCode); err != nil {
		return processSampleUnknown, fmt.Errorf("GetExitCodeProcess: %w", err)
	}
	if exitCode != stillActive {
		return processSampleGone, nil
	}
	event, err := syscall.WaitForSingleObject(h, 0)
	if err != nil {
		return processSampleUnknown, fmt.Errorf("WaitForSingleObject: %w", err)
	}
	switch event {
	case syscall.WAIT_TIMEOUT:
		return processSampleAlive, nil
	case syscall.WAIT_OBJECT_0:
		// The process exited with code STILL_ACTIVE (259).
		return processSampleGone, nil
	default:
		return processSampleUnknown, fmt.Errorf("WaitForSingleObject returned %#x", event)
	}
}
