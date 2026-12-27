//go:build linux

package adapter

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

type procStat struct {
	state    byte
	start    string
	cpuTicks uint64
	rssBytes uint64
}

// procFSRoot is the procfs mount point. Tests may override it to simulate a
// missing procfs entry.
var procFSRoot = "/proc"

// ProcessStartTime returns the kernel start-time token from /proc/<pid>/stat.
// Together with the PID it uniquely identifies a process instance for the
// lifetime of the boot, so a reused PID is not mistaken for the child.
func ProcessStartTime(pid int) (string, error) {
	st, err := readProcStat(pid)
	if err != nil {
		return "", err
	}
	if st.start == "" {
		return "", fmt.Errorf("empty start time for pid %d", pid)
	}
	return st.start, nil
}

// ProcessAlive reports whether pid exists, is not a zombie, and has the
// expected start-time token. Without a verified start time it fails closed.
func ProcessAlive(pid int, expectedStart string) bool {
	if pid <= 0 || expectedStart == "" {
		return false
	}
	st, err := readProcStat(pid)
	if err != nil {
		return false
	}
	if st.state == 'Z' || st.state == 'X' {
		return false
	}
	return st.start != "" && st.start == expectedStart
}

// ProcessMatches is an explicit alias for the PID plus start-time check.
func ProcessMatches(pid int, expectedStart string) bool {
	return ProcessAlive(pid, expectedStart)
}

func readProcStat(pid int) (procStat, error) {
	data, err := os.ReadFile(fmt.Sprintf("%s/%d/stat", procFSRoot, pid))
	if err != nil {
		return procStat{}, err
	}
	s := string(data)
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+1 >= len(s) {
		return procStat{}, fmt.Errorf("malformed /proc/%d/stat", pid)
	}
	rest := strings.Fields(s[idx+1:])
	// rest[0] is field 3 (state). Field N is rest[N-3].
	if len(rest) < 22 {
		return procStat{}, fmt.Errorf("short /proc/%d/stat", pid)
	}
	state := byte('?')
	if len(rest[0]) > 0 {
		state = rest[0][0]
	}
	parseU64 := func(i int) (uint64, error) {
		if i < 0 || i >= len(rest) {
			return 0, fmt.Errorf("missing field")
		}
		return strconv.ParseUint(rest[i], 10, 64)
	}
	utime, err := parseU64(11) // field 14
	if err != nil {
		return procStat{}, err
	}
	stime, err := parseU64(12) // field 15
	if err != nil {
		return procStat{}, err
	}
	cutime, _ := parseU64(13)                         // field 16
	cstime, _ := parseU64(14)                         // field 17
	rssPages, _ := strconv.ParseInt(rest[21], 10, 64) // field 24
	if rssPages < 0 {
		rssPages = 0
	}
	start := rest[19] // field 22
	if start == "" {
		return procStat{}, fmt.Errorf("missing start time in /proc/%d/stat", pid)
	}
	return procStat{
		state:    state,
		start:    start,
		cpuTicks: utime + stime + cutime + cstime,
		rssBytes: uint64(rssPages) * uint64(os.Getpagesize()),
	}, nil
}

// processAbsent confirms absence independently with kill(pid, 0). Only ESRCH
// establishes that no process with pid exists; EPERM means the process exists
// but is not signalable by us, and any other result is unverifiable.
func processAbsent(pid int) bool {
	if pid <= 0 {
		return false
	}
	return errors.Is(syscall.Kill(pid, 0), syscall.ESRCH)
}

func sampleProcess(pid int, expectedStart string) processSample {
	if pid <= 0 {
		return processSample{state: processSampleUnknown}
	}
	st, err := readProcStat(pid)
	if err != nil {
		// A missing procfs entry is not proof of death: procfs may be
		// unavailable or inaccessible. Confirm absence independently and
		// remain unknown unless absence is established.
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			if processAbsent(pid) {
				return processSample{state: processSampleGone}
			}
		}
		return processSample{state: processSampleUnknown}
	}
	if st.state == 'Z' || st.state == 'X' {
		return processSample{state: processSampleGone, start: st.start}
	}
	if expectedStart != "" && st.start != expectedStart {
		return processSample{state: processSampleGone, start: st.start}
	}
	return processSample{
		state:    processSampleAlive,
		start:    st.start,
		cpuTicks: st.cpuTicks,
		rssBytes: st.rssBytes,
	}
}
