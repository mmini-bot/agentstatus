//go:build darwin

package adapter

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Darwin process sampling uses /bin/ps as a documented fallback because the
// standard library exposes no proc_pidinfo wrapper. lstart supplies the
// start-time token and time supplies accumulated CPU time; rss is reported in
// KiB. The command is run with LC_ALL=C so the formats stay stable.
//
// Known limitation: ps lstart has one-second resolution, so a PID reused by a
// second process started within the same wall-clock second could share the
// same token. The planned higher-resolution implementation matching design
// section 7.1 is to call proc_pidinfo(PROC_PIDTBSDINFO) and build the token
// from pbi_start_tvsec and pbi_start_tvusec (microsecond resolution).

const darwinPSCommandTimeout = 2 * time.Second

func ProcessStartTime(pid int) (string, error) {
	smp, err := readDarwinProcess(pid)
	if err != nil {
		return "", err
	}
	if smp.state != processSampleAlive || smp.start == "" {
		return "", fmt.Errorf("process %d is not running", pid)
	}
	return smp.start, nil
}

// ProcessAlive reports whether pid exists, is not a zombie, and matches the
// expected start-time token. Without a verified start time it fails closed.
func ProcessAlive(pid int, expectedStart string) bool {
	if pid <= 0 || expectedStart == "" {
		return false
	}
	smp, err := readDarwinProcess(pid)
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
	smp, err := readDarwinProcess(pid)
	if err != nil {
		return processSample{state: processSampleUnknown}
	}
	if smp.state == processSampleAlive && expectedStart != "" && smp.start != expectedStart {
		return processSample{state: processSampleGone, start: smp.start}
	}
	return smp
}

func readDarwinProcess(pid int) (processSample, error) {
	if pid <= 0 {
		return processSample{state: processSampleUnknown}, errors.New("invalid pid")
	}
	if err := syscall.Kill(pid, 0); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return processSample{state: processSampleGone}, nil
		}
		if !errors.Is(err, syscall.EPERM) {
			return processSample{state: processSampleUnknown}, err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), darwinPSCommandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/ps", "-o", "pid=", "-o", "stat=", "-o", "lstart=", "-o", "time=", "-o", "rss=", "-p", strconv.Itoa(pid))
	cmd.Env = append(cmd.Environ(), "LC_ALL=C", "LANG=C")
	out, err := cmd.Output()
	if err != nil {
		// If the process vanished between kill and ps, kill confirms absence.
		if kerr := syscall.Kill(pid, 0); errors.Is(kerr, syscall.ESRCH) {
			return processSample{state: processSampleGone}, nil
		}
		return processSample{state: processSampleUnknown}, fmt.Errorf("ps pid %d: %w", pid, err)
	}
	fields := strings.Fields(string(out))
	if len(fields) < 9 {
		return processSample{state: processSampleUnknown}, fmt.Errorf("ps pid %d: unexpected output %q", pid, strings.TrimSpace(string(out)))
	}
	if fields[0] != strconv.Itoa(pid) {
		return processSample{state: processSampleUnknown}, fmt.Errorf("ps pid %d: got pid %q", pid, fields[0])
	}
	if strings.HasPrefix(fields[1], "Z") || strings.HasPrefix(fields[1], "X") {
		return processSample{state: processSampleGone}, nil
	}
	start := strings.Join(fields[2:7], " ")
	cpuTicks, err := parseDarwinCPUTime(fields[7])
	if err != nil {
		return processSample{state: processSampleUnknown}, err
	}
	rssKiB, err := strconv.ParseUint(fields[8], 10, 64)
	if err != nil {
		return processSample{state: processSampleUnknown}, err
	}
	return processSample{
		state:    processSampleAlive,
		start:    start,
		cpuTicks: cpuTicks,
		rssBytes: rssKiB * 1024,
	}, nil
}

// parseDarwinCPUTime parses ps CPU time formats such as mm:ss, hh:mm:ss,
// dd-hh:mm:ss, with an optional fractional second, into milliseconds.
func parseDarwinCPUTime(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, errors.New("empty CPU time")
	}
	var days uint64
	if i := strings.IndexByte(s, '-'); i >= 0 {
		d, err := strconv.ParseUint(s[:i], 10, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid CPU time %q", s)
		}
		days = d
		s = s[i+1:]
	}
	var millis uint64
	if dot := strings.IndexByte(s, '.'); dot >= 0 {
		frac := s[dot+1:]
		s = s[:dot]
		if frac == "" {
			return 0, errors.New("invalid CPU time fraction")
		}
		if len(frac) > 3 {
			frac = frac[:3]
		}
		for len(frac) < 3 {
			frac += "0"
		}
		f, err := strconv.ParseUint(frac, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid CPU time fraction %q", frac)
		}
		millis = f
	}
	parts := strings.Split(s, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return 0, fmt.Errorf("invalid CPU time %q", s)
	}
	parse := func(v string) (uint64, error) {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid CPU time field %q", v)
		}
		return n, nil
	}
	var h, m, sec uint64
	var err error
	if len(parts) == 3 {
		if h, err = parse(parts[0]); err != nil {
			return 0, err
		}
		if m, err = parse(parts[1]); err != nil {
			return 0, err
		}
		if sec, err = parse(parts[2]); err != nil {
			return 0, err
		}
	} else {
		if m, err = parse(parts[0]); err != nil {
			return 0, err
		}
		if sec, err = parse(parts[1]); err != nil {
			return 0, err
		}
	}
	return (((days*24+h)*60+m)*60+sec)*1000 + millis, nil
}
