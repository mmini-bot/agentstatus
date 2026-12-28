package adapter

import (
	"syscall"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
)

// processSampleState is the result of one process check.
type processSampleState int

const (
	processSampleUnknown processSampleState = iota
	processSampleAlive
	processSampleGone
)

// processSample is one identity, CPU and RSS sample for a PID.
type processSample struct {
	state    processSampleState
	start    string
	cpuTicks uint64
	rssBytes uint64
}

// CheckProcess observes pid and verifies it against expectedStart when one is
// supplied. It returns the endpoint observation plus the observed start-time
// token. Only a confirmed absence or start-time mismatch yields gone.
func CheckProcess(pid int, expectedStart string) (endpoint.ProcessObservation, string) {
	s := sampleProcess(pid, expectedStart)
	switch s.state {
	case processSampleAlive:
		if expectedStart != "" && (s.start == "" || s.start != expectedStart) {
			return endpoint.ProcessObservationUnknown, s.start
		}
		return endpoint.ProcessObservationAlive, s.start
	case processSampleGone:
		return endpoint.ProcessObservationGone, s.start
	default:
		return endpoint.ProcessObservationUnknown, s.start
	}
}

// PIDAlive reports whether a process with pid currently exists and is not a
// zombie. It does not verify a start-time token; used for adapter liveness.
func PIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	s := sampleProcess(pid, "")
	return s.state == processSampleAlive
}

// ProcessGroupAttr returns the platform process-group attributes used when
// launching an agent child so the wrapper and sidecars share the same setup.
func ProcessGroupAttr() *syscall.SysProcAttr {
	return configureProcessGroup()
}

// ProcessActivity is a lightweight process sample for sidecars that track
// child CPU and RSS activity without speaking the wrapper protocol.
type ProcessActivity struct {
	Alive    bool
	Start    string
	CPUTicks uint64
	RSSBytes uint64
}

// SampleProcessActivity samples pid against expectedStart. It only reports
// Alive when the process exists, is not a zombie, and matches the start-time
// token when one is supplied.
func SampleProcessActivity(pid int, expectedStart string) ProcessActivity {
	s := sampleProcess(pid, expectedStart)
	alive := s.state == processSampleAlive
	if alive && expectedStart != "" && (s.start == "" || s.start != expectedStart) {
		alive = false
	}
	return ProcessActivity{
		Alive:    alive,
		Start:    s.start,
		CPUTicks: s.cpuTicks,
		RSSBytes: s.rssBytes,
	}
}
