package adapter

import "github.com/mmini-bot/agentstatus/internal/endpoint"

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
