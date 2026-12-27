package adapter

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
