package adapter

import (
	"time"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
)

// Reporter is the sink driven by the generic wrapper. The embedded wrapper
// uses a Store-backed reporter; external runs use an adapter socket reporter.
type Reporter interface {
	SetProcess(pid int, startTime string, startedAt time.Time) error
	SetRuntimeInfo(rt endpoint.Runtime) error
	Heartbeat(h endpoint.Heartbeat) error
	ObserveProcess(obs endpoint.ProcessObservation, observedStart string, at time.Time) error
	MarkGone(at time.Time, exitCode *int, signal *int) error
}

type storeReporter struct {
	store *endpoint.Store
}

func (r *storeReporter) SetProcess(pid int, startTime string, startedAt time.Time) error {
	r.store.SetProcess(pid, startTime, startedAt)
	return nil
}

func (r *storeReporter) SetRuntimeInfo(rt endpoint.Runtime) error {
	r.store.SetRuntimeInfo(rt)
	return nil
}

func (r *storeReporter) Heartbeat(h endpoint.Heartbeat) error {
	r.store.Heartbeat(h)
	return nil
}

func (r *storeReporter) ObserveProcess(obs endpoint.ProcessObservation, observedStart string, at time.Time) error {
	r.store.ObserveProcess(obs, observedStart, at)
	return nil
}

func (r *storeReporter) MarkGone(at time.Time, exitCode *int, signal *int) error {
	r.store.MarkGone(at, exitCode, signal)
	return nil
}
