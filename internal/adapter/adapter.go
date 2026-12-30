// Package adapter implements the generic wrapper that launches a command,
// forwards its stdio, samples its output and CPU activity, and drives the
// embedded endpoint's state.
package adapter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/version"
)

// Default wrapper timing values.
const (
	DefaultIdleAfter            = 5 * time.Second
	DefaultHeartbeatInterval    = time.Second
	DefaultProcessCheckInterval = 2 * time.Second
	DefaultKillAfter            = 2 * time.Second
	DefaultPipeDrainTimeout     = 250 * time.Millisecond
)

// Wrapper activity rule: while the child is alive, output or CPU activity more
// recent than IdleAfter reports busy. After IdleAfter without activity it
// reports idle, which the endpoint may report as available only until silence
// exceeds hang_after; sustained silence then makes it stalled. Once activity
// has been seen, silence longer than hang_after while the process lives is
// never reported as available. Because the generic wrapper has no progress or
// intent signal, it cannot distinguish a quiet daemon from a hung one: both
// become stalled after hang_after.

// Config configures one wrapper run.
type Config struct {
	Store *endpoint.Store
	// Reporter overrides Store as the wrapper's status sink when non-nil.
	// It is used by `agentstatus run` in external endpoint mode.
	Reporter             Reporter
	Command              []string
	Stdin                io.Reader // nil connects the child to /dev/null
	Stdout               io.Writer // nil uses os.Stdout
	Stderr               io.Writer // nil uses os.Stderr
	Logger               *slog.Logger
	IdleAfter            time.Duration
	HeartbeatInterval    time.Duration
	ProcessCheckInterval time.Duration
	// KillAfter is the grace period between the shutdown signal and SIGKILL
	// when the run context is cancelled. Zero selects DefaultKillAfter.
	KillAfter time.Duration
	// PipeDrainTimeout bounds how long output pipes are drained after the
	// child dies, so a descendant holding the descriptors cannot block exit.
	// Zero selects DefaultPipeDrainTimeout.
	PipeDrainTimeout time.Duration
	// StopSignal optionally selects the signal sent to the child group when
	// the context is cancelled. Nil selects SIGTERM.
	StopSignal     func() os.Signal
	Hostname       string
	Harness        string
	HarnessVersion string
	OnStart        func(pid int)
	// OnStartProcess receives the retained os.Process for the started child so
	// callers can signal it without reopening a numeric PID.
	OnStartProcess func(process *os.Process)
	OnReady        func()
}

// Result is the child exit result.
type Result struct {
	PID      int
	ExitCode int
	Signal   int
	Signaled bool
	// ExitedAt is the confirmed child death time used to anchor retention.
	ExitedAt time.Time
}

type activityTracker struct {
	mu          sync.Mutex
	lastOutput  time.Time
	lastCPU     time.Time
	outputBytes uint64
}

func newActivityTracker(start time.Time) *activityTracker {
	return &activityTracker{lastOutput: start, lastCPU: start}
}

func (a *activityTracker) recordOutput(n int) {
	if n <= 0 {
		return
	}
	now := time.Now()
	a.mu.Lock()
	a.outputBytes += uint64(n)
	a.lastOutput = now
	a.mu.Unlock()
}

func (a *activityTracker) recordCPUChange(at time.Time) {
	a.mu.Lock()
	if at.After(a.lastCPU) {
		a.lastCPU = at
	}
	a.mu.Unlock()
}

func (a *activityTracker) snapshot() (lastOutput, lastCPU time.Time, outputBytes uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lastOutput, a.lastCPU, a.outputBytes
}

// wrapperReportedState applies the wrapper activity rule documented above.
func wrapperReportedState(now time.Time, lastOutput, lastCPU time.Time, idleAfter time.Duration) string {
	if now.Sub(latest(lastOutput, lastCPU)) < idleAfter {
		return endpoint.ReportedBusy
	}
	return endpoint.ReportedIdle
}

// Run launches the configured command in its own process group, forwards its
// stdio, sends heartbeats to the endpoint, and returns when the child exits.
// It marks the endpoint snapshot gone before returning.
func Run(ctx context.Context, cfg Config) (*Result, error) {
	if cfg.Store == nil && cfg.Reporter == nil {
		return nil, errors.New("adapter: nil store")
	}
	var reporter Reporter = cfg.Reporter
	if reporter == nil {
		reporter = &storeReporter{store: cfg.Store}
	}
	if len(cfg.Command) == 0 || cfg.Command[0] == "" {
		return nil, errors.New("adapter: empty command")
	}
	if cfg.IdleAfter <= 0 {
		cfg.IdleAfter = DefaultIdleAfter
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = DefaultHeartbeatInterval
	}
	if cfg.ProcessCheckInterval <= 0 {
		cfg.ProcessCheckInterval = DefaultProcessCheckInterval
	}
	if cfg.KillAfter <= 0 {
		cfg.KillAfter = DefaultKillAfter
	}
	if cfg.PipeDrainTimeout <= 0 {
		cfg.PipeDrainTimeout = DefaultPipeDrainTimeout
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.Harness == "" {
		cfg.Harness = "generic-wrapper"
	}
	if cfg.HarnessVersion == "" {
		cfg.HarnessVersion = version.Version
	}
	if cfg.Hostname == "" {
		if h, err := os.Hostname(); err == nil {
			cfg.Hostname = h
		}
	}
	stdout := cfg.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := cfg.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	startedAt := time.Now()
	tracker := newActivityTracker(startedAt)

	var stdin io.Reader = cfg.Stdin
	var devNull *os.File
	if stdin == nil {
		f, err := os.Open(os.DevNull)
		if err != nil {
			return nil, fmt.Errorf("adapter: opening %s: %w", os.DevNull, err)
		}
		devNull = f
		stdin = f
	}
	if devNull != nil {
		defer devNull.Close()
	}

	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("adapter: stdout pipe: %w", err)
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		return nil, fmt.Errorf("adapter: stderr pipe: %w", err)
	}
	closeAll := func() {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		_ = stderrR.Close()
		_ = stderrW.Close()
	}

	cmd := exec.Command(cfg.Command[0], cfg.Command[1:]...)
	cmd.Stdin = stdin
	// Pass the pipe write ends directly as *os.File so os/exec does not add
	// its own copy goroutines; cmd.Wait then returns at confirmed child death
	// even if a descendant inherits the descriptors.
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW
	cmd.SysProcAttr = configureProcessGroup()

	if err := cmd.Start(); err != nil {
		closeAll()
		return nil, fmt.Errorf("adapter: starting %q: %w", cfg.Command[0], err)
	}
	_ = stdoutW.Close()
	_ = stderrW.Close()
	pid := cmd.Process.Pid
	if cfg.OnStart != nil {
		cfg.OnStart(pid)
	}
	if cfg.OnStartProcess != nil {
		cfg.OnStartProcess(cmd.Process)
	}

	var drainWG sync.WaitGroup
	drainWG.Add(2)
	go drainPipe(stdoutR, stdout, tracker, &drainWG)
	go drainPipe(stderrR, stderr, tracker, &drainWG)

	startTime, startErr := ProcessStartTime(pid)
	if startErr != nil {
		// Never silently drop identity protection: with no start-time token the
		// endpoint keeps the process unknown rather than reporting it healthy.
		startTime = ""
		cfg.Logger.Warn("process identity could not be verified; availability will remain unknown",
			"pid", pid, "error", startErr)
	}

	if err := reporter.SetProcess(pid, startTime, startedAt); err != nil {
		_ = SignalProcessHandle(cmd.Process, syscall.SIGKILL)
		_, _ = cmd.Process.Wait()
		closeAll()
		_ = stdoutR.Close()
		_ = stderrR.Close()
		return nil, fmt.Errorf("adapter: reporting process start: %w", err)
	}
	_ = reporter.SetRuntimeInfo(endpoint.Runtime{
		Harness:        cfg.Harness,
		HarnessVersion: cfg.HarnessVersion,
		Host:           cfg.Hostname,
		PID:            pid,
		StartedAt:      endpoint.FormatTime(startedAt),
	})

	initial := sampleProcess(pid, startTime)
	verified := observeSampleReporter(reporter, initial, startTime, time.Now())
	var prevTicks, rss uint64
	if verified {
		prevTicks = initial.cpuTicks
		rss = initial.rssBytes
	}
	// Send an initial heartbeat so the endpoint leaves unknown immediately
	// once the process identity and activity are known.
	lastOut, lastCPU, outBytes := tracker.snapshot()
	now := time.Now()
	if err := reporter.Heartbeat(endpoint.Heartbeat{
		At:              now,
		State:           wrapperReportedState(now, lastOut, lastCPU, cfg.IdleAfter),
		LastOutputAt:    lastOut,
		LastCPUChangeAt: lastCPU,
		OutputBytes:     outBytes,
		CPUTimeTicks:    prevTicks,
		RSSBytes:        rss,
	}); err != nil {
		cfg.Logger.Debug("initial heartbeat report failed", "error", err)
	}
	if cfg.OnReady != nil {
		cfg.OnReady()
	}

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	heartbeatTicker := time.NewTicker(cfg.HeartbeatInterval)
	defer heartbeatTicker.Stop()
	processTicker := time.NewTicker(cfg.ProcessCheckInterval)
	defer processTicker.Stop()

	var waitErr error
	exited := false
	var exitAt time.Time
	var killTimer *time.Timer
	var killCh <-chan time.Time
	shutdownRequested := false
	requestShutdown := func() {
		if shutdownRequested {
			return
		}
		shutdownRequested = true
		sig := syscall.SIGTERM
		if cfg.StopSignal != nil {
			if s := cfg.StopSignal(); s != nil {
				if ss, ok := s.(syscall.Signal); ok {
					sig = ss
				}
			}
		}
		_ = SignalProcessHandle(cmd.Process, sig)
		killTimer = time.NewTimer(cfg.KillAfter)
		killCh = killTimer.C
	}
	defer func() {
		if killTimer != nil {
			killTimer.Stop()
		}
	}()
	// Record one process sample before the first ticker interval so the
	// endpoint never reports the process as unknown right after start.
	_ = observeSampleReporter(reporter, sampleProcess(pid, startTime), startTime, time.Now())
	ctxDone := ctx.Done()
	for !exited {
		select {
		case <-ctxDone:
			// The caller asked us to stop. Signal the child group, then
			// escalate to SIGKILL after a bounded grace period.
			requestShutdown()
			ctxDone = nil
		case <-killCh:
			_ = SignalProcessHandle(cmd.Process, syscall.SIGKILL)
			killCh = nil
		case at := <-heartbeatTicker.C:
			sample := sampleProcess(pid, startTime)
			if observeSampleReporter(reporter, sample, startTime, at) {
				if sample.rssBytes != 0 {
					rss = sample.rssBytes
				}
				if sample.cpuTicks != prevTicks {
					prevTicks = sample.cpuTicks
					tracker.recordCPUChange(at)
				}
			}
			lastOut, lastCPU, outBytes = tracker.snapshot()
			if err := reporter.Heartbeat(endpoint.Heartbeat{
				At:              at,
				State:           wrapperReportedState(at, lastOut, lastCPU, cfg.IdleAfter),
				LastOutputAt:    lastOut,
				LastCPUChangeAt: lastCPU,
				OutputBytes:     outBytes,
				CPUTimeTicks:    prevTicks,
				RSSBytes:        rss,
			}); err != nil {
				cfg.Logger.Debug("heartbeat report failed", "error", err)
			}
		case at := <-processTicker.C:
			_ = observeSampleReporter(reporter, sampleProcess(pid, startTime), startTime, at)
		case waitErr = <-waitCh:
			exited = true
			exitAt = time.Now()
		}
	}

	result := &Result{PID: pid, ExitCode: -1, ExitedAt: exitAt}
	ps := cmd.ProcessState
	if ps == nil {
		closeAll()
		return nil, fmt.Errorf("adapter: child exited without process state: %w", waitErr)
	}
	result.ExitCode = ps.ExitCode()
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		result.Signaled = true
		result.Signal = int(ws.Signal())
	}
	exitCode := result.ExitCode
	var sigPtr *int
	if result.Signaled {
		s := result.Signal
		sigPtr = &s
	}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(waitErr, &exitErr) {
			cfg.Logger.Debug("child wait returned non-exit error", "error", waitErr)
		}
	}
	if err := reporter.MarkGone(exitAt, &exitCode, sigPtr); err != nil {
		cfg.Logger.Debug("gone report failed", "error", err)
	}

	drained := make(chan struct{})
	go func() {
		drainWG.Wait()
		close(drained)
	}()
	select {
	case <-drained:
	case <-time.After(cfg.PipeDrainTimeout):
		_ = stdoutR.Close()
		_ = stderrR.Close()
		select {
		case <-drained:
		case <-time.After(100 * time.Millisecond):
		}
	}
	_ = stdoutR.Close()
	_ = stderrR.Close()
	return result, nil
}

func drainPipe(r *os.File, w io.Writer, tracker *activityTracker, wg *sync.WaitGroup) {
	defer wg.Done()
	defer r.Close()
	buf := make([]byte, 32*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			tracker.recordOutput(n)
			_, _ = w.Write(buf[:n])
		}
		if err != nil {
			return
		}
	}
}

func observeSampleReporter(reporter Reporter, sample processSample, expectedStart string, at time.Time) bool {
	switch sample.state {
	case processSampleGone:
		_ = reporter.ObserveProcess(endpoint.ProcessObservationGone, sample.start, at)
		return false
	case processSampleAlive:
		if expectedStart == "" || sample.start == "" || sample.start != expectedStart {
			_ = reporter.ObserveProcess(endpoint.ProcessObservationUnknown, sample.start, at)
			return false
		}
		_ = reporter.ObserveProcess(endpoint.ProcessObservationAlive, sample.start, at)
		return true
	default:
		_ = reporter.ObserveProcess(endpoint.ProcessObservationUnknown, "", at)
		return false
	}
}

func latest(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
