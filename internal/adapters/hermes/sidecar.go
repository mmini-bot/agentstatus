// Package hermes implements the reference adapter sidecar for the Hermes
// Agent harness: a Go parent process that tracks the harness and maps thin
// shim events into the AgentStatus adapter protocol.
package hermes

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
)

// Adapter identity and defaults from design sections 3.2.1 and 3.2.3.
const (
	AdapterName        = "hermes-agent"
	AdapterVersion     = "0.1.0"
	EnvEventsSocket    = "AGENTSTATUS_HERMES_EVENTS"
	EnvEventsTokenFile = "AGENTSTATUS_HERMES_EVENTS_TOKEN"

	DefaultToolHangAfter     = 30 * time.Minute
	MaxToolHangAfter         = 2 * time.Hour
	DefaultShimWait          = 10 * time.Second
	DefaultShimIdleAfter     = 30 * time.Second
	DefaultHeartbeatInterval = 5 * time.Second
	DefaultDialTimeout       = adapter.DefaultClientDialTimeout
)

// Config configures one Hermes sidecar run.
type Config struct {
	AgentID string
	// SocketPath is the endpoint adapter socket. When Register is non-nil it
	// resolves the socket after the child starts instead.
	SocketPath string
	Register   func(pid int, start string) (socketPath string, err error)
	Operator   string

	ToolHangAfter time.Duration
	ShimWait      time.Duration

	Command []string
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
	Logger  *slog.Logger

	// Tunables defaulted by normalizeConfig; the CLI leaves these on defaults.
	HeartbeatInterval    time.Duration
	IdleAfter            time.Duration
	ProcessCheckInterval time.Duration
	KillAfter            time.Duration
	PipeDrainTimeout     time.Duration
	ShimIdleAfter        time.Duration
	ProgressMinInterval  time.Duration
	ReconnectBase        time.Duration
	ReconnectMax         time.Duration
	DialTimeout          time.Duration
	Hostname             string
	AdapterVersion       string
	StopSignal           func() os.Signal
	OnStats              func(Stats)
}

// Sidecar holds the state shared by the event socket, process tracker and
// endpoint sender.
type Sidecar struct {
	cfg      Config
	log      *slog.Logger
	activity *activityTracker
	events   *shimServer
	attach   *attachCore

	adapterSocket string
	wakeCh        chan struct{}
	senderStop    chan struct{}

	// attachAfterDrain is a test-only hook invoked after exit notices are
	// drained and before the attach binding check. Nil in production.
	attachAfterDrain func()

	mu                   sync.Mutex
	pid                  int
	startToken           string
	startedAt            time.Time
	childExit            *adapter.Result
	sessions             map[string]*sessionState
	nextTurnSeq          uint64
	model                string
	harnessVersion       string
	mode                 string
	shimConnected        bool
	shimEverConnected    bool
	shimLostIdle         bool
	lastShimDisconnected time.Time
	stats                Stats
	windowStart          time.Time
	windowCount          int
	pendingEvent         *Event
	pendingAt            time.Time
	pendingScheduled     bool
	pendingGen           uint64
	rejLog               map[string]time.Time
}

func normalizeConfig(cfg *Config) error {
	if len(cfg.Command) == 0 || cfg.Command[0] == "" {
		return fmt.Errorf("hermes: empty command")
	}
	if cfg.AgentID == "" {
		cfg.AgentID = "agent-hermes"
	}
	if cfg.SocketPath == "" && cfg.Register == nil {
		return fmt.Errorf("hermes: an adapter socket or register function is required")
	}
	if cfg.ToolHangAfter <= 0 {
		cfg.ToolHangAfter = DefaultToolHangAfter
	}
	if cfg.ToolHangAfter > MaxToolHangAfter {
		cfg.ToolHangAfter = MaxToolHangAfter
	}
	if cfg.ShimWait <= 0 {
		cfg.ShimWait = DefaultShimWait
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = DefaultHeartbeatInterval
	}
	if cfg.IdleAfter <= 0 {
		cfg.IdleAfter = adapter.DefaultIdleAfter
	}
	if cfg.ProcessCheckInterval <= 0 {
		cfg.ProcessCheckInterval = adapter.DefaultProcessCheckInterval
	}
	if cfg.KillAfter <= 0 {
		cfg.KillAfter = adapter.DefaultKillAfter
	}
	if cfg.PipeDrainTimeout <= 0 {
		cfg.PipeDrainTimeout = adapter.DefaultPipeDrainTimeout
	}
	if cfg.ShimIdleAfter <= 0 {
		cfg.ShimIdleAfter = DefaultShimIdleAfter
	}
	if cfg.ProgressMinInterval <= 0 {
		cfg.ProgressMinInterval = ProgressMinInterval
	}
	if cfg.ReconnectBase <= 0 {
		cfg.ReconnectBase = time.Second
	}
	if cfg.ReconnectMax <= 0 {
		cfg.ReconnectMax = 30 * time.Second
	}
	if cfg.ReconnectMax < cfg.ReconnectBase {
		cfg.ReconnectMax = cfg.ReconnectBase
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = DefaultDialTimeout
	}
	if cfg.AdapterVersion == "" {
		cfg.AdapterVersion = AdapterVersion
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.Stdout == nil {
		cfg.Stdout = os.Stdout
	}
	if cfg.Stderr == nil {
		cfg.Stderr = os.Stderr
	}
	if cfg.Hostname == "" {
		if h, err := os.Hostname(); err == nil {
			cfg.Hostname = h
		}
	}
	return nil
}

func (s *Sidecar) notify() {
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

func (s *Sidecar) childInfo() (int, string, time.Time, *adapter.Result) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pid, s.startToken, s.startedAt, s.childExit
}

func (s *Sidecar) shimConnectedNow() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.shimConnected
}

func (s *Sidecar) helloReady(now time.Time) (bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shimConnected {
		return true, true
	}
	if s.shimEverConnected || s.childExit != nil || !now.Before(s.startedAt.Add(s.cfg.ShimWait)) {
		return true, false
	}
	return false, false
}

// Run launches the harness as a child, creates its private shim event socket,
// runs the endpoint sender and returns when the harness exits. The sidecar
// exits with the child's exit status or signal via the returned Result.
func Run(ctx context.Context, cfg Config) (*adapter.Result, error) {
	if err := normalizeConfig(&cfg); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	log := cfg.Logger
	s := &Sidecar{
		cfg:        cfg,
		log:        log,
		wakeCh:     make(chan struct{}, 1),
		senderStop: make(chan struct{}),
		sessions:   make(map[string]*sessionState),
		rejLog:     make(map[string]time.Time),
	}
	startedAt := time.Now()
	s.activity = newActivityTracker(startedAt)

	events, err := startShimServer(s)
	if err != nil {
		return nil, fmt.Errorf("hermes: creating shim event socket: %w", err)
	}
	s.events = events
	defer func() { _ = events.Close() }()

	child, err := startChild(&cfg, events.SocketPath(), events.TokenFile(), s.activity, startedAt, log)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.pid = child.pid
	s.startToken = child.startToken
	s.startedAt = startedAt
	s.mu.Unlock()

	socket := cfg.SocketPath
	if cfg.Register != nil {
		sock, rerr := cfg.Register(child.pid, child.startToken)
		if rerr != nil {
			_ = adapter.SignalProcessHandle(child.cmd.Process, syscall.SIGKILL)
			select {
			case <-child.waitCh:
			case <-time.After(2 * time.Second):
			}
			return nil, fmt.Errorf("hermes: registering with supervisor: %w", rerr)
		}
		socket = sock
	}
	s.adapterSocket = socket

	act := adapter.SampleProcessActivity(child.pid, child.startToken)
	prevTicks := act.CPUTicks
	trackStop := make(chan struct{})
	trackDone := make(chan struct{})
	go func() {
		defer close(trackDone)
		s.trackLoop(prevTicks, trackStop)
	}()

	endpointDone := make(chan struct{})
	go func() {
		defer close(endpointDone)
		s.endpointLoop()
	}()
	s.notify()

	var waitErr error
	exited := false
	var exitAt time.Time
	var killTimer *time.Timer
	var killCh <-chan time.Time
	shutdownRequested := false
	ctxDone := ctx.Done()
	for !exited {
		select {
		case <-ctxDone:
			ctxDone = nil
			if !shutdownRequested {
				shutdownRequested = true
				sig := syscall.SIGTERM
				if cfg.StopSignal != nil {
					if got := cfg.StopSignal(); got != nil {
						if ss, ok := got.(syscall.Signal); ok {
							sig = ss
						}
					}
				}
				_ = adapter.SignalProcessHandle(child.cmd.Process, sig)
				killTimer = time.NewTimer(cfg.KillAfter)
				killCh = killTimer.C
			}
		case <-killCh:
			_ = adapter.SignalProcessHandle(child.cmd.Process, syscall.SIGKILL)
			killCh = nil
		case waitErr = <-child.waitCh:
			exited = true
			exitAt = time.Now()
		}
	}
	if killTimer != nil {
		killTimer.Stop()
	}
	ps := child.cmd.ProcessState
	if ps == nil {
		_ = child.stdoutR.Close()
		_ = child.stderrR.Close()
		return nil, fmt.Errorf("hermes: child exited without process state: %w", waitErr)
	}
	result := &adapter.Result{PID: child.pid, ExitCode: ps.ExitCode(), ExitedAt: exitAt}
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		result.Signaled = true
		result.Signal = int(ws.Signal())
	}
	s.mu.Lock()
	s.childExit = result
	s.mu.Unlock()
	s.notify()

	select {
	case <-endpointDone:
	case <-time.After(8 * time.Second):
		close(s.senderStop)
	}
	close(trackStop)
	<-trackDone

	drained := make(chan struct{})
	go func() {
		child.drainWG.Wait()
		close(drained)
	}()
	select {
	case <-drained:
	case <-time.After(cfg.PipeDrainTimeout):
		_ = child.stdoutR.Close()
		_ = child.stderrR.Close()
		select {
		case <-drained:
		case <-time.After(100 * time.Millisecond):
		}
	}
	_ = child.stdoutR.Close()
	_ = child.stderrR.Close()
	_ = events.Close()

	s.mu.Lock()
	stats := s.stats
	s.mu.Unlock()
	if stats.MalformedLines > 0 || stats.UnknownEvents > 0 || stats.ThrottledEvents > 0 {
		log.Info("shim event diagnostics",
			"malformed_lines", stats.MalformedLines,
			"unknown_events", stats.UnknownEvents,
			"throttled_events", stats.ThrottledEvents)
	}
	if cfg.OnStats != nil {
		cfg.OnStats(stats)
	}
	return result, nil
}

func (s *Sidecar) trackLoop(prevTicks uint64, stop <-chan struct{}) {
	ticker := time.NewTicker(s.cfg.ProcessCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case now := <-ticker.C:
			pid, start, _, _ := s.childInfo()
			act := adapter.SampleProcessActivity(pid, start)
			if act.Alive && act.CPUTicks != prevTicks {
				prevTicks = act.CPUTicks
				s.activity.recordCPU(now)
			}
			s.expireShimLoss(now)
		}
	}
}

// RuntimeSnapshot returns the current model and harness version for tests.
func (s *Sidecar) RuntimeSnapshot() (harnessVersion, model, mode string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.harnessVersion, s.model, s.mode
}

// StatsSnapshot returns a copy of the current counters for tests.
func (s *Sidecar) StatsSnapshot() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}
