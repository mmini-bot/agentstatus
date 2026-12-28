package adapter

import (
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
)

// SocketReporterConfig configures an adapter.Reporter that sends generic
// wrapper status to an external endpoint over the adapter socket.
type SocketReporterConfig struct {
	Logger         *slog.Logger
	AdapterName    string
	AdapterVersion string
	Signals        []string
	SocketPath     string
	// Register is called once from SetProcess to resolve the endpoint socket,
	// either by registering with a supervisor or returning SocketPath.
	Register func(pid int, start string) (socketPath string, err error)
}

// SocketReporter implements Reporter over an adapter.Client with reconnect.
type SocketReporter struct {
	cfg SocketReporterConfig
	log *slog.Logger

	mu       sync.Mutex
	client   *Client
	prepared bool
	lastRSS  uint64
}

// NewSocketReporter creates a socket-backed reporter.
func NewSocketReporter(cfg SocketReporterConfig) *SocketReporter {
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.AdapterName == "" {
		cfg.AdapterName = "generic-wrapper"
	}
	if cfg.AdapterVersion == "" {
		cfg.AdapterVersion = "dev"
	}
	if len(cfg.Signals) == 0 {
		cfg.Signals = []string{SignalHeartbeat, SignalProcess, SignalRuntime, SignalActivity}
	}
	return &SocketReporter{cfg: cfg, log: cfg.Logger}
}

// SetProcess performs one-time supervisor registration if configured and
// creates the adapter client with hello carrying the agent PID/start time.
func (r *SocketReporter) SetProcess(pid int, startTime string, startedAt time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.prepared {
		return nil
	}
	socketPath := r.cfg.SocketPath
	if r.cfg.Register != nil {
		p, err := r.cfg.Register(pid, startTime)
		if err != nil {
			return err
		}
		socketPath = p
	}
	r.cfg.SocketPath = socketPath
	client := NewClient(ClientConfig{
		SocketPath: socketPath,
		Hello: Hello{
			Adapter:        r.cfg.AdapterName,
			Version:        r.cfg.AdapterVersion,
			Signals:        append([]string{}, r.cfg.Signals...),
			AgentPID:       pid,
			AgentStart:     startTime,
			AgentStartedAt: endpoint.FormatTime(startedAt),
		},
		Logger: r.log,
	})
	r.client = client
	r.prepared = true
	if err := client.Connect(); err != nil {
		// The endpoint may be restarting; the client reconnects on later sends.
		r.log.Warn("adapter socket connect failed; will retry", "error", err)
	}
	return nil
}

func (r *SocketReporter) activeClient() *Client {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.client
}

// SetRuntimeInfo reports runtime metadata to the endpoint.
func (r *SocketReporter) SetRuntimeInfo(rt endpoint.Runtime) error {
	c := r.activeClient()
	if c == nil {
		return nil
	}
	return c.SendRuntime(Runtime{
		Harness:        rt.Harness,
		HarnessVersion: rt.HarnessVersion,
		Model:          rt.Model,
		Host:           rt.Host,
		PID:            rt.PID,
		StartedAt:      rt.StartedAt,
		RSSBytes:       rt.RSSBytes,
		ExitCode:       rt.ExitCode,
		Signal:         rt.Signal,
	})
}

// Heartbeat reports busy/idle and periodic RSS updates.
func (r *SocketReporter) Heartbeat(h endpoint.Heartbeat) error {
	c := r.activeClient()
	if c == nil {
		return nil
	}
	state := h.State
	if state != "busy" && state != "idle" {
		state = "idle"
	}
	if err := c.SendHeartbeatEvidence(state, h.LastOutputAt, h.LastCPUChangeAt); err != nil {
		r.log.Debug("adapter heartbeat send failed", "error", err)
	}
	if h.RSSBytes != 0 {
		r.mu.Lock()
		changed := h.RSSBytes != r.lastRSS
		if changed {
			r.lastRSS = h.RSSBytes
		}
		r.mu.Unlock()
		if changed {
			if err := c.SendRuntime(Runtime{RSSBytes: h.RSSBytes}); err != nil {
				r.log.Debug("adapter runtime send failed", "error", err)
			}
		}
	}
	return nil
}

// ObserveProcess is a no-op over the socket: the endpoint polls the agent PID
// announced in hello.
func (r *SocketReporter) ObserveProcess(obs endpoint.ProcessObservation, observedStart string, at time.Time) error {
	return nil
}

// MarkGone reports known exit status and closes the socket connection. The
// endpoint preserves exit metadata even when it already observed the process
// death through its own poll, closing the race between the two paths.
func (r *SocketReporter) MarkGone(at time.Time, exitCode *int, signal *int) error {
	c := r.activeClient()
	if c == nil {
		return nil
	}
	if exitCode != nil || signal != nil {
		_ = c.SendRuntime(Runtime{ExitCode: exitCode, Signal: signal})
	}
	c.Close()
	return nil
}
