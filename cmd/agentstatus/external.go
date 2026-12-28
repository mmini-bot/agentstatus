package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/serve"
	"github.com/mmini-bot/agentstatus/internal/supervisor"
)

func runExternalCLI(opts *runOptions, logger *slog.Logger) int {
	stderr := os.Stderr
	socket := opts.adapterSocket
	var registerFn func(pid int, start string) (string, error)
	if opts.register {
		control := opts.supervisorSocket
		if control == "" {
			control = filepath.Join(serve.DefaultRuntimeDir(), "control.sock")
		}
		registerFn = func(pid int, start string) (string, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			resp, err := supervisor.Client(ctx, control, supervisor.RegisterRequest{
				AgentID:    opts.agentID,
				AgentPID:   pid,
				AgentStart: start,
				Harness:    "generic-wrapper",
				TokenFile:  opts.tokenFile,
				Retention:  serve.Duration(opts.retention),
				StaleAfter: serve.Duration(opts.staleAfter),
				LostAfter:  serve.Duration(opts.lostAfter),
				HangAfter:  serve.Duration(opts.hangAfter),
			})
			if err != nil {
				return "", fmt.Errorf("registering with supervisor: %w", err)
			}
			if !resp.OK {
				return "", fmt.Errorf("registration rejected: %s", resp.Reason)
			}
			return resp.AdapterSocket, nil
		}
	}
	reporter := adapter.NewSocketReporter(adapter.SocketReporterConfig{
		Logger:         logger,
		AdapterName:    "generic-wrapper",
		AdapterVersion: "0.3.0",
		Signals:        []string{adapter.SignalHeartbeat, adapter.SignalProcess, adapter.SignalRuntime, adapter.SignalActivity},
		SocketPath:     socket,
		Register:       registerFn,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopCh := make(chan os.Signal, 2)
	signal.Notify(stopCh, os.Interrupt, syscall.SIGTERM)
	defer func() {
		signal.Stop(stopCh)
		close(stopCh)
	}()
	var stopSignal atomic.Int32
	go func() {
		sig, ok := <-stopCh
		if !ok {
			return
		}
		if ss, ok := sig.(syscall.Signal); ok && ss > 0 {
			stopSignal.Store(int32(ss))
		} else {
			stopSignal.Store(int32(syscall.SIGTERM))
		}
		cancel()
	}()

	cfg := adapter.Config{
		Reporter:          reporter,
		Command:           opts.command,
		Stdin:             os.Stdin,
		Stdout:            os.Stdout,
		Stderr:            stderr,
		Logger:            logger,
		IdleAfter:         opts.idleAfter,
		HeartbeatInterval: opts.heartbeat,
		StopSignal: func() os.Signal {
			if s := stopSignal.Load(); s > 0 {
				return syscall.Signal(s)
			}
			return syscall.SIGTERM
		},
	}
	res, err := adapterRun(ctx, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "agentstatus run: %v\n", err)
		if stopSignal.Load() > 0 && errors.Is(err, context.Canceled) {
			return stopExitCode(stopSignal.Load())
		}
		return 127
	}
	if res == nil {
		return 1
	}
	if res.Signaled {
		return 128 + res.Signal
	}
	if res.ExitCode < 0 {
		return 1
	}
	return res.ExitCode
}
