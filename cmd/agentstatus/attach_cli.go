package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	hermesadapter "github.com/mmini-bot/agentstatus/internal/adapters/hermes"
)

func hermesAttachCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("adapter hermes attach", flag.ContinueOnError)
	fs.SetOutput(stderr)
	agentID := fs.String("agent-id", "", "agent ID observed by this observer")
	adapterSocket := fs.String("adapter-socket", "", "endpoint adapter Unix socket")
	runtimeDir := fs.String("runtime-dir", "", "short private runtime directory for the event socket (default /tmp/agentstatus-<uid>)")
	stateDir := fs.String("state-dir", "", "observer state directory (default platform state directory)")
	shimTokenFile := fs.String("shim-token-file", "", "owner-only file holding the per-install shim token")
	corroborate := fs.String("corroborate", hermesadapter.DefaultCorroborateModeForPlatform(runtime.GOOS), "supervisor corroboration mode: required, preferred, or off")
	harnessRef := fs.String("harness-ref", "", "supervisor reference for corroboration (systemd unit or launchd label)")
	harnessImage := fs.String("harness-image", "", "Windows expected harness executable path glob for corroboration")
	identitySource := fs.String("identity-source", "", "Windows peer identity source: token (default: TCP owner table)")
	serviceName := fs.String("service-name", "", "observer service name used for Windows task lookup")
	supervisorScope := fs.String("supervisor-scope", "", "systemd scope hint for corroboration: user, system, or empty (auto)")
	fs.Usage = func() {
		fmt.Fprint(stdout, `Usage: agentstatus adapter hermes attach --agent-id ID --adapter-socket PATH --runtime-dir DIR --shim-token-file PATH --harness-ref NAME [--corroborate required|preferred|off] [--state-dir DIR]

Watches an already-running Hermes harness as a sibling observer service, publishes
the per-user discovery record, accepts the private shim v1 channel and reports
status to the endpoint adapter socket. Exits 0 when another observer already
holds the per-agent lock.

Flags:
`)
		fs.SetOutput(stdout)
		fs.PrintDefaults()
		fs.SetOutput(stderr)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "agentstatus adapter hermes attach: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	if strings.TrimSpace(*agentID) == "" {
		fmt.Fprintf(stderr, "agentstatus adapter hermes attach: --agent-id is required\n")
		return 2
	}
	if strings.TrimSpace(*adapterSocket) == "" {
		fmt.Fprintf(stderr, "agentstatus adapter hermes attach: --adapter-socket is required\n")
		return 2
	}
	if strings.TrimSpace(*runtimeDir) == "" {
		fmt.Fprintf(stderr, "agentstatus adapter hermes attach: --runtime-dir is required\n")
		return 2
	}
	if strings.TrimSpace(*shimTokenFile) == "" {
		fmt.Fprintf(stderr, "agentstatus adapter hermes attach: --shim-token-file is required\n")
		return 2
	}
	mode, err := hermesadapter.ParseCorroborateMode(*corroborate)
	if err != nil {
		fmt.Fprintf(stderr, "agentstatus adapter hermes attach: %v\n", err)
		return 2
	}
	if mode != hermesadapter.CorroborateOff && strings.TrimSpace(*harnessRef) == "" {
		fmt.Fprintf(stderr, "agentstatus adapter hermes attach: --harness-ref is required when --corroborate is %s\n", mode)
		return 2
	}
	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopCh := make(chan os.Signal, 2)
	signal.Notify(stopCh, os.Interrupt, syscall.SIGTERM)
	defer func() {
		signal.Stop(stopCh)
		close(stopCh)
	}()
	go func() {
		select {
		case <-stopCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	err = hermesadapter.RunAttach(ctx, hermesadapter.AttachConfig{
		AgentID:         *agentID,
		AdapterSocket:   *adapterSocket,
		RuntimeDir:      *runtimeDir,
		StateDir:        *stateDir,
		ShimTokenFile:   *shimTokenFile,
		HarnessRef:      *harnessRef,
		HarnessImage:    *harnessImage,
		IdentitySource:  *identitySource,
		ServiceName:     *serviceName,
		Corroborate:     mode,
		SupervisorScope: *supervisorScope,
		Logger:          logger,
	})
	if err != nil {
		fmt.Fprintf(stderr, "agentstatus adapter hermes attach: %v\n", err)
		return 1
	}
	return 0
}
