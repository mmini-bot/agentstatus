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
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	shimembed "github.com/mmini-bot/agentstatus/adapters/hermes/shim"
	"github.com/mmini-bot/agentstatus/internal/adapter"
	hermesadapter "github.com/mmini-bot/agentstatus/internal/adapters/hermes"
	"github.com/mmini-bot/agentstatus/internal/serve"
	"github.com/mmini-bot/agentstatus/internal/supervisor"
)

func adapterCLI(args []string) int {
	if len(args) == 0 {
		printAdapterUsage(os.Stderr)
		return 2
	}
	switch args[0] {
	case "hermes":
		return hermesCLI(args[1:])
	case "help", "-h", "--help":
		printAdapterUsage(os.Stdout)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "agentstatus adapter: unknown adapter %q\n\n", args[0])
		printAdapterUsage(os.Stderr)
		return 2
	}
}

func printAdapterUsage(w *os.File) {
	fmt.Fprint(w, `Usage:
  agentstatus adapter hermes [flags] -- <hermes command> [args...]
  agentstatus adapter hermes install-observer --agent-id ID --service-name NAME --runtime-dir DIR --adapter-socket PATH --shim-token-file PATH --harness-ref NAME [--corroborate MODE] [--plan] [--force]
  agentstatus adapter hermes doctor --agent-id ID [--json] [--runtime-dir DIR]
  agentstatus adapter hermes migrate --agent-id ID [--plan] [--start-observer]
  agentstatus adapter hermes print-shim
  agentstatus adapter hermes install-shim --dir DIR

Flags for the sidecar: --agent-id, --register or --adapter-socket PATH,
--operator NAME, --tool-hang-after (--register only; default 30m,
capped at 2h), --shim-wait (default 10s), then the harness command after --.
`)
}

func hermesCLI(args []string) int {
	return hermesCLIWithIO(args, os.Stdout, os.Stderr)
}

func hermesCLIWithIO(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "print-shim":
			if len(args) != 1 {
				fmt.Fprintf(stderr, "agentstatus adapter hermes print-shim: unexpected arguments: %s\n", strings.Join(args[1:], " "))
				return 2
			}
			_, _ = stdout.Write(shimembed.ShimSource)
			return 0
		case "install-shim":
			return hermesInstallShimCLI(args[1:], stdout, stderr)
		case "attach":
			return hermesAttachCLI(args[1:], stdout, stderr)
		case "install-observer":
			return hermesInstallObserverCLI(args[1:], stdout, stderr)
		case "doctor":
			return hermesDoctorCLI(args[1:], stdout, stderr)
		case "migrate":
			return hermesMigrateCLI(args[1:], stdout, stderr)
		case "help", "-h", "--help":
			printHermesUsage(stdout)
			return 0
		}
	}
	fs := flag.NewFlagSet("adapter hermes", flag.ContinueOnError)
	fs.SetOutput(stderr)
	agentID := fs.String("agent-id", "agent-"+randomHex(2), "agent ID used for supervisor registration")
	adapterSocket := fs.String("adapter-socket", "", "endpoint adapter Unix socket")
	register := fs.Bool("register", false, "register this agent with a supervisor and use the returned endpoint socket")
	supervisorSocket := fs.String("supervisor-socket", "", "supervisor control socket for --register (default: runtime-dir/control.sock)")
	operator := fs.String("operator", "", "static operator name sent to the endpoint (holder-only)")
	toolHangAfter := fs.Duration("tool-hang-after", hermesadapter.DefaultToolHangAfter, "hang threshold while a tool phase runs with --register, capped at 2h (configure endpoint tool_hang_after with --adapter-socket)")
	shimWait := fs.Duration("shim-wait", hermesadapter.DefaultShimWait, "how long to wait for the shim before sending a fallback hello")
	fs.Usage = func() {
		printHermesUsage(stdout)
		fmt.Fprintln(stdout, "Flags:")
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
	toolHangAfterSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "tool-hang-after" {
			toolHangAfterSet = true
		}
	})
	command := fs.Args()
	if len(command) == 0 || command[0] == "" {
		fmt.Fprintf(stderr, "agentstatus adapter hermes: a harness command is required after --\n\n")
		fs.Usage()
		return 2
	}
	if *adapterSocket != "" && *register {
		fmt.Fprintf(stderr, "agentstatus adapter hermes: --adapter-socket and --register are mutually exclusive\n")
		return 2
	}
	if *adapterSocket == "" && !*register {
		if socket := strings.TrimSpace(os.Getenv(adapter.AdapterSocketEnv)); socket != "" {
			*adapterSocket = socket
		}
	}
	if *adapterSocket == "" && !*register {
		fmt.Fprintf(stderr, "agentstatus adapter hermes: one of --adapter-socket or --register is required\n")
		return 2
	}
	if !*register && toolHangAfterSet {
		fmt.Fprintf(stderr, "agentstatus adapter hermes: --tool-hang-after requires --register; with --adapter-socket configure tool_hang_after on the endpoint or supervisor registration\n")
		return 2
	}
	if strings.TrimSpace(*agentID) == "" {
		fmt.Fprintf(stderr, "agentstatus adapter hermes: --agent-id must not be empty\n")
		return 2
	}
	if len(*operator) > adapter.MaxOperatorLength {
		fmt.Fprintf(stderr, "agentstatus adapter hermes: --operator exceeds %d bytes\n", adapter.MaxOperatorLength)
		return 2
	}
	if *toolHangAfter <= 0 {
		fmt.Fprintf(stderr, "agentstatus adapter hermes: --tool-hang-after must be positive\n")
		return 2
	}
	if *toolHangAfter > hermesadapter.MaxToolHangAfter {
		fmt.Fprintf(stderr, "agentstatus adapter hermes: --tool-hang-after capped at %s\n", hermesadapter.MaxToolHangAfter)
		*toolHangAfter = hermesadapter.MaxToolHangAfter
	}
	if *shimWait < 0 {
		fmt.Fprintf(stderr, "agentstatus adapter hermes: --shim-wait must not be negative\n")
		return 2
	}
	wait := *shimWait
	if wait == 0 {
		wait = time.Nanosecond
	}

	var registerFn func(pid int, start string) (string, error)
	if *register {
		control := *supervisorSocket
		if control == "" {
			control = filepath.Join(serve.DefaultRuntimeDir(), "control.sock")
		}
		registerFn = func(pid int, start string) (string, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			resp, err := supervisor.Client(ctx, control, supervisor.RegisterRequest{
				AgentID:       *agentID,
				AgentPID:      pid,
				AgentStart:    start,
				Harness:       hermesadapter.AdapterName,
				ToolHangAfter: serve.Duration(*toolHangAfter),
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

	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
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

	res, err := hermesadapter.Run(ctx, hermesadapter.Config{
		AgentID:       *agentID,
		SocketPath:    *adapterSocket,
		Register:      registerFn,
		Operator:      *operator,
		ToolHangAfter: *toolHangAfter,
		ShimWait:      wait,
		Command:       command,
		Stdin:         os.Stdin,
		Stdout:        stdout,
		Stderr:        stderr,
		Logger:        logger,
		StopSignal: func() os.Signal {
			if s := stopSignal.Load(); s > 0 {
				return syscall.Signal(s)
			}
			return syscall.SIGTERM
		},
	})
	if err != nil {
		fmt.Fprintf(stderr, "agentstatus adapter hermes: %v\n", err)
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

func printHermesUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: agentstatus adapter hermes [flags] -- <hermes command> [args...]
       agentstatus adapter hermes attach --agent-id ID --adapter-socket PATH --runtime-dir DIR --shim-token-file PATH --harness-ref NAME [--corroborate required|preferred|off] [--state-dir DIR]
       agentstatus adapter hermes install-observer --agent-id ID --service-name NAME --runtime-dir DIR --adapter-socket PATH --shim-token-file PATH --harness-ref NAME [--corroborate required|preferred|off] [--plan] [--force] [--scope user|system]
       agentstatus adapter hermes doctor --agent-id ID [--json] [--runtime-dir DIR] [--state-dir DIR]
       agentstatus adapter hermes migrate --agent-id ID [--plan] [--start-observer] [--plugin-dir DIR] [--supervisor-scope SCOPE]
       agentstatus adapter hermes print-shim
       agentstatus adapter hermes install-shim --dir DIR

Starts the harness as a child, creates a private event socket for the thin
Hermes plugin shim and exports its path as AGENTSTATUS_HERMES_EVENTS, then
reports status to an endpoint adapter socket. With --adapter-socket it talks
to an existing endpoint; with --register it registers with a supervisor first.
The sidecar exits with the harness exit status or 128+signal.

print-shim writes the Python plugin module source to stdout. install-shim
writes plugin.yaml and __init__.py into DIR, refuses to overwrite existing
files, and never edits Hermes configuration.

Flags:
`)
}

func hermesInstallShimCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("adapter hermes install-shim", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "target plugin directory")
	fs.Usage = func() {
		fmt.Fprintf(stdout, "Usage: agentstatus adapter hermes install-shim --dir DIR\n\nWrites plugin.yaml and __init__.py into DIR. Refuses to overwrite an\nexisting file and never edits harness configuration files.\n\nFlags:\n")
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
		fmt.Fprintf(stderr, "agentstatus adapter hermes install-shim: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	if strings.TrimSpace(*dir) == "" {
		fmt.Fprintf(stderr, "agentstatus adapter hermes install-shim: --dir is required\n")
		return 2
	}
	if err := installShimFiles(*dir); err != nil {
		fmt.Fprintf(stderr, "agentstatus adapter hermes install-shim: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "installed %s and %s\n",
		filepath.Join(*dir, "plugin.yaml"), filepath.Join(*dir, "__init__.py"))
	return 0
}

func installShimFiles(dir string) error {
	return hermesadapter.InstallShim(dir)
}
