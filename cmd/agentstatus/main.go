// Command agentstatus exposes the live status of an agent over MCP.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/mcpserver"
	"github.com/mmini-bot/agentstatus/internal/policy"
)

func main() {
	os.Exit(realMain(os.Args[1:]))
}

func realMain(args []string) int {
	if len(args) == 0 {
		printTopUsage(os.Stderr)
		return 2
	}
	switch args[0] {
	case "run":
		return runCLI(args[1:])
	case "serve":
		return serveCLI(args[1:])
	case "supervise":
		return superviseCLI(args[1:])
	case "register":
		return registerCLI(args[1:])
	case "token":
		if len(args) < 2 || args[1] != "new" {
			printTopUsage(os.Stderr)
			return 2
		}
		return tokenNewCLI(args[2:])
	case "roster":
		return rosterCLI(args[1:])
	case "adapter-check":
		return adapterCheckCLI(args[1:])
	case "adapter":
		return adapterCLI(args[1:])
	case "help", "-h", "--help":
		printTopUsage(os.Stdout)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "agentstatus: unknown subcommand %q\n\n", args[0])
		printTopUsage(os.Stderr)
		return 2
	}
}

func printTopUsage(w *os.File) {
	fmt.Fprint(w, `Usage:
  agentstatus run [flags] -- <command> [args...]
  agentstatus serve [flags]
  agentstatus supervise [flags]
  agentstatus register [flags]
  agentstatus token new [flags]
  agentstatus roster <command> [flags]
  agentstatus adapter-check [flags] -- <adapter command> [args...]
  agentstatus adapter hermes [flags] -- <hermes command> [args...]
  agentstatus adapter hermes print-shim
  agentstatus adapter hermes install-shim --dir DIR

M2 provides the local wrapper, a standalone per-agent endpoint (serve), the
per-host supervisor (supervise), dynamic registration (register), and the
adapter socket protocol. M4 adds the roster policy backend and roster helper
commands (keygen, init, node/agent/holder/cred/key commands, sign, verify,
list, export-anchor, vectors). M5 adds resource subscriptions, the public
roster/rosterauth packages, fleetview, adapter-check, the adapter guide in
docs/adapters.md, and the Hermes Agent reference adapter sidecar and shim.
M7 adds elastic static re-attach and roster-backed dynamic registrations.
`)
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("reading randomness: %w", err)
	}
	return "ast_" + hex.EncodeToString(b), nil
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }

func (m *multiFlag) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			*m = append(*m, part)
		}
	}
	return nil
}

func tokenNewCLI(args []string) int {
	fs := flag.NewFlagSet("token new", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	name := fs.String("name", "token-"+randomHex(4), "token entry name (principal identity)")
	levelStr := fs.String("level", "2", "permission level (0-4 or none/presence/progress/runtime/holder)")
	validFor := fs.Duration("valid-for", 24*time.Hour, "credential lifetime from --not-before; 0 means no expiry unless --not-after is set")
	notBeforeStr := fs.String("not-before", "", "RFC3339 start of validity (default: now)")
	notAfterStr := fs.String("not-after", "", "RFC3339 end of validity (overrides --valid-for)")
	var agents multiFlag
	var holderFor multiFlag
	fs.Var(&agents, "agent", "agent ID this token may access; repeat or comma-separate (empty means all agents)")
	fs.Var(&holderFor, "holder-for", "agent ID for which this token is a named holder; repeat or comma-separate")
	fs.Usage = func() {
		fmt.Fprintf(os.Stdout, "Usage: agentstatus token new [flags]\n\n")
		fmt.Fprintf(os.Stdout, "Generates a random token, prints it once to stderr, and writes the JSON\ntoken entry (storing only its SHA-256 hash) to stdout.\n\nFlags:\n")
		fs.SetOutput(os.Stdout)
		fs.PrintDefaults()
		fs.SetOutput(os.Stderr)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "agentstatus token new: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	level, err := policy.ParseLevel(*levelStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentstatus token new: %v\n", err)
		return 2
	}
	if strings.TrimSpace(*name) == "" {
		fmt.Fprintf(os.Stderr, "agentstatus token new: --name must not be empty\n")
		return 2
	}
	if *validFor < 0 {
		fmt.Fprintf(os.Stderr, "agentstatus token new: --valid-for must not be negative\n")
		return 2
	}
	now := time.Now().UTC()
	notBefore := now
	if strings.TrimSpace(*notBeforeStr) != "" {
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(*notBeforeStr))
		if err != nil {
			fmt.Fprintf(os.Stderr, "agentstatus token new: invalid --not-before: expected RFC3339\n")
			return 2
		}
		notBefore = t.UTC()
	}
	var notAfter time.Time
	if strings.TrimSpace(*notAfterStr) != "" {
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(*notAfterStr))
		if err != nil {
			fmt.Fprintf(os.Stderr, "agentstatus token new: invalid --not-after: expected RFC3339\n")
			return 2
		}
		notAfter = t.UTC()
	} else if *validFor > 0 {
		notAfter = notBefore.Add(*validFor)
	}
	if !notAfter.IsZero() && !notBefore.Before(notAfter) {
		fmt.Fprintf(os.Stderr, "agentstatus token new: not_before must be before not_after\n")
		return 2
	}
	token, err := randomToken()
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentstatus token new: %v\n", err)
		return 1
	}
	entry := policy.NewEntry(*name, level, token, agents, holderFor, notBefore, notAfter)
	data, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentstatus token new: encoding entry: %v\n", err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "token (shown once): %s\n", token)
	fmt.Fprintf(os.Stdout, "%s\n", data)
	return 0
}

type runOptions struct {
	agentID      string
	tokenFile    string
	httpAddr     string
	httpExplicit bool
	stdio        bool
	stdioLevel   int
	idleAfter    time.Duration
	hangAfter    time.Duration
	staleAfter   time.Duration
	lostAfter    time.Duration
	retention    time.Duration
	heartbeat    time.Duration
	command      []string

	adapterSocket    string
	register         bool
	supervisorSocket string
}

func parseRunFlags(args []string) (*runOptions, int) {
	return parseRunFlagsTo(args, os.Stderr)
}

func parseRunFlagsTo(args []string, stderr io.Writer) (*runOptions, int) {
	opts := &runOptions{}
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opts.agentID, "agent-id", "agent-"+randomHex(2), "agent ID reported in the snapshot")
	fs.StringVar(&opts.tokenFile, "token-file", "", "path to the static-token JSON file (HTTP transport)")
	fs.StringVar(&opts.httpAddr, "http", "127.0.0.1:0", "loopback listen address for the Streamable HTTP endpoint at /mcp")
	fs.BoolVar(&opts.stdio, "stdio", false, "serve MCP over stdio instead of HTTP (mutually exclusive with --http)")
	fs.IntVar(&opts.stdioLevel, "stdio-level", 2, "permission level granted to the stdio caller (0-2 in M1)")
	fs.DurationVar(&opts.idleAfter, "idle-after", adapter.DefaultIdleAfter, "output/CPU inactivity that ends busy")
	fs.DurationVar(&opts.hangAfter, "hang-after", endpoint.DefaultHangAfter, "inactivity while busy that makes the agent stalled")
	fs.DurationVar(&opts.staleAfter, "stale-after", endpoint.DefaultStaleAfter, "heartbeat age after which availability fails closed to unknown")
	fs.DurationVar(&opts.lostAfter, "lost-after", endpoint.DefaultLostAfter, "heartbeat lost threshold (kept for compatibility; M1 maps stale heartbeats to unknown)")
	fs.DurationVar(&opts.retention, "retention", 24*time.Hour, "how long the endpoint keeps answering after the child exits")
	fs.DurationVar(&opts.retention, "retain", 24*time.Hour, "alias for --retention")
	fs.DurationVar(&opts.heartbeat, "heartbeat-interval", adapter.DefaultHeartbeatInterval, "wrapper heartbeat ticker interval")
	fs.StringVar(&opts.adapterSocket, "adapter-socket", "", "send adapter protocol messages to this endpoint Unix socket instead of embedding an endpoint")
	fs.BoolVar(&opts.register, "register", false, "register this agent with a supervisor control socket and use the endpoint it returns")
	fs.StringVar(&opts.supervisorSocket, "supervisor-socket", "", "supervisor control socket for --register (default: runtime-dir/control.sock)")
	fs.Usage = func() {
		fmt.Fprintf(os.Stdout, "Usage: agentstatus run [flags] -- <command> [args...]\n\n")
		fmt.Fprintf(os.Stdout, "Starts <command> in its own process group and serves status for it from an\nembedded MCP endpoint in the same process. Exits with the child's exit status\nafter the retention period (or when interrupted).\n\nWith --adapter-socket the command is wrapped as an adapter client talking to\nan existing endpoint socket instead of embedding an MCP endpoint. With\n--register it first registers the agent and its PID with a supervisor and\nthen talks to the endpoint socket the supervisor returns. In both external\nmodes run exits with the child's status as soon as the child exits because\nthe external endpoint owns retention.\n\nIn --stdio mode the MCP protocol owns stdin/stdout, so the child's stdout and\nstderr are forwarded to stderr and its stdin is /dev/null.\n\nFlags:\n")
		fs.SetOutput(os.Stdout)
		fs.PrintDefaults()
		fs.SetOutput(stderr)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, 0
		}
		return nil, 2
	}
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "http" {
			opts.httpExplicit = true
		}
	})
	if opts.adapterSocket == "" && !opts.register {
		if socket := strings.TrimSpace(os.Getenv(adapter.AdapterSocketEnv)); socket != "" {
			opts.adapterSocket = socket
		}
	}
	opts.command = fs.Args()
	if len(opts.command) == 0 || opts.command[0] == "" {
		fmt.Fprintf(stderr, "agentstatus run: a command is required after --\n\n")
		fs.Usage()
		return nil, 2
	}
	if opts.stdio && opts.httpExplicit {
		fmt.Fprintf(stderr, "agentstatus run: --stdio and --http are mutually exclusive\n")
		return nil, 2
	}
	if opts.adapterSocket != "" && opts.register {
		fmt.Fprintf(stderr, "agentstatus run: --adapter-socket and --register are mutually exclusive\n")
		return nil, 2
	}
	if (opts.adapterSocket != "" || opts.register) && opts.stdio {
		fmt.Fprintf(stderr, "agentstatus run: --stdio cannot be combined with an external endpoint flag\n")
		return nil, 2
	}
	if (opts.adapterSocket != "" || opts.register) && opts.httpExplicit {
		fmt.Fprintf(stderr, "agentstatus run: --http cannot be combined with an external endpoint flag\n")
		return nil, 2
	}
	if opts.stdioLevel < 0 || opts.stdioLevel > 2 {
		fmt.Fprintf(stderr, "agentstatus run: --stdio-level must be between 0 and 2 in M1\n")
		return nil, 2
	}
	if opts.idleAfter <= 0 {
		fmt.Fprintf(stderr, "agentstatus run: --idle-after must be positive\n")
		return nil, 2
	}
	if opts.hangAfter <= 0 {
		fmt.Fprintf(stderr, "agentstatus run: --hang-after must be positive\n")
		return nil, 2
	}
	if opts.staleAfter <= 0 {
		fmt.Fprintf(stderr, "agentstatus run: --stale-after must be positive\n")
		return nil, 2
	}
	if opts.lostAfter <= 0 {
		fmt.Fprintf(stderr, "agentstatus run: --lost-after must be positive\n")
		return nil, 2
	}
	if opts.retention < 0 {
		fmt.Fprintf(stderr, "agentstatus run: --retention must not be negative\n")
		return nil, 2
	}
	if opts.heartbeat <= 0 {
		fmt.Fprintf(stderr, "agentstatus run: --heartbeat-interval must be positive\n")
		return nil, 2
	}
	if opts.agentID == "" {
		fmt.Fprintf(stderr, "agentstatus run: --agent-id must not be empty\n")
		return nil, 2
	}
	if !opts.stdio {
		normalized, err := mcpserver.ValidateLoopbackListenAddr(opts.httpAddr)
		if err != nil {
			fmt.Fprintf(stderr, "agentstatus run: %v\n", err)
			return nil, 2
		}
		opts.httpAddr = normalized
	}
	return opts, -1
}

type adapterOutcome struct {
	res *adapter.Result
	err error
}

// Startup cleanup deadlines and the adapter runner are variables so tests can
// exercise the timeout branch deterministically.
var (
	adapterRun            = adapter.Run
	startupOutcomeTimeout = 5 * time.Second
	startupCleanupTimeout = time.Second
)

func stopExitCode(sig int32) int {
	if sig <= 0 {
		return 1
	}
	return 128 + int(sig)
}

func runCLI(args []string) int {
	stderr := os.Stderr
	opts, code := parseRunFlagsTo(args, stderr)
	if code >= 0 {
		return code
	}
	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))

	if opts.adapterSocket != "" || opts.register {
		return runExternalCLI(opts, logger)
	}

	var provider policy.PolicyProvider
	var staticTokens *policy.StaticTokens
	if !opts.stdio && opts.tokenFile != "" {
		p, err := policy.NewStaticTokens(opts.tokenFile, logger)
		if err != nil {
			logger.Error("static token source unavailable; callers fail closed to level 0 until it is valid", "error", err)
		}
		staticTokens = p
		provider = p
	}

	store := endpoint.NewStore(endpoint.Config{
		AgentID:    opts.agentID,
		StaleAfter: opts.staleAfter,
		LostAfter:  opts.lostAfter,
		HangAfter:  opts.hangAfter,
	})
	svc, err := mcpserver.New(mcpserver.Config{
		AgentID:    opts.agentID,
		Store:      store,
		Policy:     provider,
		Logger:     logger,
		StdioLevel: policy.Level(opts.stdioLevel),
		MaxLevel:   policy.LevelProgress,
	})
	if err != nil {
		fmt.Fprintf(stderr, "agentstatus run: %v\n", err)
		return 1
	}

	adapterCtx, cancelAdapter := context.WithCancel(context.Background())
	defer cancelAdapter()

	hupCh := make(chan os.Signal, 1)
	stopCh := make(chan os.Signal, 2)
	if staticTokens != nil {
		signal.Notify(hupCh, syscall.SIGHUP)
	}
	signal.Notify(stopCh, os.Interrupt, syscall.SIGTERM)
	stopNotify := make(chan struct{}, 1)
	signalStop := make(chan struct{})
	signalDone := make(chan struct{})
	var stopRequested atomic.Bool
	var stopSignal atomic.Int32
	var childPID atomic.Int64
	go func() {
		defer close(signalDone)
		for {
			select {
			case <-signalStop:
				return
			case <-hupCh:
				if staticTokens != nil {
					if err := staticTokens.Reload(); err != nil {
						logger.Error("reloading token file failed; callers fail closed to level 0", "error", err)
					}
				}
			case sig := <-stopCh:
				stopRequested.Store(true)
				if ss, ok := sig.(syscall.Signal); ok && ss > 0 {
					stopSignal.Store(int32(ss))
				} else {
					stopSignal.Store(int32(syscall.SIGTERM))
				}
				cancelAdapter()
				select {
				case stopNotify <- struct{}{}:
				default:
				}
				if pid := childPID.Load(); pid > 0 {
					_ = adapter.SignalGroup(int(pid), sig)
				}
			}
		}
	}()
	stopSignals := func() {
		signal.Stop(hupCh)
		signal.Stop(stopCh)
		close(signalStop)
		<-signalDone
	}

	// Bind the HTTP listener before launching the child so a bind failure can
	// never leave an unmanaged child behind.
	var httpServer *http.Server
	var listener net.Listener
	var stdioCancel context.CancelFunc
	var stdioErrCh chan error
	var httpErrCh chan error
	if !opts.stdio {
		ln, err := net.Listen("tcp", opts.httpAddr)
		if err != nil {
			fmt.Fprintf(stderr, "agentstatus run: listening on %s: %v\n", opts.httpAddr, err)
			stopSignals()
			svc.Close()
			return 1
		}
		if err := mcpserver.VerifyLoopbackListenerAddr(ln.Addr()); err != nil {
			_ = ln.Close()
			fmt.Fprintf(stderr, "agentstatus run: %v\n", err)
			stopSignals()
			svc.Close()
			return 1
		}
		listener = ln
	}

	readyCh := make(chan struct{}, 1)
	outcomeCh := make(chan adapterOutcome, 1)
	adapterCfg := adapter.Config{
		Store:             store,
		Command:           opts.command,
		Logger:            logger,
		IdleAfter:         opts.idleAfter,
		HeartbeatInterval: opts.heartbeat,
		OnStart: func(pid int) {
			childPID.Store(int64(pid))
			if stopRequested.Load() {
				sig := os.Signal(syscall.SIGTERM)
				if s := stopSignal.Load(); s > 0 {
					sig = syscall.Signal(s)
				}
				_ = adapter.SignalGroup(pid, sig)
				cancelAdapter()
			}
		},
		OnReady: func() {
			select {
			case readyCh <- struct{}{}:
			default:
			}
		},
		StopSignal: func() os.Signal {
			if s := stopSignal.Load(); s > 0 {
				return syscall.Signal(s)
			}
			return syscall.SIGTERM
		},
	}
	if opts.stdio {
		// In stdio mode MCP owns stdin/stdout; keep the MCP stream clean.
		adapterCfg.Stdin = nil
		adapterCfg.Stdout = stderr
		adapterCfg.Stderr = stderr
	} else {
		adapterCfg.Stdin = os.Stdin
		adapterCfg.Stdout = os.Stdout
		adapterCfg.Stderr = stderr
	}
	go func() {
		res, err := adapterRun(adapterCtx, adapterCfg)
		outcomeCh <- adapterOutcome{res: res, err: err}
	}()

	waitForOutcome := func() (adapterOutcome, bool) {
		select {
		case o := <-outcomeCh:
			return o, true
		case <-time.After(startupOutcomeTimeout):
			if pid := childPID.Load(); pid > 0 {
				_ = adapter.SignalGroup(int(pid), syscall.SIGKILL)
			}
			select {
			case o := <-outcomeCh:
				return o, true
			case <-time.After(startupCleanupTimeout):
				return adapterOutcome{err: errors.New("timed out waiting for child cleanup")}, false
			}
		}
	}

	var outcome adapterOutcome
	haveOutcome := false
	startupCleanupTimedOut := false
startupWait:
	for {
		select {
		case <-readyCh:
			if stopRequested.Load() {
				cancelAdapter()
				outcome, haveOutcome = waitForOutcome()
				if !haveOutcome {
					startupCleanupTimedOut = true
				}
			}
			break startupWait
		case o := <-outcomeCh:
			outcome = o
			haveOutcome = true
			break startupWait
		case <-stopNotify:
			cancelAdapter()
			outcome, haveOutcome = waitForOutcome()
			if !haveOutcome {
				startupCleanupTimedOut = true
			}
			break startupWait
		}
	}

	stdioExited := false
	if startupCleanupTimedOut {
		// A cleanup timeout during startup is terminal. Never fall through
		// into serving: keep the cleanup error, close the listener, stop
		// signal handling, and make one final bounded SIGKILL attempt against
		// the published child group before returning.
		if pid := childPID.Load(); pid > 0 {
			_ = adapter.SignalGroup(int(pid), syscall.SIGKILL)
		}
		fmt.Fprintf(stderr, "agentstatus run: %v\n", outcome.err)
		cleanupServing(svc, httpServer, listener, stdioCancel, stdioErrCh, !stdioExited, opts.stdio)
		stopSignals()
		return 1
	}
	if !haveOutcome {
		if opts.stdio {
			ctx, cancel := context.WithCancel(context.Background())
			stdioCancel = cancel
			stdioErrCh = make(chan error, 1)
			go func() {
				stdioErrCh <- svc.ServeStdio(ctx)
			}()
		} else {
			fmt.Fprintf(stderr, "agentstatus: MCP endpoint listening on http://%s/mcp\n", listener.Addr().String())
			httpServer = &http.Server{
				Handler:           svc.Handler(),
				ReadHeaderTimeout: 10 * time.Second,
			}
			httpErrCh = make(chan error, 1)
			go func() {
				httpErrCh <- httpServer.Serve(listener)
			}()
		}

		stopNotifyCh := stopNotify
		stdioCh := stdioErrCh
		httpCh := httpErrCh
	outcomeWait:
		for {
			select {
			case o := <-outcomeCh:
				outcome = o
				haveOutcome = true
				break outcomeWait
			case <-stopNotifyCh:
				stopNotifyCh = nil
			case err := <-stdioCh:
				stdioCh = nil
				stdioExited = true
				if err != nil {
					logger.Warn("stdio transport terminated", "error", err)
				}
				stopRequested.Store(true)
				cancelAdapter()
				if pid := childPID.Load(); pid > 0 {
					_ = adapter.SignalGroup(int(pid), syscall.SIGTERM)
				}
			case err := <-httpCh:
				httpCh = nil
				if err != nil && !errors.Is(err, http.ErrServerClosed) {
					logger.Error("HTTP transport terminated", "error", err)
				}
				stopRequested.Store(true)
				cancelAdapter()
				if pid := childPID.Load(); pid > 0 {
					_ = adapter.SignalGroup(int(pid), syscall.SIGTERM)
				}
			}
		}
	}

	childPID.Store(0)
	if outcome.err != nil {
		fmt.Fprintf(stderr, "agentstatus run: %v\n", outcome.err)
		cleanupServing(svc, httpServer, listener, stdioCancel, stdioErrCh, !stdioExited, opts.stdio)
		stopSignals()
		if stopRequested.Load() && errors.Is(outcome.err, context.Canceled) {
			return stopExitCode(stopSignal.Load())
		}
		return 127
	}
	if outcome.res == nil {
		cleanupServing(svc, httpServer, listener, stdioCancel, stdioErrCh, !stdioExited, opts.stdio)
		stopSignals()
		return 1
	}
	if opts.retention > 0 && !stopRequested.Load() {
		remaining := opts.retention
		if !outcome.res.ExitedAt.IsZero() {
			remaining -= time.Since(outcome.res.ExitedAt)
		}
		if remaining > 0 {
			timer := time.NewTimer(remaining)
			stdioCh := stdioErrCh
			httpCh := httpErrCh
			select {
			case <-timer.C:
			case <-stopNotify:
				stopRequested.Store(true)
				timer.Stop()
			case err := <-stdioCh:
				stdioExited = true
				if err != nil {
					logger.Warn("stdio transport terminated during retention", "error", err)
				}
				timer.Stop()
			case err := <-httpCh:
				if err != nil && !errors.Is(err, http.ErrServerClosed) {
					logger.Error("HTTP transport terminated during retention", "error", err)
				}
				timer.Stop()
			}
		}
	}
	cleanupServing(svc, httpServer, listener, stdioCancel, stdioErrCh, !stdioExited, opts.stdio)
	stopSignals()
	res := outcome.res
	if res.Signaled {
		return 128 + res.Signal
	}
	if res.ExitCode < 0 {
		return 1
	}
	return res.ExitCode
}

func cleanupServing(svc *mcpserver.Service, httpServer *http.Server, listener net.Listener, stdioCancel context.CancelFunc, stdioErrCh <-chan error, waitStdio bool, isStdio bool) {
	if httpServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if err := httpServer.Shutdown(ctx); err != nil {
			_ = httpServer.Close()
		}
		cancel()
	}
	if listener != nil {
		_ = listener.Close()
	}
	if stdioCancel != nil {
		stdioCancel()
		if waitStdio && isStdio && stdioErrCh != nil {
			select {
			case <-stdioErrCh:
			case <-time.After(2 * time.Second):
			}
		}
	}
	if svc != nil {
		svc.Close()
	}
}
