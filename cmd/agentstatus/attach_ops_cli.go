package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"runtime"
	"strings"

	hermesadapter "github.com/mmini-bot/agentstatus/internal/adapters/hermes"
)

func hermesInstallObserverCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("adapter hermes install-observer", flag.ContinueOnError)
	fs.SetOutput(stderr)
	agentID := fs.String("agent-id", "", "agent ID observed by this observer")
	serviceName := fs.String("service-name", "", "service name prefix for our observer definition")
	runtimeDir := fs.String("runtime-dir", "", "short private runtime directory for the event socket")
	adapterSocket := fs.String("adapter-socket", "", "endpoint adapter Unix socket")
	shimTokenFile := fs.String("shim-token-file", "", "owner-only file holding the per-install shim token")
	harnessRef := fs.String("harness-ref", "", "systemd unit or launchd label of the harness")
	harnessImage := fs.String("harness-image", "", "Windows expected harness executable path glob for corroboration")
	identitySource := fs.String("identity-source", "", "Windows peer identity source: token (default: TCP owner table)")
	corroborate := fs.String("corroborate", hermesadapter.DefaultCorroborateModeForPlatform(runtime.GOOS), "supervisor corroboration mode: required, preferred, or off")
	plan := fs.Bool("plan", false, "print files and commands without writing or running anything")
	force := fs.Bool("force", false, "overwrite an existing observer service definition")
	scope := fs.String("scope", hermesadapter.ObserverServiceScopeUser, "Linux systemd scope: user or system")
	systemScope := fs.Bool("system", false, "shorthand for --scope system (prints sudo commands)")
	serviceUser := fs.String("service-user", "", "optional User= for a system-scope unit")
	stateDir := fs.String("state-dir", "", "optional observer state directory passed through to attach")
	binary := fs.String("binary", "", "path to the agentstatus binary (default: current executable)")
	fs.Usage = func() {
		fmt.Fprint(stdout, `Usage: agentstatus adapter hermes install-observer --agent-id ID --service-name NAME --runtime-dir DIR --adapter-socket PATH --shim-token-file PATH --harness-ref NAME [--corroborate required|preferred|off] [--plan] [--force] [--scope user|system]

Renders and installs only our own observer service definition. It never edits
the harness service definition. On macOS it writes a LaunchAgent plist under
~/Library/LaunchAgents and runs launchctl bootstrap. On Linux user scope it
writes ~/.config/systemd/user/<name>-observer@<id>.service and runs
systemctl --user daemon-reload and enable --now. System scope prints the exact
sudo commands instead of running them. --plan writes nothing.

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
		fmt.Fprintf(stderr, "agentstatus adapter hermes install-observer: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	if strings.TrimSpace(*agentID) == "" {
		fmt.Fprintf(stderr, "agentstatus adapter hermes install-observer: --agent-id is required\n")
		return 2
	}
	if strings.TrimSpace(*serviceName) == "" {
		fmt.Fprintf(stderr, "agentstatus adapter hermes install-observer: --service-name is required\n")
		return 2
	}
	if strings.TrimSpace(*runtimeDir) == "" {
		fmt.Fprintf(stderr, "agentstatus adapter hermes install-observer: --runtime-dir is required\n")
		return 2
	}
	if strings.TrimSpace(*adapterSocket) == "" {
		fmt.Fprintf(stderr, "agentstatus adapter hermes install-observer: --adapter-socket is required\n")
		return 2
	}
	if strings.TrimSpace(*shimTokenFile) == "" {
		fmt.Fprintf(stderr, "agentstatus adapter hermes install-observer: --shim-token-file is required\n")
		return 2
	}
	if strings.TrimSpace(*harnessRef) == "" {
		fmt.Fprintf(stderr, "agentstatus adapter hermes install-observer: --harness-ref is required\n")
		return 2
	}
	mode, err := hermesadapter.ParseCorroborateMode(*corroborate)
	if err != nil {
		fmt.Fprintf(stderr, "agentstatus adapter hermes install-observer: %v\n", err)
		return 2
	}
	if *systemScope {
		*scope = hermesadapter.ObserverServiceScopeSystem
	}
	if *scope != hermesadapter.ObserverServiceScopeUser && *scope != hermesadapter.ObserverServiceScopeSystem {
		fmt.Fprintf(stderr, "agentstatus adapter hermes install-observer: invalid --scope %q (want user or system)\n", *scope)
		return 2
	}
	cfg := hermesadapter.ObserverServiceConfig{
		AgentID:        *agentID,
		ServiceName:    *serviceName,
		RuntimeDir:     *runtimeDir,
		AdapterSocket:  *adapterSocket,
		ShimTokenFile:  *shimTokenFile,
		HarnessRef:     *harnessRef,
		HarnessImage:   *harnessImage,
		IdentitySource: *identitySource,
		Corroborate:    mode,
		StateDir:       *stateDir,
		Scope:          *scope,
		ServiceUser:    *serviceUser,
		Binary:         *binary,
	}
	res, err := hermesadapter.InstallObserverService(hermesadapter.InstallObserverOptions{
		Config: cfg,
		Plan:   *plan,
		Force:  *force,
		Start:  true,
		Out:    stdout,
		Stdout: stdout,
		Stderr: stderr,
	})
	if err != nil {
		fmt.Fprintf(stderr, "agentstatus adapter hermes install-observer: %v\n", err)
		return 1
	}
	if !*plan && cfg.Scope != hermesadapter.ObserverServiceScopeSystem {
		if res.Changed {
			fmt.Fprintf(stdout, "installed observer service definition %s\n", res.TargetPath)
		} else {
			fmt.Fprintf(stdout, "observer service definition %s is up to date\n", res.TargetPath)
		}
	}
	return 0
}

func hermesDoctorCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("adapter hermes doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	agentID := fs.String("agent-id", "", "agent ID to verify")
	jsonOut := fs.Bool("json", false, "print a JSON report")
	runtimeDir := fs.String("runtime-dir", "", "runtime directory for the endpoint status socket")
	stateDir := fs.String("state-dir", "", "observer state directory (default platform state directory)")
	fs.Usage = func() {
		fmt.Fprint(stdout, `Usage: agentstatus adapter hermes doctor --agent-id ID [--json] [--runtime-dir DIR] [--state-dir DIR]

Verifies that the observer holds its lock, the discovery record and event
socket permissions are correct, a live bound identity with a matching start
token exists, supervisor corroboration succeeds when required, and the
endpoint snapshot is reachable with external supervision and full observation.
Prints each failed check and exits non-zero on failure.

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
		fmt.Fprintf(stderr, "agentstatus adapter hermes doctor: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	if strings.TrimSpace(*agentID) == "" {
		fmt.Fprintf(stderr, "agentstatus adapter hermes doctor: --agent-id is required\n")
		return 2
	}
	report := hermesadapter.RunDoctor(hermesadapter.DoctorOptions{
		AgentID:    *agentID,
		StateDir:   *stateDir,
		RuntimeDir: *runtimeDir,
	})
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		failed := 0
		for _, c := range report.Checks {
			if c.Pass {
				if c.Reason != "" {
					fmt.Fprintf(stdout, "PASS %s (%s)\n", c.Name, c.Reason)
				} else {
					fmt.Fprintf(stdout, "PASS %s\n", c.Name)
				}
			} else {
				failed++
				fmt.Fprintf(stdout, "FAIL %s: %s\n", c.Name, c.Reason)
			}
		}
		if failed > 0 {
			fmt.Fprintf(stderr, "agentstatus adapter hermes doctor: %d check(s) failed\n", failed)
		}
	}
	if !report.Pass {
		return 1
	}
	return 0
}

func hermesMigrateCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("adapter hermes migrate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	agentID := fs.String("agent-id", "", "agent ID to migrate to attach mode")
	plan := fs.Bool("plan", false, "list steps and target files without writing or running anything")
	startObserver := fs.Bool("start-observer", false, "start the observer service after installing it")
	pluginDir := fs.String("plugin-dir", "", "installed Hermes plugin directory (default: HERMES_HOME/plugins/agentstatus or ~/.hermes/plugins/agentstatus)")
	shimDir := fs.String("shim-dir", "", "alias for --plugin-dir")
	stateDir := fs.String("state-dir", "", "observer state directory (default platform state directory)")
	runtimeDir := fs.String("runtime-dir", "", "observer runtime directory")
	adapterSocket := fs.String("adapter-socket", "", "endpoint adapter Unix socket")
	shimTokenFile := fs.String("shim-token-file", "", "owner-only shim token file (created if missing)")
	harnessRef := fs.String("harness-ref", "", "harness systemd unit or launchd label")
	harnessImage := fs.String("harness-image", "", "Windows expected harness executable path glob for corroboration")
	identitySource := fs.String("identity-source", "", "Windows peer identity source: token (default: TCP owner table)")
	serviceName := fs.String("service-name", "", "observer service name prefix (default agentstatus)")
	corroborate := fs.String("corroborate", "", "corroboration mode (default required)")
	scope := fs.String("scope", "", "Linux systemd scope: user or system (default user)")
	supervisorScope := fs.String("supervisor-scope", "", "systemd supervisor scope hint for corroboration: user, system, or empty (auto)")
	serviceUser := fs.String("service-user", "", "optional User= for a system-scope unit")
	binary := fs.String("binary", "", "path to the agentstatus binary (default: current executable)")
	fs.Usage = func() {
		fmt.Fprint(stdout, `Usage: agentstatus adapter hermes migrate --agent-id ID [--plan] [--start-observer]

Idempotent migration to attach mode. It writes or refreshes
observer-shim.json (agent_id, observer_rendezvous, shim_token) beside the
installed shim, ensures the owner-only shim token file, and installs the
observer service definition (starting it only with --start-observer). It never
edits harness files or the harness service definition. It prints the operator
instruction to restore the harness canonical definition through the harness's
own installer or restart path.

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
		fmt.Fprintf(stderr, "agentstatus adapter hermes migrate: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	if strings.TrimSpace(*agentID) == "" {
		fmt.Fprintf(stderr, "agentstatus adapter hermes migrate: --agent-id is required\n")
		return 2
	}
	if strings.TrimSpace(*corroborate) != "" {
		mode, err := hermesadapter.ParseCorroborateMode(*corroborate)
		if err != nil {
			fmt.Fprintf(stderr, "agentstatus adapter hermes migrate: %v\n", err)
			return 2
		}
		*corroborate = mode
	}
	if strings.TrimSpace(*supervisorScope) != "" {
		if err := hermesadapter.ValidateSupervisorScope(*supervisorScope); err != nil {
			fmt.Fprintf(stderr, "agentstatus adapter hermes migrate: %v\n", err)
			return 2
		}
	}
	pdir := *pluginDir
	if strings.TrimSpace(pdir) == "" {
		pdir = *shimDir
	}
	res, err := hermesadapter.RunMigrate(hermesadapter.MigrateOptions{
		AgentID:         *agentID,
		Plan:            *plan,
		StartObserver:   *startObserver,
		PluginDir:       pdir,
		StateDir:        *stateDir,
		RuntimeDir:      *runtimeDir,
		AdapterSocket:   *adapterSocket,
		ShimTokenFile:   *shimTokenFile,
		HarnessRef:      *harnessRef,
		HarnessImage:    *harnessImage,
		IdentitySource:  *identitySource,
		ServiceName:     *serviceName,
		Corroborate:     *corroborate,
		Scope:           *scope,
		SupervisorScope: *supervisorScope,
		ServiceUser:     *serviceUser,
		Binary:          *binary,
		Out:             stdout,
		Stdout:          stdout,
		Stderr:          stderr,
	})
	if err != nil {
		fmt.Fprintf(stderr, "agentstatus adapter hermes migrate: %v\n", err)
		return 1
	}
	if !*plan {
		fmt.Fprintf(stdout, "migrate: plugin config %s, service %s\n", res.PluginConfigPath, res.ServicePath)
	}
	return 0
}
