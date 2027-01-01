package hermes

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
)

const goldenPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>agentstatus.observer.agent-build</string>
	<key>ProgramArguments</key>
	<array>
		<string>/opt/bin/agentstatus</string>
		<string>adapter</string>
		<string>hermes</string>
		<string>attach</string>
		<string>--agent-id</string>
		<string>agent-build</string>
		<string>--adapter-socket</string>
		<string>/tmp/agentstatus-501/agents/agent-build/adapter.sock</string>
		<string>--runtime-dir</string>
		<string>/tmp/agentstatus-501</string>
		<string>--shim-token-file</string>
		<string>/home/ops/.local/state/agentstatus/agents/agent-build/shim-token</string>
		<string>--harness-ref</string>
		<string>hermes.service</string>
		<string>--corroborate</string>
		<string>required</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>ThrottleInterval</key>
	<integer>5</integer>
	<key>ProcessType</key>
	<string>Background</string>
	<key>StandardOutPath</key>
	<string>/home/ops/Library/Logs/agentstatus/observer-agent-build.out.log</string>
	<key>StandardErrorPath</key>
	<string>/home/ops/Library/Logs/agentstatus/observer-agent-build.err.log</string>
</dict>
</plist>
`

const goldenUnit = `[Unit]
Description=AgentStatus observer for agent-build
After=hermes.service
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=/opt/bin/agentstatus adapter hermes attach --agent-id agent-build --adapter-socket /tmp/agentstatus-501/agents/agent-build/adapter.sock --runtime-dir /tmp/agentstatus-501 --shim-token-file /home/ops/.local/state/agentstatus/agents/agent-build/shim-token --harness-ref hermes.service --corroborate required
Restart=always
RestartSec=2

[Install]
WantedBy=default.target
`

func goldenConfig() ObserverServiceConfig {
	return ObserverServiceConfig{
		AgentID:       "agent-build",
		ServiceName:   "agentstatus",
		RuntimeDir:    "/tmp/agentstatus-501",
		AdapterSocket: "/tmp/agentstatus-501/agents/agent-build/adapter.sock",
		ShimTokenFile: "/home/ops/.local/state/agentstatus/agents/agent-build/shim-token",
		HarnessRef:    "hermes.service",
		Corroborate:   "required",
		Binary:        "/opt/bin/agentstatus",
		HomeDir:       "/home/ops",
		UID:           501,
	}
}

func makeRunner(record *[]string, errOn string) CommandRunner {
	return func(_, _ io.Writer, name string, args ...string) error {
		line := name + " " + strings.Join(args, " ")
		*record = append(*record, line)
		if errOn != "" && strings.Contains(line, errOn) {
			return errors.New("injected command failure")
		}
		return nil
	}
}

func TestGoldenRenderedPlistAndUnit(t *testing.T) {
	cfg := goldenConfig()
	plist, err := RenderLaunchdPlist(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if plist != goldenPlist {
		t.Fatalf("plist mismatch:\n--- got ---\n%s\n--- want ---\n%s", plist, goldenPlist)
	}
	unit, err := RenderSystemdUnit(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if unit != goldenUnit {
		t.Fatalf("unit mismatch:\n--- got ---\n%s\n--- want ---\n%s", unit, goldenUnit)
	}
	sysCfg := cfg
	sysCfg.Scope = ObserverServiceScopeSystem
	sysCfg.ServiceUser = "ops"
	sysUnit, err := RenderSystemdUnit(sysCfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sysUnit, "WantedBy=multi-user.target") || !strings.Contains(sysUnit, "User=ops\n") {
		t.Fatalf("system unit missing directives:\n%s", sysUnit)
	}
	if cfg.LaunchdPlistPath() != "/home/ops/Library/LaunchAgents/agentstatus.observer.agent-build.plist" {
		t.Fatalf("plist path = %q", cfg.LaunchdPlistPath())
	}
	if cfg.SystemdUnitPath() != "/home/ops/.config/systemd/user/agentstatus-observer@agent-build.service" {
		t.Fatalf("user unit path = %q", cfg.SystemdUnitPath())
	}
	if sysCfg.SystemdUnitPath() != "/etc/systemd/system/agentstatus-observer@agent-build.service" {
		t.Fatalf("system unit path = %q", sysCfg.SystemdUnitPath())
	}
}

func TestInstallObserverPlanNoWrites(t *testing.T) {
	home := t.TempDir()
	cfg := goldenConfig()
	cfg.Platform = "linux"
	cfg.HomeDir = home
	var out bytes.Buffer
	called := false
	res, err := InstallObserverService(InstallObserverOptions{
		Config: cfg, Plan: true, Out: &out,
		Runner: func(_, _ io.Writer, name string, args ...string) error { called = true; return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("plan ran a command")
	}
	if _, err := os.Lstat(res.TargetPath); !os.IsNotExist(err) {
		t.Fatalf("plan wrote %s: %v", res.TargetPath, err)
	}
	if _, err := os.Lstat(filepath.Join(home, ".config")); !os.IsNotExist(err) {
		t.Fatalf("plan created config dir: %v", err)
	}
	text := out.String()
	for _, want := range []string{
		"file: " + res.TargetPath,
		"command: systemctl --user daemon-reload",
		"command: systemctl --user enable --now agentstatus-observer@agent-build.service",
		"ExecStart=/opt/bin/agentstatus",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("plan output missing %q:\n%s", want, text)
		}
	}
}

func TestInstallObserverLinuxUserScopeIdempotentAndForce(t *testing.T) {
	home := t.TempDir()
	cfg := goldenConfig()
	cfg.Platform = "linux"
	cfg.HomeDir = home
	var cmds []string
	var out bytes.Buffer
	opts := InstallObserverOptions{
		Config: cfg, Start: true, Out: &out,
		Runner:      makeRunner(&cmds, ""),
		ActiveCheck: func() (bool, error) { return true, nil },
	}
	res, err := InstallObserverService(opts)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Changed {
		t.Fatal("first install did not report changed")
	}
	wantPath := filepath.Join(home, ".config", "systemd", "user", "agentstatus-observer@agent-build.service")
	if res.TargetPath != wantPath {
		t.Fatalf("target = %q, want %q", res.TargetPath, wantPath)
	}
	data, err := os.ReadFile(wantPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != goldenUnit {
		t.Fatalf("installed unit mismatch:\n%s", data)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(wantPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o644 {
			t.Fatalf("unit mode = %04o, want 0644", info.Mode().Perm())
		}
	}
	if len(cmds) != 2 || cmds[0] != "systemctl --user daemon-reload" ||
		cmds[1] != "systemctl --user enable --now agentstatus-observer@agent-build.service" {
		t.Fatalf("commands = %v", cmds)
	}
	cmds = nil
	res2, err := InstallObserverService(opts)
	if err != nil {
		t.Fatal(err)
	}
	if res2.Changed || len(cmds) != 0 {
		t.Fatalf("idempotent rerun changed=%v cmds=%v", res2.Changed, cmds)
	}
	if err := os.WriteFile(wantPath, []byte("[Unit]\nDescription=foreign\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallObserverService(opts); err == nil || !strings.Contains(err.Error(), "without --force") {
		t.Fatalf("overwrite without --force error = %v", err)
	}
	if data, _ := os.ReadFile(wantPath); string(data) != "[Unit]\nDescription=foreign\n" {
		t.Fatalf("existing definition modified without force: %s", data)
	}
	opts.Force = true
	cmds = nil
	res3, err := InstallObserverService(opts)
	if err != nil {
		t.Fatal(err)
	}
	if !res3.Changed || len(cmds) != 2 {
		t.Fatalf("forced overwrite changed=%v cmds=%v", res3.Changed, cmds)
	}
	if data, _ := os.ReadFile(wantPath); string(data) != goldenUnit {
		t.Fatalf("forced overwrite content mismatch")
	}
}

func TestInstallObserverLinuxSystemScopePrintsSudoCommands(t *testing.T) {
	cfg := goldenConfig()
	cfg.Platform = "linux"
	cfg.Scope = ObserverServiceScopeSystem
	cfg.ServiceUser = "ops"
	var out bytes.Buffer
	called := false
	_, err := InstallObserverService(InstallObserverOptions{
		Config: cfg, Start: true, Out: &out,
		Runner: func(_, _ io.Writer, _ string, _ ...string) error { called = true; return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("system scope executed a command instead of printing sudo commands")
	}
	text := out.String()
	for _, want := range []string{
		"sudo tee /etc/systemd/system/agentstatus-observer@agent-build.service",
		"sudo systemctl daemon-reload",
		"sudo systemctl enable --now agentstatus-observer@agent-build.service",
		"WantedBy=multi-user.target",
		"User=ops",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("system scope output missing %q:\n%s", want, text)
		}
	}
	if _, err := os.Lstat("/etc/systemd/system/agentstatus-observer@agent-build.service"); !os.IsNotExist(err) {
		t.Fatalf("system scope wrote unit: %v", err)
	}
}

func TestInstallObserverDarwinLaunchAgent(t *testing.T) {
	home := t.TempDir()
	cfg := goldenConfig()
	cfg.Platform = "darwin"
	cfg.HomeDir = home
	var cmds []string
	var out bytes.Buffer
	opts := InstallObserverOptions{Config: cfg, Start: true, Out: &out, Runner: makeRunner(&cmds, "")}
	res, err := InstallObserverService(opts)
	if err != nil {
		t.Fatal(err)
	}
	wantPath := filepath.Join(home, "Library", "LaunchAgents", "agentstatus.observer.agent-build.plist")
	if res.TargetPath != wantPath {
		t.Fatalf("target = %q, want %q", res.TargetPath, wantPath)
	}
	data, err := os.ReadFile(wantPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"<key>RunAtLoad</key>", "<key>KeepAlive</key>", "<key>ThrottleInterval</key>",
		"<integer>5</integer>", "<string>Background</string>",
		filepath.Join(home, "Library", "Logs", "agentstatus", "observer-agent-build.out.log"),
	} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("plist missing %q:\n%s", want, data)
		}
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(wantPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o644 {
			t.Fatalf("plist mode = %04o, want 0644", info.Mode().Perm())
		}
	}
	if len(cmds) != 1 || cmds[0] != "launchctl bootstrap gui/501 "+wantPath {
		t.Fatalf("commands = %v", cmds)
	}
	// A second install probes the single service target and does not
	// bootstrap the already loaded job again.
	cmds = nil
	if _, err := InstallObserverService(opts); err != nil {
		t.Fatalf("repeat darwin install: %v", err)
	}
	wantPrint := fmt.Sprintf("launchctl print gui/%d/%s", cfg.UID, cfg.LaunchdLabel())
	if len(cmds) != 1 || cmds[0] != wantPrint {
		t.Fatalf("repeat darwin commands = %v, want [%s]", cmds, wantPrint)
	}
	logInfo, err := os.Stat(filepath.Join(home, "Library", "Logs", "agentstatus"))
	if err != nil || !logInfo.IsDir() {
		t.Fatalf("log dir missing: %v", err)
	}
	// Plan writes nothing.
	home2 := t.TempDir()
	cfg2 := goldenConfig()
	cfg2.Platform = "darwin"
	cfg2.HomeDir = home2
	var out2 bytes.Buffer
	cmds = nil
	if _, err := InstallObserverService(InstallObserverOptions{Config: cfg2, Plan: true, Out: &out2, Runner: makeRunner(&cmds, "")}); err != nil {
		t.Fatal(err)
	}
	if len(cmds) != 0 {
		t.Fatalf("darwin plan ran commands: %v", cmds)
	}
	if _, err := os.Lstat(filepath.Join(home2, "Library")); !os.IsNotExist(err) {
		t.Fatalf("darwin plan created files: %v", err)
	}
	if !strings.Contains(out2.String(), "command: launchctl bootstrap gui/501 ") {
		t.Fatalf("darwin plan missing bootstrap:\n%s", out2.String())
	}
}

func TestMigrateIdempotentFileModesAndPlanWritesNothing(t *testing.T) {
	base := t.TempDir()
	pluginDir := filepath.Join(base, "hermes", "plugins", "agentstatus")
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pluginDir, "__init__.py"), []byte("# shim\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(base, "state")
	runtimeDir, err := os.MkdirTemp("/tmp", "as-mig-rt-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(runtimeDir)
	home := filepath.Join(base, "home")
	makeOpts := func(plan bool) MigrateOptions {
		return MigrateOptions{
			AgentID:     "agent-mig",
			Plan:        plan,
			PluginDir:   pluginDir,
			StateDir:    stateDir,
			RuntimeDir:  runtimeDir,
			HarnessRef:  "hermes.service",
			ServiceName: "agentstatus",
			HomeDir:     home,
			Binary:      "/opt/bin/agentstatus",
			Platform:    "linux",
			Out:         io.Discard,
		}
	}

	// Plan writes nothing and lists steps and target files.
	var planOut bytes.Buffer
	planOpts := makeOpts(true)
	planOpts.Out = &planOut
	if _, err := RunMigrate(planOpts); err != nil {
		t.Fatalf("plan migrate: %v", err)
	}
	for _, p := range []string{stateDir, home, filepath.Join(pluginDir, "observer-shim.json"),
		filepath.Join(home, ".config")} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("plan created %s: %v", p, err)
		}
	}
	planText := planOut.String()
	for _, want := range []string{"step 1:", "target file:", "observer-shim.json", "operator instruction", "canonical"} {
		if !strings.Contains(planText, want) {
			t.Fatalf("plan output missing %q:\n%s", want, planText)
		}
	}

	// Actual migration (no start): writes plugin config, token, service unit.
	var cmds []string
	var out bytes.Buffer
	opts := makeOpts(false)
	opts.Out = &out
	opts.Runner = makeRunner(&cmds, "")
	res, err := RunMigrate(opts)
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if len(cmds) != 0 {
		t.Fatalf("migrate without --start-observer ran commands: %v", cmds)
	}
	if !res.Changed {
		t.Fatal("first migrate reported unchanged")
	}
	if !strings.Contains(out.String(), "canonical") || !strings.Contains(out.String(), "operator instruction") {
		t.Fatalf("migrate output missing operator instruction:\n%s", out.String())
	}
	pluginConfigPath := filepath.Join(pluginDir, "observer-shim.json")
	assertPrivateFile(t, pluginConfigPath)
	var cfg ShimPluginConfig
	data, _ := os.ReadFile(pluginConfigPath)
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.AgentID != "agent-mig" || cfg.ObserverRendezvous != stateDir || !validShimToken(cfg.ShimToken) {
		t.Fatalf("plugin config = %+v", cfg)
	}
	tokenPath := filepath.Join(stateDir, "agents", "agent-mig", "shim-token")
	assertPrivateFile(t, tokenPath)
	tok, err := readShimTokenFile(tokenPath)
	if err != nil || tok != cfg.ShimToken {
		t.Fatalf("token file = (%q, %v), config token %q", tok, err, cfg.ShimToken)
	}
	unitPath := filepath.Join(home, ".config", "systemd", "user", "agentstatus-observer@agent-mig.service")
	if runtime.GOOS != "windows" {
		uinfo, err := os.Lstat(unitPath)
		if err != nil {
			t.Fatal(err)
		}
		if uinfo.Mode().Perm() != 0o644 {
			t.Fatalf("unit mode = %04o, want 0644", uinfo.Mode().Perm())
		}
	}
	unitData, _ := os.ReadFile(unitPath)
	for _, want := range []string{
		"--agent-id agent-mig",
		"--shim-token-file " + tokenPath,
		"--harness-ref hermes.service",
		"--state-dir " + stateDir,
	} {
		if !strings.Contains(string(unitData), want) {
			t.Fatalf("migrated unit missing %q:\n%s", want, unitData)
		}
	}
	// The harness plugin source itself is untouched.
	if data, _ := os.ReadFile(filepath.Join(pluginDir, "__init__.py")); string(data) != "# shim\n" {
		t.Fatalf("migrate touched plugin source: %q", data)
	}

	// Second run is idempotent: identical files, changed=false, no commands.
	cmds = nil
	res2, err := RunMigrate(opts)
	if err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	if res2.Changed || len(cmds) != 0 {
		t.Fatalf("second migrate changed=%v cmds=%v", res2.Changed, cmds)
	}
	if data2, _ := os.ReadFile(pluginConfigPath); string(data2) != string(data) {
		t.Fatalf("plugin config changed on rerun")
	}
	if tok2, _ := readShimTokenFile(tokenPath); tok2 != tok {
		t.Fatalf("token rotated on rerun")
	}

	// --start-observer starts the service.
	cmds = nil
	startOpts := makeOpts(false)
	startOpts.StartObserver = true
	startOpts.Out = io.Discard
	startOpts.Runner = makeRunner(&cmds, "")
	if _, err := RunMigrate(startOpts); err != nil {
		t.Fatalf("start migrate: %v", err)
	}
	if len(cmds) != 2 || !strings.Contains(cmds[1], "enable --now agentstatus-observer@agent-mig.service") {
		t.Fatalf("start migrate commands = %v", cmds)
	}
}

func TestMigratePreservesHarnessSupervisorScope(t *testing.T) {
	base := t.TempDir()
	agentID := "agent-mig-scope"
	pluginDir := filepath.Join(base, "hermes", "plugins", "agentstatus")
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(base, "state")
	if err := os.MkdirAll(attachAgentDir(stateDir, agentID), 0o700); err != nil {
		t.Fatal(err)
	}
	conf := ObserverConf{
		V:               1,
		AgentID:         agentID,
		HarnessRef:      "hermes.service",
		Corroborate:     CorroborateRequired,
		SupervisorScope: "system",
	}
	if err := writeObserverConf(attachConfPath(stateDir, agentID), conf); err != nil {
		t.Fatal(err)
	}
	runtimeDir, err := os.MkdirTemp("/tmp", "as-mig-scope-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runtimeDir) })
	home := filepath.Join(base, "home")
	var cmds []string
	opts := MigrateOptions{
		AgentID:     agentID,
		PluginDir:   pluginDir,
		StateDir:    stateDir,
		RuntimeDir:  runtimeDir,
		HarnessRef:  "hermes.service",
		ServiceName: "agentstatus",
		HomeDir:     home,
		Binary:      "/opt/bin/agentstatus",
		Platform:    "linux",
		Out:         io.Discard,
		Runner:      makeRunner(&cmds, ""),
	}
	res, err := RunMigrate(opts)
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	userUnit := filepath.Join(home, ".config", "systemd", "user", "agentstatus-observer@"+agentID+".service")
	if res.ServicePath != userUnit {
		t.Fatalf("service path = %q, want user-scope unit %q", res.ServicePath, userUnit)
	}
	unit, err := os.ReadFile(userUnit)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(unit), "--supervisor-scope system") {
		t.Fatalf("rendered unit lost persisted supervisor scope:\n%s", unit)
	}
	if strings.Contains(string(unit), "--supervisor-scope user") {
		t.Fatalf("rendered unit reused installation scope as supervisor scope:\n%s", unit)
	}

	// An explicit installation scope must not replace the harness supervisor
	// scope in the rendered observer configuration.
	sysCfg := ObserverServiceConfig{
		AgentID:         agentID,
		ServiceName:     "agentstatus",
		RuntimeDir:      runtimeDir,
		AdapterSocket:   filepath.Join(runtimeDir, "agents", agentID, "adapter.sock"),
		ShimTokenFile:   filepath.Join(stateDir, "agents", agentID, "shim-token"),
		HarnessRef:      "hermes.service",
		Corroborate:     CorroborateRequired,
		Scope:           ObserverServiceScopeSystem,
		SupervisorScope: "user",
		Binary:          "/opt/bin/agentstatus",
		HomeDir:         home,
		UID:             os.Getuid(),
		Platform:        "linux",
	}
	unitText, err := RenderSystemdUnit(sysCfg)
	if err != nil {
		t.Fatalf("render system unit: %v", err)
	}
	if !strings.Contains(unitText, "--supervisor-scope user") ||
		strings.Contains(unitText, "--supervisor-scope system") {
		t.Fatalf("system-scope unit did not preserve harness supervisor scope:\n%s", unitText)
	}
}

func setupDoctorFixture(t *testing.T, agentID string) (stateDir, runtimeDir, lockPath string, release func()) {
	t.Helper()
	stateDir = t.TempDir()
	if err := ensureAttachStateRoot(stateDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	agentDir := attachAgentDir(stateDir, agentID)
	if err := ensurePrivateDir(agentDir); err != nil {
		t.Fatal(err)
	}
	runtimeDir, err := os.MkdirTemp("/tmp", "as-doc-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(runtimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runtimeDir) })

	pid := os.Getpid()
	token, err := adapter.ProcessStartTime(pid)
	if err != nil {
		t.Fatal(err)
	}
	st := ObserverStateFile{
		ObserverID:   strings.Repeat("a", 32),
		Generation:   1,
		LastIdentity: &PersistedIdentity{PID: pid, StartToken: token},
	}
	if err := writeObserverState(attachStatePath(stateDir, agentID), st); err != nil {
		t.Fatal(err)
	}
	lockPath = attachLockPath(stateDir, agentID)
	lock, ok, err := acquireObserverLock(lockPath)
	if err != nil || !ok {
		t.Fatalf("acquire lock: %v %v", ok, err)
	}
	release = func() { _ = lock.Close() }

	socketPath := AttachEventSocketPath(runtimeDir, agentID)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	rec := newObserverRecord(agentID, socketPath, strings.Repeat("b", 32), "tok", time.Now())
	if err := writeObserverRecord(attachRecordPath(stateDir, agentID), rec); err != nil {
		t.Fatal(err)
	}
	conf := ObserverConf{
		V: 1, AgentID: agentID, HarnessRef: "harness.service", Corroborate: CorroborateOff,
	}
	if err := writeObserverConf(attachConfPath(stateDir, agentID), conf); err != nil {
		t.Fatal(err)
	}
	return stateDir, runtimeDir, lockPath, release
}

func startFakeStatusSocket(t *testing.T, runtimeDir, agentID, supervision string) func() {
	t.Helper()
	snap := map[string]any{
		"supervision":        supervision,
		"observation":        "full",
		"identity_source":    "peer_cred",
		"observer_connected": true,
		"shim_connected":     true,
	}
	return startFakeStatusSocketSnapshot(t, runtimeDir, agentID, snap)
}

func startFakeStatusSocketSnapshot(t *testing.T, runtimeDir, agentID string, snap map[string]any) func() {
	t.Helper()
	body, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	body = append(body, '\n')
	dir := filepath.Join(runtimeDir, "agents", agentID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "status.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 64)
				_, _ = c.Read(buf)
				_, _ = c.Write(body)
			}(conn)
		}
	}()
	return func() {
		_ = ln.Close()
		<-done
		_ = os.Remove(path)
	}
}

func doctorCheck(report DoctorReport, name string) DoctorCheck {
	for _, c := range report.Checks {
		if c.Name == name {
			return c
		}
	}
	return DoctorCheck{Name: name, Reason: "missing check"}
}

func TestDoctorChecks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("doctor checks use Unix sockets, directory modes, and observer locks")
	}
	agentID := "agent-doctor"
	t.Run("all checks pass with external snapshot", func(t *testing.T) {
		stateDir, runtimeDir, _, release := setupDoctorFixture(t, agentID)
		defer release()
		stop := startFakeStatusSocket(t, runtimeDir, agentID, "external")
		defer stop()
		report := RunDoctor(DoctorOptions{AgentID: agentID, StateDir: stateDir, RuntimeDir: runtimeDir})
		if !report.Pass {
			t.Fatalf("doctor failed: %+v", report)
		}
		if c := doctorCheck(report, "endpoint_snapshot"); !c.Pass {
			t.Fatalf("endpoint check = %+v", c)
		}
	})

	t.Run("lock not held fails", func(t *testing.T) {
		stateDir, runtimeDir, _, release := setupDoctorFixture(t, agentID)
		release()
		report := RunDoctor(DoctorOptions{AgentID: agentID, StateDir: stateDir, RuntimeDir: runtimeDir})
		if report.Pass {
			t.Fatal("doctor passed without held lock")
		}
		if c := doctorCheck(report, "observer_lock"); c.Pass || c.Reason == "" {
			t.Fatalf("lock check = %+v", c)
		}
	})

	t.Run("record permissions fail", func(t *testing.T) {
		stateDir, runtimeDir, _, release := setupDoctorFixture(t, agentID)
		defer release()
		makeFileWorldReadable(t, attachRecordPath(stateDir, agentID))
		report := RunDoctor(DoctorOptions{AgentID: agentID, StateDir: stateDir, RuntimeDir: runtimeDir})
		if report.Pass || doctorCheck(report, "discovery_record").Pass {
			t.Fatalf("doctor passed with loose record: %+v", report)
		}
	})

	t.Run("socket permissions and directory mode fail", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Unix socket mode and directory permission checks")
		}
		stateDir, runtimeDir, _, release := setupDoctorFixture(t, agentID)
		defer release()
		socket := AttachEventSocketPath(runtimeDir, agentID)
		if err := os.Chmod(socket, 0o666); err != nil {
			t.Fatal(err)
		}
		report := RunDoctor(DoctorOptions{AgentID: agentID, StateDir: stateDir, RuntimeDir: runtimeDir})
		if report.Pass || doctorCheck(report, "event_socket").Pass {
			t.Fatalf("doctor passed with loose socket: %+v", report)
		}
		if err := os.Chmod(socket, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(runtimeDir, 0o755); err != nil {
			t.Fatal(err)
		}
		report = RunDoctor(DoctorOptions{AgentID: agentID, StateDir: stateDir, RuntimeDir: runtimeDir})
		if report.Pass || doctorCheck(report, "event_socket").Pass {
			t.Fatalf("doctor passed with loose socket directory: %+v", report)
		}
	})

	t.Run("missing bound identity fails", func(t *testing.T) {
		stateDir, runtimeDir, _, release := setupDoctorFixture(t, agentID)
		defer release()
		if err := writeObserverState(attachStatePath(stateDir, agentID), ObserverStateFile{
			ObserverID: strings.Repeat("a", 32), Generation: 0,
		}); err != nil {
			t.Fatal(err)
		}
		report := RunDoctor(DoctorOptions{AgentID: agentID, StateDir: stateDir, RuntimeDir: runtimeDir})
		if report.Pass || doctorCheck(report, "bound_identity").Pass {
			t.Fatalf("doctor passed without bound identity: %+v", report)
		}
	})

	t.Run("required corroboration fails closed and passes when corroborated", func(t *testing.T) {
		stateDir, runtimeDir, _, release := setupDoctorFixture(t, agentID)
		defer release()
		conf := ObserverConf{V: 1, AgentID: agentID, HarnessRef: "harness.service", Corroborate: CorroborateRequired}
		if err := writeObserverConf(attachConfPath(stateDir, agentID), conf); err != nil {
			t.Fatal(err)
		}
		report := RunDoctor(DoctorOptions{
			AgentID: agentID, StateDir: stateDir, RuntimeDir: runtimeDir,
			Supervisor: SupervisorReaderFunc(func(int, string) (bool, error) { return false, errors.New("unreadable") }),
		})
		if report.Pass || doctorCheck(report, "corroboration").Pass {
			t.Fatalf("doctor passed uncorroborated required identity: %+v", report)
		}
		stop := startFakeStatusSocket(t, runtimeDir, agentID, "external")
		defer stop()
		report = RunDoctor(DoctorOptions{
			AgentID: agentID, StateDir: stateDir, RuntimeDir: runtimeDir,
			Supervisor: SupervisorReaderFunc(func(pid int, ref string) (bool, error) {
				if pid != os.Getpid() || ref != "harness.service" {
					t.Errorf("doctor corroborate called with (%d, %q)", pid, ref)
				}
				return true, nil
			}),
		})
		if !report.Pass {
			t.Fatalf("doctor failed corroborated identity: %+v", report)
		}
	})

	t.Run("endpoint snapshot degradation and unreachable fail", func(t *testing.T) {
		stateDir, runtimeDir, _, release := setupDoctorFixture(t, agentID)
		defer release()
		stop := startFakeStatusSocket(t, runtimeDir, agentID, "parent")
		report := RunDoctor(DoctorOptions{AgentID: agentID, StateDir: stateDir, RuntimeDir: runtimeDir})
		stop()
		if report.Pass || doctorCheck(report, "endpoint_snapshot").Pass {
			t.Fatalf("doctor passed with parent snapshot: %+v", report)
		}
		// Unreachable endpoint is a failure, not a skipped pass.
		report = RunDoctor(DoctorOptions{AgentID: agentID, StateDir: stateDir, RuntimeDir: runtimeDir})
		if report.Pass || doctorCheck(report, "endpoint_snapshot").Pass {
			t.Fatalf("doctor passed with unreachable endpoint: %+v", report)
		}
		if c := doctorCheck(report, "endpoint_snapshot"); !strings.Contains(c.Reason, "unreachable") {
			t.Fatalf("unreachable endpoint check = %+v", c)
		}
		// Permission-denied dial errors propagate as failures.
		report = RunDoctor(DoctorOptions{
			AgentID: agentID, StateDir: stateDir, RuntimeDir: runtimeDir,
			EndpointSnapshot: func() (map[string]any, error) { return nil, os.ErrPermission },
		})
		if c := doctorCheck(report, "endpoint_snapshot"); c.Pass || !strings.Contains(c.Reason, "permission denied") {
			t.Fatalf("permission error check = %+v", c)
		}
		// External supervision with degraded observation fails.
		stopDegraded := startFakeStatusSocketSnapshot(t, runtimeDir, agentID, map[string]any{
			"supervision": "external", "observation": "liveness_only", "identity_source": "peer_cred",
		})
		report = RunDoctor(DoctorOptions{AgentID: agentID, StateDir: stateDir, RuntimeDir: runtimeDir})
		stopDegraded()
		if report.Pass || doctorCheck(report, "endpoint_snapshot").Pass {
			t.Fatalf("doctor passed degraded observation: %+v", report)
		}
		// Missing observation fails even when supervision is external.
		stopMissing := startFakeStatusSocketSnapshot(t, runtimeDir, agentID, map[string]any{
			"supervision": "external",
		})
		report = RunDoctor(DoctorOptions{AgentID: agentID, StateDir: stateDir, RuntimeDir: runtimeDir})
		stopMissing()
		if report.Pass || doctorCheck(report, "endpoint_snapshot").Pass {
			t.Fatalf("doctor passed missing observation: %+v", report)
		}
	})

	t.Run("identity binding rejects dead pid mismatched token and disconnected observer", func(t *testing.T) {
		stateDir, runtimeDir, _, release := setupDoctorFixture(t, agentID)
		defer release()
		stop := startFakeStatusSocket(t, runtimeDir, agentID, "external")
		defer stop()

		// Real current token passes.
		report := RunDoctor(DoctorOptions{AgentID: agentID, StateDir: stateDir, RuntimeDir: runtimeDir})
		if !report.Pass {
			t.Fatalf("doctor failed real-token identity: %+v", report)
		}

		// Dead pid fails bound identity.
		reader := newFakeReader()
		reader.set(4242, "tok", false)
		if err := writeObserverState(attachStatePath(stateDir, agentID), ObserverStateFile{
			ObserverID: strings.Repeat("a", 32), Generation: 1,
			LastIdentity: &PersistedIdentity{PID: 4242, StartToken: "tok"},
		}); err != nil {
			t.Fatal(err)
		}
		report = RunDoctor(DoctorOptions{AgentID: agentID, StateDir: stateDir, RuntimeDir: runtimeDir, IdentityReader: reader})
		if report.Pass || doctorCheck(report, "bound_identity").Pass {
			t.Fatalf("doctor passed dead pid: %+v", report)
		}
		if c := doctorCheck(report, "bound_identity"); !strings.Contains(c.Reason, "not alive") {
			t.Fatalf("dead pid check = %+v", c)
		}

		// Mismatched start token fails bound identity.
		reader = newFakeReader()
		reader.set(4243, "tok-current", true)
		if err := writeObserverState(attachStatePath(stateDir, agentID), ObserverStateFile{
			ObserverID: strings.Repeat("a", 32), Generation: 1,
			LastIdentity: &PersistedIdentity{PID: 4243, StartToken: "tok-old"},
		}); err != nil {
			t.Fatal(err)
		}
		report = RunDoctor(DoctorOptions{AgentID: agentID, StateDir: stateDir, RuntimeDir: runtimeDir, IdentityReader: reader})
		if report.Pass || doctorCheck(report, "bound_identity").Pass {
			t.Fatalf("doctor passed mismatched token: %+v", report)
		}
		if c := doctorCheck(report, "bound_identity"); !strings.Contains(c.Reason, "start token") {
			t.Fatalf("mismatched token check = %+v", c)
		}
	})

	t.Run("disconnected observer fails peer credential binding", func(t *testing.T) {
		stateDir, runtimeDir, _, release := setupDoctorFixture(t, agentID)
		defer release()
		stop := startFakeStatusSocketSnapshot(t, runtimeDir, agentID, map[string]any{
			"supervision":        "external",
			"observation":        "full",
			"identity_source":    "peer_cred",
			"observer_connected": false,
			"shim_connected":     true,
		})
		defer stop()
		report := RunDoctor(DoctorOptions{AgentID: agentID, StateDir: stateDir, RuntimeDir: runtimeDir})
		if report.Pass || doctorCheck(report, "endpoint_snapshot").Pass {
			t.Fatalf("doctor passed disconnected observer: %+v", report)
		}
		if c := doctorCheck(report, "endpoint_snapshot"); !strings.Contains(c.Reason, "observer disconnected") {
			t.Fatalf("disconnected observer check = %+v", c)
		}
	})

	t.Run("non peer_cred binding fails", func(t *testing.T) {
		stateDir, runtimeDir, _, release := setupDoctorFixture(t, agentID)
		defer release()
		stop := startFakeStatusSocketSnapshot(t, runtimeDir, agentID, map[string]any{
			"supervision":     "external",
			"observation":     "full",
			"identity_source": "supervisor",
		})
		defer stop()
		report := RunDoctor(DoctorOptions{AgentID: agentID, StateDir: stateDir, RuntimeDir: runtimeDir})
		if report.Pass || doctorCheck(report, "endpoint_snapshot").Pass {
			t.Fatalf("doctor passed supervisor identity source: %+v", report)
		}
	})

	t.Run("missing identity source and connection fields fail", func(t *testing.T) {
		cases := []struct {
			name string
			snap map[string]any
		}{
			{"missing identity_source", map[string]any{
				"supervision": "external", "observation": "full",
				"observer_connected": true, "shim_connected": true,
			}},
			{"missing observer_connected", map[string]any{
				"supervision": "external", "observation": "full",
				"identity_source": "peer_cred", "shim_connected": true,
			}},
			{"missing shim_connected", map[string]any{
				"supervision": "external", "observation": "full",
				"identity_source": "peer_cred", "observer_connected": true,
			}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				stateDir, runtimeDir, _, release := setupDoctorFixture(t, agentID)
				defer release()
				stop := startFakeStatusSocketSnapshot(t, runtimeDir, agentID, tc.snap)
				defer stop()
				report := RunDoctor(DoctorOptions{AgentID: agentID, StateDir: stateDir, RuntimeDir: runtimeDir})
				if report.Pass || doctorCheck(report, "endpoint_snapshot").Pass {
					t.Fatalf("doctor passed %s: %+v", tc.name, report)
				}
				if c := doctorCheck(report, "endpoint_snapshot"); !strings.Contains(c.Reason, "missing") {
					t.Fatalf("%s check = %+v", tc.name, c)
				}
			})
		}
	})
}

func TestMigratePlanRedactsTokenAndOmitsStartCommands(t *testing.T) {
	base := t.TempDir()
	pluginDir := filepath.Join(base, "hermes", "plugins", "agentstatus")
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(base, "state")
	home := filepath.Join(base, "home")
	runtimeDir, err := os.MkdirTemp("/tmp", "as-mig-redact-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(runtimeDir)
	knownToken := strings.Repeat("c", 64)
	tokenPath := filepath.Join(stateDir, "agents", "agent-mig", "shim-token")
	if err := os.MkdirAll(filepath.Dir(tokenPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(tokenPath, []byte(knownToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	makeOpts := func(plan, start bool) MigrateOptions {
		return MigrateOptions{
			AgentID:       "agent-mig",
			Plan:          plan,
			StartObserver: start,
			PluginDir:     pluginDir,
			StateDir:      stateDir,
			RuntimeDir:    runtimeDir,
			HarnessRef:    "hermes.service",
			ServiceName:   "agentstatus",
			HomeDir:       home,
			Binary:        "/opt/bin/agentstatus",
			Platform:      "linux",
		}
	}
	var out bytes.Buffer
	opts := makeOpts(true, false)
	opts.Out = &out
	if _, err := RunMigrate(opts); err != nil {
		t.Fatalf("plan migrate: %v", err)
	}
	text := out.String()
	if strings.Contains(text, knownToken) {
		t.Fatalf("plan output leaked the existing shim token:\n%s", text)
	}
	if !strings.Contains(text, "redacted") {
		t.Fatalf("plan output missing redacted token marker:\n%s", text)
	}
	if strings.Contains(text, "enable --now") || strings.Contains(text, "launchctl bootstrap") || strings.Contains(text, "bootstrap gui/") {
		t.Fatalf("plan without --start-observer listed start commands:\n%s", text)
	}
	if _, err := os.Lstat(filepath.Join(pluginDir, "observer-shim.json")); !os.IsNotExist(err) {
		t.Fatalf("plan wrote plugin config: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(home, ".config")); !os.IsNotExist(err) {
		t.Fatalf("plan wrote service definition: %v", err)
	}

	out.Reset()
	startOpts := makeOpts(true, true)
	startOpts.Out = &out
	if _, err := RunMigrate(startOpts); err != nil {
		t.Fatalf("plan migrate --start-observer: %v", err)
	}
	if strings.Contains(out.String(), knownToken) {
		t.Fatalf("plan --start-observer leaked token:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "enable --now agentstatus-observer@agent-mig.service") {
		t.Fatalf("plan --start-observer missing start command:\n%s", out.String())
	}

	// A Linux migration with no --harness-ref defaults to a fully qualified unit.
	out.Reset()
	defOpts := MigrateOptions{
		AgentID:    "agent-default",
		Plan:       true,
		PluginDir:  pluginDir,
		StateDir:   stateDir,
		RuntimeDir: runtimeDir,
		HomeDir:    home,
		Binary:     "/opt/bin/agentstatus",
		Platform:   "linux",
		Out:        &out,
	}
	if _, err := RunMigrate(defOpts); err != nil {
		t.Fatalf("default plan migrate: %v", err)
	}
	if !strings.Contains(out.String(), "After=hermes.service\n") || !strings.Contains(out.String(), "--harness-ref hermes.service") {
		t.Fatalf("Linux default harness ref was not normalized:\n%s", out.String())
	}
	if strings.Contains(out.String(), "After=hermes\n") {
		t.Fatalf("Linux default harness ref was unqualified:\n%s", out.String())
	}
}

func TestMigratePreflightRejectsInvalidAndConflictingConfigs(t *testing.T) {
	newFixture := func(t *testing.T) (MigrateOptions, string, string, string) {
		t.Helper()
		base := t.TempDir()
		pluginDir := filepath.Join(base, "hermes", "plugins", "agentstatus")
		stateDir := filepath.Join(base, "state")
		home := filepath.Join(base, "home")
		runtimeDir, err := os.MkdirTemp("/tmp", "as-mig-pre-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(runtimeDir) })
		opts := MigrateOptions{
			AgentID:     "agent-mig",
			PluginDir:   pluginDir,
			StateDir:    stateDir,
			RuntimeDir:  runtimeDir,
			HarnessRef:  "hermes.service",
			ServiceName: "agentstatus",
			HomeDir:     home,
			Binary:      "/opt/bin/agentstatus",
			Platform:    "linux",
			Out:         io.Discard,
			Runner:      makeRunner(new([]string), ""),
		}
		tokenPath := filepath.Join(stateDir, "agents", "agent-mig", "shim-token")
		pluginPath := filepath.Join(pluginDir, "observer-shim.json")
		unitPath := filepath.Join(home, ".config", "systemd", "user", "agentstatus-observer@agent-mig.service")
		return opts, tokenPath, pluginPath, unitPath
	}

	invalid := []struct {
		name string
		tune func(*MigrateOptions)
	}{
		{"invalid scope", func(o *MigrateOptions) { o.Scope = "bogus" }},
		{"newline service name", func(o *MigrateOptions) { o.ServiceName = "bad\nname" }},
		{"newline harness ref", func(o *MigrateOptions) { o.HarnessRef = "hermes.service\nAfter=evil.service" }},
		{"newline service user", func(o *MigrateOptions) { o.ServiceUser = "ops\nUser=root" }},
		{"newline runtime dir", func(o *MigrateOptions) { o.RuntimeDir = "/tmp/rt\nExecStartPre=/bin/sh" }},
		{"invalid corroborate", func(o *MigrateOptions) { o.Corroborate = "sometimes" }},
		{"invalid supervisor scope", func(o *MigrateOptions) { o.SupervisorScope = "bogus" }},
		{"harness ref collides with observer unit", func(o *MigrateOptions) {
			o.HarnessRef = "agentstatus-observer@agent-mig.service"
		}},
		{"service user with whitespace", func(o *MigrateOptions) { o.ServiceUser = "ops root" }},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			opts, tokenPath, pluginPath, unitPath := newFixture(t)
			tc.tune(&opts)
			if _, err := RunMigrate(opts); err == nil {
				t.Fatal("migrate accepted invalid configuration")
			}
			for _, p := range []string{tokenPath, pluginPath, unitPath} {
				if _, err := os.Lstat(p); !os.IsNotExist(err) {
					t.Fatalf("invalid migrate wrote %s: %v", p, err)
				}
			}
		})
	}

	t.Run("refuses conflicting existing service definition without writes", func(t *testing.T) {
		opts, tokenPath, pluginPath, unitPath := newFixture(t)
		if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
			t.Fatal(err)
		}
		foreign := "[Unit]\nDescription=foreign\n"
		if err := os.WriteFile(unitPath, []byte(foreign), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := RunMigrate(opts); err == nil {
			t.Fatal("migrate overwrote conflicting service definition")
		}
		for _, p := range []string{tokenPath, pluginPath} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Fatalf("conflicting migrate wrote %s: %v", p, err)
			}
		}
		if data, _ := os.ReadFile(unitPath); string(data) != foreign {
			t.Fatalf("conflicting service definition modified: %q", data)
		}
	})

	t.Run("refuses conflicting existing plugin config without writes", func(t *testing.T) {
		opts, tokenPath, pluginPath, unitPath := newFixture(t)
		if err := os.MkdirAll(filepath.Dir(pluginPath), 0o755); err != nil {
			t.Fatal(err)
		}
		foreign := `{"agent_id":"other-agent","observer_rendezvous":"/x","shim_token":"` + strings.Repeat("d", 64) + `"}` + "\n"
		if err := os.WriteFile(pluginPath, []byte(foreign), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := RunMigrate(opts); err == nil {
			t.Fatal("migrate overwrote conflicting plugin config")
		}
		if _, err := os.Lstat(tokenPath); !os.IsNotExist(err) {
			t.Fatalf("conflicting migrate wrote token: %v", err)
		}
		if _, err := os.Lstat(unitPath); !os.IsNotExist(err) {
			t.Fatalf("conflicting migrate wrote service: %v", err)
		}
		if data, _ := os.ReadFile(pluginPath); string(data) != foreign {
			t.Fatalf("conflicting plugin config modified: %q", data)
		}
	})

	t.Run("token path in nonexistent plugin directory fails before writes", func(t *testing.T) {
		opts, _, pluginPath, unitPath := newFixture(t)
		opts.ShimTokenFile = filepath.Join(opts.PluginDir, "nested", "shim-token")
		if _, err := RunMigrate(opts); err == nil {
			t.Fatal("migrate accepted token path in nonexistent plugin directory")
		}
		for _, p := range []string{opts.PluginDir, opts.ShimTokenFile, pluginPath, unitPath} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Fatalf("failed preflight created %s: %v", p, err)
			}
		}
	})

	t.Run("unwritable plugin directory fails without partial token or plugin writes", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Unix directory write-permission semantics")
		}
		opts, tokenPath, pluginPath, unitPath := newFixture(t)
		if err := os.MkdirAll(opts.PluginDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(opts.PluginDir, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(opts.PluginDir, 0o755) })
		if _, err := RunMigrate(opts); err == nil {
			t.Fatal("migrate wrote into unwritable plugin directory")
		}
		for _, p := range []string{tokenPath, pluginPath, unitPath} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Fatalf("failed preflight wrote %s: %v", p, err)
			}
		}
	})

	t.Run("overlapping token and plugin config targets fail without writes", func(t *testing.T) {
		opts, _, pluginPath, unitPath := newFixture(t)
		if err := os.MkdirAll(opts.PluginDir, 0o755); err != nil {
			t.Fatal(err)
		}
		opts.ShimTokenFile = filepath.Join(pluginPath, "shim-token")
		if _, err := RunMigrate(opts); err == nil {
			t.Fatal("migrate accepted overlapping target paths")
		}
		for _, p := range []string{opts.ShimTokenFile, pluginPath, unitPath} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Fatalf("failed preflight wrote %s: %v", p, err)
			}
		}
	})

	t.Run("token parent under a regular file fails without writes", func(t *testing.T) {
		opts, _, pluginPath, unitPath := newFixture(t)
		if err := os.MkdirAll(opts.PluginDir, 0o755); err != nil {
			t.Fatal(err)
		}
		blocker := filepath.Join(filepath.Dir(opts.PluginDir), "blocker")
		if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		opts.ShimTokenFile = filepath.Join(blocker, "shim-token")
		if _, err := RunMigrate(opts); err == nil {
			t.Fatal("migrate accepted token directory under regular file")
		}
		if _, err := os.Lstat(opts.ShimTokenFile); err == nil {
			t.Fatalf("failed preflight wrote %s", opts.ShimTokenFile)
		}
		for _, p := range []string{pluginPath, unitPath} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Fatalf("failed preflight wrote %s: %v", p, err)
			}
		}
	})
}

func TestDarwinMigratePreflightRejectsLaunchdLogDirTargets(t *testing.T) {
	newFixture := func(t *testing.T) (MigrateOptions, string, string, string, string) {
		t.Helper()
		base := t.TempDir()
		pluginDir := filepath.Join(base, "plugins")
		if err := os.MkdirAll(pluginDir, 0o755); err != nil {
			t.Fatal(err)
		}
		home := filepath.Join(base, "home")
		logDir := filepath.Join(home, "Library", "Logs", "agentstatus")
		opts := MigrateOptions{
			AgentID:     "agent-mig-log",
			PluginDir:   pluginDir,
			StateDir:    filepath.Join(base, "state"),
			RuntimeDir:  filepath.Join(base, "runtime"),
			HarnessRef:  "com.example.harness",
			ServiceName: "agentstatus",
			HomeDir:     home,
			Binary:      "/opt/bin/agentstatus",
			Platform:    "darwin",
			Out:         io.Discard,
			Runner:      makeRunner(new([]string), ""),
		}
		pluginPath := filepath.Join(pluginDir, "observer-shim.json")
		plistPath := filepath.Join(home, "Library", "LaunchAgents", "agentstatus.observer.agent-mig-log.plist")
		return opts, logDir, pluginDir, pluginPath, plistPath
	}
	assertNothingCreated := func(t *testing.T, opts MigrateOptions, logDir, pluginDir, pluginPath, plistPath string) {
		t.Helper()
		paths := []string{
			opts.ShimTokenFile,
			logDir,
			filepath.Join(logDir, "observer-"+opts.AgentID+".out.log"),
			filepath.Join(logDir, "observer-"+opts.AgentID+".err.log"),
			pluginPath,
			plistPath,
			opts.HomeDir,
		}
		for _, p := range paths {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Fatalf("failed preflight wrote %s: %v", p, err)
			}
		}
		if entries, err := os.ReadDir(pluginDir); err != nil {
			t.Fatal(err)
		} else if len(entries) != 0 {
			t.Fatalf("failed preflight wrote plugin directory entries: %v", entries)
		}
	}

	t.Run("token target is the nonexistent launchd log directory", func(t *testing.T) {
		opts, logDir, pluginDir, pluginPath, plistPath := newFixture(t)
		opts.ShimTokenFile = logDir
		if _, err := RunMigrate(opts); err == nil {
			t.Fatal("migrate accepted token path equal to launchd log directory")
		}
		assertNothingCreated(t, opts, logDir, pluginDir, pluginPath, plistPath)
	})

	t.Run("token target inside the nonexistent launchd log directory", func(t *testing.T) {
		opts, logDir, pluginDir, pluginPath, plistPath := newFixture(t)
		opts.ShimTokenFile = filepath.Join(logDir, "shim-token")
		if _, err := RunMigrate(opts); err == nil {
			t.Fatal("migrate accepted token path inside launchd log directory")
		}
		assertNothingCreated(t, opts, logDir, pluginDir, pluginPath, plistPath)
	})

	t.Run("differently-cased token target collides on darwin", func(t *testing.T) {
		for _, name := range []string{"AGENTSTATUS", "AgentStatus"} {
			t.Run("equal/"+name, func(t *testing.T) {
				opts, logDir, pluginDir, pluginPath, plistPath := newFixture(t)
				upperDir := filepath.Join(opts.HomeDir, "Library", "Logs", name)
				opts.ShimTokenFile = upperDir
				if _, err := RunMigrate(opts); err == nil {
					t.Fatalf("migrate accepted token path %s differing only in case from launchd log directory", upperDir)
				}
				assertNothingCreated(t, opts, logDir, pluginDir, pluginPath, plistPath)
			})
			t.Run("inside/"+name, func(t *testing.T) {
				opts, logDir, pluginDir, pluginPath, plistPath := newFixture(t)
				tokenPath := filepath.Join(opts.HomeDir, "Library", "Logs", name, "shim-token")
				opts.ShimTokenFile = tokenPath
				if _, err := RunMigrate(opts); err == nil {
					t.Fatalf("migrate accepted token path %s inside differently-cased launchd log directory", tokenPath)
				}
				assertNothingCreated(t, opts, logDir, pluginDir, pluginPath, plistPath)
			})
		}
	})

	t.Run("unwritable launchd log directory fails without writes", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Unix directory write-permission semantics")
		}
		opts, logDir, pluginDir, pluginPath, plistPath := newFixture(t)
		if err := os.MkdirAll(logDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(logDir, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(logDir, 0o755) })
		opts.ShimTokenFile = filepath.Join(opts.StateDir, "agents", opts.AgentID, "shim-token")
		if _, err := RunMigrate(opts); err == nil {
			t.Fatal("migrate accepted unwritable launchd log directory")
		}
		for _, p := range []string{opts.ShimTokenFile, pluginPath, plistPath} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Fatalf("failed preflight wrote %s: %v", p, err)
			}
		}
		if entries, err := os.ReadDir(pluginDir); err != nil {
			t.Fatal(err)
		} else if len(entries) != 0 {
			t.Fatalf("failed preflight wrote plugin directory entries: %v", entries)
		}
	})

	t.Run("symlinked launchd log directory fails without writes", func(t *testing.T) {
		opts, logDir, _, pluginPath, plistPath := newFixture(t)
		realDir := filepath.Join(filepath.Dir(logDir), "real-logs")
		if err := os.MkdirAll(realDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realDir, logDir); err != nil {
			t.Skipf("symlink unsupported: %v", err)
		}
		opts.ShimTokenFile = filepath.Join(opts.StateDir, "agents", opts.AgentID, "shim-token")
		if _, err := RunMigrate(opts); err == nil {
			t.Fatal("migrate accepted symlinked launchd log directory")
		}
		for _, p := range []string{opts.ShimTokenFile, pluginPath, plistPath} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Fatalf("failed preflight wrote %s: %v", p, err)
			}
		}
		if entries, err := os.ReadDir(realDir); err != nil {
			t.Fatal(err)
		} else if len(entries) != 0 {
			t.Fatalf("failed preflight wrote through log directory symlink: %v", entries)
		}
	})
}

func TestInstallObserverRetriesActivationAfterFailure(t *testing.T) {
	home := t.TempDir()
	cfg := goldenConfig()
	cfg.Platform = "linux"
	cfg.HomeDir = home
	var out bytes.Buffer
	var cmds []string
	inactive := func() (bool, error) { return false, nil }
	opts := InstallObserverOptions{
		Config:      cfg,
		Start:       true,
		Out:         &out,
		Runner:      makeRunner(&cmds, "enable --now"),
		ActiveCheck: inactive,
	}
	if _, err := InstallObserverService(opts); err == nil {
		t.Fatal("first install unexpectedly succeeded")
	}
	unitPath := filepath.Join(home, ".config", "systemd", "user", "agentstatus-observer@agent-build.service")
	if _, err := os.Stat(unitPath); err != nil {
		t.Fatalf("definition was not written before activation failure: %v", err)
	}
	cmds = nil
	out.Reset()
	opts.Runner = makeRunner(&cmds, "")
	res, err := InstallObserverService(opts)
	if err != nil {
		t.Fatalf("retry install: %v", err)
	}
	if res.Changed {
		t.Fatal("retry reported definition changed")
	}
	if len(cmds) != 2 || !strings.Contains(cmds[1], "enable --now agentstatus-observer@agent-build.service") {
		t.Fatalf("retry did not re-run activation: %v", cmds)
	}

	// When the supervisor reports the unit active, unchanged install is quiet.
	cmds = nil
	opts.ActiveCheck = func() (bool, error) { return true, nil }
	if _, err := InstallObserverService(opts); err != nil {
		t.Fatalf("active install: %v", err)
	}
	if len(cmds) != 0 {
		t.Fatalf("active install ran commands: %v", cmds)
	}
}

func TestDarwinMigrationStartIsIdempotentAndRecovers(t *testing.T) {
	newOpts := func(t *testing.T, calls *[]string) MigrateOptions {
		t.Helper()
		base := t.TempDir()
		pluginDir := filepath.Join(base, "plugins")
		if err := os.MkdirAll(pluginDir, 0o755); err != nil {
			t.Fatal(err)
		}
		runtimeDir, err := os.MkdirTemp("/tmp", "as-mig-mac-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(runtimeDir) })
		return MigrateOptions{
			AgentID:       "agent-mig-mac",
			StartObserver: true,
			PluginDir:     pluginDir,
			StateDir:      filepath.Join(base, "state"),
			RuntimeDir:    runtimeDir,
			HarnessRef:    "com.example.harness",
			ServiceName:   "agentstatus",
			HomeDir:       filepath.Join(base, "home"),
			Binary:        "/opt/bin/agentstatus",
			Platform:      "darwin",
			Out:           io.Discard,
			Runner:        makeRunner(calls, ""),
		}
	}
	countBootstrap := func(calls []string) int {
		n := 0
		for _, c := range calls {
			if strings.Contains(c, "launchctl bootstrap") {
				n++
			}
		}
		return n
	}
	assertPrintTarget := func(t *testing.T, calls []string, label string, wantCount int) {
		t.Helper()
		want := fmt.Sprintf("launchctl print gui/%d/%s", os.Getuid(), label)
		n := 0
		for _, c := range calls {
			if strings.HasPrefix(c, "launchctl print") {
				n++
				if c != want {
					t.Fatalf("launchctl print target = %q, want %q (calls=%v)", c, want, calls)
				}
			}
		}
		if n != wantCount {
			t.Fatalf("launchctl print calls = %d, want %d (calls=%v)", n, wantCount, calls)
		}
	}

	var calls []string
	opts := newOpts(t, &calls)
	if _, err := RunMigrate(opts); err != nil {
		t.Fatalf("first darwin migrate: %v", err)
	}
	assertPrintTarget(t, calls, "agentstatus.observer.agent-mig-mac", 0)
	if n := countBootstrap(calls); n != 1 {
		t.Fatalf("first darwin migrate bootstrapped %d times: %v", n, calls)
	}
	calls = nil
	if _, err := RunMigrate(opts); err != nil {
		t.Fatalf("repeat darwin migrate: %v", err)
	}
	assertPrintTarget(t, calls, "agentstatus.observer.agent-mig-mac", 1)
	if n := countBootstrap(calls); n != 0 {
		t.Fatalf("repeat darwin migrate re-bootstrapped loaded job: %v", calls)
	}

	// A failed bootstrap is retried once the supervisor reports it unloaded.
	base := t.TempDir()
	pluginDir := filepath.Join(base, "plugins")
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runtimeDir, err := os.MkdirTemp("/tmp", "as-mig-mac-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(runtimeDir)
	var failCalls []string
	failOpts := MigrateOptions{
		AgentID:       "agent-mig-fail",
		StartObserver: true,
		PluginDir:     pluginDir,
		StateDir:      filepath.Join(base, "state"),
		RuntimeDir:    runtimeDir,
		HarnessRef:    "com.example.harness",
		ServiceName:   "agentstatus",
		HomeDir:       filepath.Join(base, "home"),
		Binary:        "/opt/bin/agentstatus",
		Platform:      "darwin",
		Out:           io.Discard,
		Runner:        makeRunner(&failCalls, "launchctl bootstrap"),
	}
	if _, err := RunMigrate(failOpts); err == nil {
		t.Fatal("darwin migrate succeeded despite bootstrap failure")
	}
	assertPrintTarget(t, failCalls, "agentstatus.observer.agent-mig-fail", 0)
	failPlist := filepath.Join(failOpts.HomeDir, "Library", "LaunchAgents", "agentstatus.observer.agent-mig-fail.plist")
	if _, err := os.Stat(failPlist); err != nil {
		t.Fatalf("plist not written before bootstrap failure: %v", err)
	}
	failCalls = nil
	// Probe reports unloaded (launchctl print fails); bootstrap must retry.
	failOpts.Runner = makeRunner(&failCalls, "launchctl print")
	if _, err := RunMigrate(failOpts); err != nil {
		t.Fatalf("retry darwin migrate: %v", err)
	}
	assertPrintTarget(t, failCalls, "agentstatus.observer.agent-mig-fail", 1)
	if n := countBootstrap(failCalls); n != 1 {
		t.Fatalf("retry darwin migrate bootstrapped %d times: %v", n, failCalls)
	}
}

func TestSystemdRenderingValidationNormalizationAndEscaping(t *testing.T) {
	cfg := goldenConfig()
	cfg.HarnessRef = "hermes"
	unit, err := RenderSystemdUnit(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(unit, "After=hermes.service\n") || !strings.Contains(unit, "--harness-ref hermes.service") {
		t.Fatalf("unqualified harness ref was not normalized:\n%s", unit)
	}

	bad := []struct {
		name string
		tune func(*ObserverServiceConfig)
	}{
		{"newline harness ref", func(c *ObserverServiceConfig) { c.HarnessRef = "hermes.service\nAfter=evil.service" }},
		{"carriage return harness ref", func(c *ObserverServiceConfig) { c.HarnessRef = "hermes.service\rAfter=evil.service" }},
		{"newline service user", func(c *ObserverServiceConfig) {
			c.Scope = ObserverServiceScopeSystem
			c.ServiceUser = "ops\nUser=root"
		}},
		{"space in service user", func(c *ObserverServiceConfig) {
			c.Scope = ObserverServiceScopeSystem
			c.ServiceUser = "ops root"
		}},
		{"newline runtime dir", func(c *ObserverServiceConfig) { c.RuntimeDir = "/tmp/x\nExecStartPre=/bin/sh" }},
		{"newline adapter socket", func(c *ObserverServiceConfig) { c.AdapterSocket = "/tmp/x\nRestart=no" }},
		{"invalid harness ref character", func(c *ObserverServiceConfig) { c.HarnessRef = "hermes%i.service" }},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			c := goldenConfig()
			tc.tune(&c)
			if _, err := RenderSystemdUnit(c); err == nil {
				t.Fatal("RenderSystemdUnit accepted malicious input")
			}
		})
	}

	esc := goldenConfig()
	esc.RuntimeDir = "/tmp/rt-%i-$HOME"
	esc.AdapterSocket = "/tmp/sock $AGENT"
	unit, err = RenderSystemdUnit(esc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(unit, "--runtime-dir /tmp/rt-%%i-$$HOME") {
		t.Fatalf("runtime dir percent/dollar not escaped:\n%s", unit)
	}
	if !strings.Contains(unit, `--adapter-socket "/tmp/sock $$AGENT"`) {
		t.Fatalf("adapter socket percent/dollar not escaped/quoted:\n%s", unit)
	}

	content := "line1\nAGENTSTATUS_EOF\nline2\n"
	cmd := renderSystemdSystemScopeCommand("/etc/systemd/system/x.service", content)
	if !strings.Contains(cmd, "<<'AGENTSTATUS_EOF_'") {
		t.Fatalf("heredoc delimiter was not made unique:\n%s", cmd)
	}
	if !strings.HasSuffix(cmd, "\nAGENTSTATUS_EOF_") {
		t.Fatalf("heredoc closing delimiter mismatch:\n%s", cmd)
	}
	quoted := renderSystemdSystemScopeCommand("/etc/systemd/system/x y.service", "Unit=1\n")
	if !strings.Contains(quoted, "sudo tee '/etc/systemd/system/x y.service' >/dev/null") {
		t.Fatalf("path was not shell-quoted:\n%s", quoted)
	}
}
