package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mmini-bot/agentstatus/internal/socketauth"
)

func runHermesCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	code := hermesCLIWithIO(args, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func TestInstallObserverCLIPlanWritesNothingAndUsageErrors(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("systemd unit tests run on linux")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	runtimeDir := filepath.Join("/tmp", "as-cli-rt-"+strings.ReplaceAll(t.Name(), "/", "-"))
	tokenFile := filepath.Join(t.TempDir(), "shim-token")
	if err := os.WriteFile(tokenFile, []byte(strings.Repeat("a", 64)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{
		"install-observer",
		"--agent-id", "agent-cli",
		"--service-name", "agentstatus",
		"--runtime-dir", runtimeDir,
		"--adapter-socket", filepath.Join(runtimeDir, "agents", "agent-cli", "adapter.sock"),
		"--shim-token-file", tokenFile,
		"--harness-ref", "hermes.service",
		"--plan",
	}
	code, out, errOut := runHermesCLI(t, args...)
	if code != 0 {
		t.Fatalf("install-observer --plan exit=%d out=%s err=%s", code, out, errOut)
	}
	if !strings.Contains(out, "file: "+filepath.Join(home, ".config", "systemd", "user", "agentstatus-observer@agent-cli.service")) ||
		!strings.Contains(out, "enable --now agentstatus-observer@agent-cli.service") {
		t.Fatalf("plan output = %s", out)
	}
	if _, err := os.Lstat(filepath.Join(home, ".config")); !os.IsNotExist(err) {
		t.Fatalf("--plan wrote files: %v", err)
	}
	if _, err := os.Lstat(runtimeDir); !os.IsNotExist(err) {
		t.Fatalf("--plan created runtime dir: %v", err)
	}

	// Missing required flags are usage errors (exit 2).
	code, _, errOut = runHermesCLI(t, "install-observer", "--agent-id", "agent-cli")
	if code != 2 || !strings.Contains(errOut, "--service-name") {
		t.Fatalf("missing flags exit=%d err=%s", code, errOut)
	}
	code, _, _ = runHermesCLI(t, "install-observer")
	if code != 2 {
		t.Fatalf("missing agent id exit=%d", code)
	}
	badMode := append([]string{"install-observer", "--agent-id", "a", "--service-name", "s",
		"--runtime-dir", "/tmp/x", "--adapter-socket", "/tmp/x/a.sock",
		"--shim-token-file", tokenFile, "--harness-ref", "h", "--corroborate", "sometimes"}, []string{}...)
	code, _, errOut = runHermesCLI(t, badMode...)
	if code != 2 || !strings.Contains(errOut, "corroborate") {
		t.Fatalf("bad corroborate exit=%d err=%s", code, errOut)
	}
}

func TestInstallObserverCLISystemScopePrintsSudo(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("systemd unit tests run on linux")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	tokenFile := filepath.Join(t.TempDir(), "shim-token")
	if err := os.WriteFile(tokenFile, []byte(strings.Repeat("a", 64)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runHermesCLI(t,
		"install-observer",
		"--agent-id", "agent-sys",
		"--service-name", "agentstatus",
		"--runtime-dir", "/tmp/as-sys",
		"--adapter-socket", "/tmp/as-sys/agents/agent-sys/adapter.sock",
		"--shim-token-file", tokenFile,
		"--harness-ref", "hermes.service",
		"--scope", "system",
	)
	if code != 0 {
		t.Fatalf("system scope exit=%d out=%s err=%s", code, out, errOut)
	}
	if !strings.Contains(out, "sudo systemctl enable --now agentstatus-observer@agent-sys.service") ||
		!strings.Contains(out, "sudo systemctl daemon-reload") {
		t.Fatalf("system scope should print sudo commands, got:\n%s", out)
	}
}

func TestInstallObserverCLIActualWithFakeSystemctl(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("systemd unit tests run on linux")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	binDir := t.TempDir()
	logPath := filepath.Join(binDir, "calls.log")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + logPath + "\nexit 0\n"
	if err := os.WriteFile(filepath.Join(binDir, "systemctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	tokenFile := filepath.Join(t.TempDir(), "shim-token")
	if err := os.WriteFile(tokenFile, []byte(strings.Repeat("a", 64)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{
		"install-observer",
		"--agent-id", "agent-cli-run",
		"--service-name", "agentstatus",
		"--runtime-dir", "/tmp/as-cli-run",
		"--adapter-socket", "/tmp/as-cli-run/agents/agent-cli-run/adapter.sock",
		"--shim-token-file", tokenFile,
		"--harness-ref", "hermes.service",
	}
	code, out, errOut := runHermesCLI(t, args...)
	if code != 0 {
		t.Fatalf("install exit=%d out=%s err=%s", code, out, errOut)
	}
	unitPath := filepath.Join(home, ".config", "systemd", "user", "agentstatus-observer@agent-cli-run.service")
	if _, err := os.Stat(unitPath); err != nil {
		t.Fatalf("unit not installed: %v", err)
	}
	calls, _ := os.ReadFile(logPath)
	if !strings.Contains(string(calls), "--user daemon-reload") ||
		!strings.Contains(string(calls), "--user enable --now agentstatus-observer@agent-cli-run.service") {
		t.Fatalf("systemctl calls = %q", calls)
	}
	// Idempotent second run reconciles supervisor state via the active probe
	// and skips daemon-reload/enable when the unit is already active.
	_ = os.WriteFile(logPath, nil, 0o600)
	code, out, errOut = runHermesCLI(t, args...)
	if code != 0 || !strings.Contains(out, "up to date") {
		t.Fatalf("second install exit=%d out=%s err=%s", code, out, errOut)
	}
	calls, _ = os.ReadFile(logPath)
	if !strings.Contains(string(calls), "--user is-active --quiet agentstatus-observer@agent-cli-run.service") {
		t.Fatalf("second install did not probe active state: %q", calls)
	}
	if strings.Contains(string(calls), "daemon-reload") || strings.Contains(string(calls), "enable --now") {
		t.Fatalf("idempotent install repeated activation commands: %q", calls)
	}
	// Differing existing definition is refused without --force.
	if err := os.WriteFile(unitPath, []byte("[Unit]\nDescription=other\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runHermesCLI(t, args...)
	if code != 1 || !strings.Contains(errOut, "--force") {
		t.Fatalf("overwrite refusal exit=%d err=%s", code, errOut)
	}
	code, _, errOut = runHermesCLI(t, append(args, "--force")...)
	if code != 0 {
		t.Fatalf("force overwrite exit=%d err=%s", code, errOut)
	}
}

func TestDoctorCLIExitCodesAndJSON(t *testing.T) {
	stateDir := t.TempDir()
	runtimeDir := t.TempDir()
	t.Setenv("XDG_STATE_HOME", stateDir)
	code, _, errOut := runHermesCLI(t, "doctor")
	if code != 2 || !strings.Contains(errOut, "--agent-id") {
		t.Fatalf("doctor missing flag exit=%d err=%s", code, errOut)
	}
	code, out, _ := runHermesCLI(t, "doctor", "--agent-id", "agent-missing", "--state-dir", stateDir, "--runtime-dir", runtimeDir)
	if code != 1 || !strings.Contains(out, "FAIL observer_lock") || !strings.Contains(out, "FAIL discovery_record") {
		t.Fatalf("doctor missing exit=%d out=%s", code, out)
	}
	code, out, _ = runHermesCLI(t, "doctor", "--agent-id", "agent-missing", "--state-dir", stateDir, "--runtime-dir", runtimeDir, "--json")
	if code != 1 {
		t.Fatalf("doctor json exit=%d", code)
	}
	var report struct {
		Pass   bool `json:"pass"`
		Checks []struct {
			Name   string `json:"name"`
			Pass   bool   `json:"pass"`
			Reason string `json:"reason"`
		} `json:"checks"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("doctor json parse: %v\n%s", err, out)
	}
	if report.Pass || len(report.Checks) == 0 {
		t.Fatalf("doctor json report = %+v", report)
	}
}

func TestMigrateCLIPlanWritesNothingAndRunsIdempotently(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	pluginDir := filepath.Join(base, "plugins", "agentstatus")
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pluginDir, "__init__.py"), []byte("# shim\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(base, "state")
	runtimeDir, err := os.MkdirTemp("/tmp", "as-cli-mig-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(runtimeDir)
	baseArgs := []string{
		"migrate", "--agent-id", "agent-cli-mig",
		"--plugin-dir", pluginDir,
		"--state-dir", stateDir,
		"--runtime-dir", runtimeDir,
		"--harness-ref", "hermes.service",
	}
	code, out, errOut := runHermesCLI(t, append(baseArgs, "--plan")...)
	if code != 0 {
		t.Fatalf("migrate --plan exit=%d out=%s err=%s", code, out, errOut)
	}
	if !strings.Contains(out, "target file:") || !strings.Contains(out, "observer-shim.json") ||
		!strings.Contains(out, "operator instruction") {
		t.Fatalf("migrate plan output = %s", out)
	}
	for _, p := range []string{
		filepath.Join(pluginDir, "observer-shim.json"),
		stateDir,
		filepath.Join(home, ".config"),
	} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("migrate --plan created %s: %v", p, err)
		}
	}
	code, out, errOut = runHermesCLI(t, baseArgs...)
	if code != 0 {
		t.Fatalf("migrate exit=%d out=%s err=%s", code, out, errOut)
	}
	if !strings.Contains(out, "canonical") {
		t.Fatalf("migrate missing instruction: %s", out)
	}
	cfgPath := filepath.Join(pluginDir, "observer-shim.json")
	if runtime.GOOS == "windows" {
		if err := socketauth.VerifyPrivateFile(cfgPath); err != nil {
			t.Fatalf("observer-shim.json lacks owner-only ACL: %v", err)
		}
	} else {
		info, err := os.Lstat(cfgPath)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("observer-shim.json stat=(%v,%v)", info, err)
		}
	}
	code, _, errOut = runHermesCLI(t, baseArgs...)
	if code != 0 {
		t.Fatalf("second migrate exit=%d err=%s", code, errOut)
	}
	// Missing --agent-id is a usage error.
	code, _, _ = runHermesCLI(t, "migrate")
	if code != 2 {
		t.Fatalf("migrate without agent id exit=%d", code)
	}
}

func TestAttachCLIUsageForCorroborateFlags(t *testing.T) {
	base := []string{"attach", "--agent-id", "agent-x", "--adapter-socket", "/tmp/x.sock",
		"--runtime-dir", "/tmp", "--shim-token-file", "/tmp/token"}
	code, _, errOut := runHermesCLI(t, base...)
	if code != 2 || !strings.Contains(errOut, "--harness-ref") {
		t.Fatalf("attach default required without harness-ref exit=%d err=%s", code, errOut)
	}
	bad := append(append([]string{}, base...), "--harness-ref", "h", "--corroborate", "maybe")
	code, _, errOut = runHermesCLI(t, bad...)
	if code != 2 || !strings.Contains(errOut, "corroborate") {
		t.Fatalf("attach bad corroborate exit=%d err=%s", code, errOut)
	}
}
