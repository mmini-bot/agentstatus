package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	shimembed "github.com/mmini-bot/agentstatus/adapters/hermes/shim"
	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/supervisor"
)

func TestHermesPrintShim(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := hermesCLIWithIO([]string{"print-shim"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("print-shim exit = %d stderr=%q", code, stderr.String())
	}
	if stdout.Bytes() == nil || !bytes.Equal(stdout.Bytes(), shimembed.ShimSource) {
		t.Fatalf("print-shim output does not match embedded shim source")
	}
	text := stdout.String()
	if !strings.Contains(text, "AGENTSTATUS_HERMES_EVENTS") || !strings.Contains(text, "from hermes_sdk import Plugin") {
		t.Fatalf("print-shim output missing expected shim content")
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr: %q", stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := hermesCLIWithIO([]string{"print-shim", "extra"}, &stdout, &stderr); code != 2 {
		t.Fatalf("print-shim with extra args exit = %d, want 2", code)
	}
}

func TestHermesInstallShimWritesFilesRefusesOverwriteAndKeepsConfig(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "hermes_config.yaml")
	configData := []byte("plugins:\n  - existing\n")
	if err := os.WriteFile(configPath, configData, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := hermesCLIWithIO([]string{"install-shim", "--dir", dir}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("install-shim exit = %d stderr=%q", code, stderr.String())
	}
	shimPath := filepath.Join(dir, "__init__.py")
	manifestPath := filepath.Join(dir, "plugin.yaml")
	shimData, err := os.ReadFile(shimPath)
	if err != nil {
		t.Fatalf("reading installed shim: %v", err)
	}
	if !bytes.Equal(shimData, shimembed.ShimSource) {
		t.Fatalf("installed shim differs from embedded source")
	}
	manifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("reading installed manifest: %v", err)
	}
	if !bytes.Equal(manifest, shimembed.PluginManifest) {
		t.Fatalf("installed manifest differs from embedded manifest")
	}
	manifestText := string(manifest)
	if strings.Contains(manifestText, "entrypoint:") || strings.Contains(manifestText, "module:") ||
		strings.Contains(manifestText, "\nhooks:") || strings.HasPrefix(manifestText, "hooks:") {
		t.Fatalf("installed manifest contains unverified fields: %q", manifestText)
	}
	if !strings.Contains(manifestText, "provides_hooks:") {
		t.Fatalf("installed manifest missing declared provides_hooks: %q", manifestText)
	}
	if _, err := os.Stat(filepath.Join(dir, "agentstatus_shim.py")); !os.IsNotExist(err) {
		t.Fatalf("installer wrote unverified agentstatus_shim.py: %v", err)
	}
	if after, err := os.ReadFile(configPath); err != nil || !bytes.Equal(after, configData) {
		t.Fatalf("harness configuration was modified: data=%q err=%v", after, err)
	}
	stdout.Reset()
	stderr.Reset()
	code = hermesCLIWithIO([]string{"install-shim", "--dir", dir}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("second install-shim exit = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "refusing to overwrite") {
		t.Fatalf("overwrite error = %q", stderr.String())
	}
	if after, _ := os.ReadFile(shimPath); !bytes.Equal(after, shimembed.ShimSource) {
		t.Fatalf("existing shim was overwritten")
	}

	// A pre-existing manifest blocks installation before any file is written.
	dir2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir2, "plugin.yaml"), []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := hermesCLIWithIO([]string{"install-shim", "--dir", dir2}, &stdout, &stderr); code != 1 {
		t.Fatalf("install-shim with existing manifest exit = %d, want 1", code)
	}
	if _, err := os.Stat(filepath.Join(dir2, "__init__.py")); !os.IsNotExist(err) {
		t.Fatalf("partial install wrote module despite existing manifest: %v", err)
	}
	if data, _ := os.ReadFile(filepath.Join(dir2, "plugin.yaml")); string(data) != "keep\n" {
		t.Fatalf("existing manifest was modified: %q", data)
	}
	// A pre-existing __init__.py also blocks installation before any file is written.
	dir3 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir3, "__init__.py"), []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := hermesCLIWithIO([]string{"install-shim", "--dir", dir3}, &stdout, &stderr); code != 1 {
		t.Fatalf("install-shim with existing module exit = %d, want 1", code)
	}
	if _, err := os.Stat(filepath.Join(dir3, "plugin.yaml")); !os.IsNotExist(err) {
		t.Fatalf("partial install wrote manifest despite existing module: %v", err)
	}
	if data, _ := os.ReadFile(filepath.Join(dir3, "__init__.py")); string(data) != "keep\n" {
		t.Fatalf("existing module was modified: %q", data)
	}
	stdout.Reset()
	stderr.Reset()
	if code := hermesCLIWithIO([]string{"install-shim"}, &stdout, &stderr); code != 2 {
		t.Fatalf("install-shim without --dir exit = %d, want 2", code)
	}
}

func TestHermesCLIRegisterForwardsToolHangAfter(t *testing.T) {
	dir, err := os.MkdirTemp("", "hermes-ctl-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	control := filepath.Join(dir, "control.sock")
	adapterSock := filepath.Join(dir, "adapter.sock")
	ln, err := net.Listen("unix", control)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	reqCh := make(chan supervisor.RegisterRequest, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		line, err := bufio.NewReader(conn).ReadBytes('\n')
		if err != nil && len(line) == 0 {
			return
		}
		var req supervisor.RegisterRequest
		if err := json.Unmarshal(line, &req); err != nil {
			return
		}
		reqCh <- req
		reply, _ := json.Marshal(supervisor.RegisterResponse{
			OK:            true,
			AgentID:       req.AgentID,
			AdapterSocket: adapterSock,
		})
		_, _ = conn.Write(append(reply, '\n'))
	}()
	var stdout, stderr bytes.Buffer
	code := hermesCLIWithIO([]string{
		"--agent-id", "agent-hermes-reg",
		"--register",
		"--supervisor-socket", control,
		"--tool-hang-after", "5m",
		"--", "true",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("register exit = %d stderr=%q", code, stderr.String())
	}
	select {
	case req := <-reqCh:
		if req.Harness != "hermes-agent" {
			t.Fatalf("registered harness = %q, want hermes-agent", req.Harness)
		}
		if req.ToolHangAfter.Std() != 5*time.Minute {
			t.Fatalf("registered tool_hang_after = %s, want 5m", req.ToolHangAfter.Std())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("supervisor registration request not received")
	}
}

func TestHermesCLIUsageValidation(t *testing.T) {
	oldSock := os.Getenv(adapter.AdapterSocketEnv)
	_ = os.Unsetenv(adapter.AdapterSocketEnv)
	defer os.Setenv(adapter.AdapterSocketEnv, oldSock)
	cases := []struct {
		args []string
		want int
	}{
		{[]string{}, 2},
		{[]string{"--", "true"}, 2},
		{[]string{"--adapter-socket", "/tmp/a", "--register", "--", "true"}, 2},
		{[]string{"--adapter-socket", "/tmp/a", "--tool-hang-after", "-1s", "--", "true"}, 2},
		{[]string{"--adapter-socket", "/tmp/a", "--shim-wait", "-1s", "--", "true"}, 2},
		{[]string{"--adapter-socket", "/tmp/a", "--operator", strings.Repeat("x", adapter.MaxOperatorLength+1), "--", "true"}, 2},
		{[]string{"--adapter-socket", "/tmp/a", "--tool-hang-after", "5m", "--", "true"}, 2},
	}
	for _, tc := range cases {
		var stdout, stderr bytes.Buffer
		if code := hermesCLIWithIO(tc.args, &stdout, &stderr); code != tc.want {
			t.Errorf("args %v: exit = %d, want %d (stderr=%q)", tc.args, code, tc.want, stderr.String())
		}
		if len(tc.args) > 4 && tc.args[0] == "--adapter-socket" && tc.args[2] == "--tool-hang-after" && tc.args[3] == "5m" {
			if !strings.Contains(stderr.String(), "requires --register") || !strings.Contains(stderr.String(), "tool_hang_after") {
				t.Errorf("unsupported --adapter-socket override error = %q", stderr.String())
			}
		}
	}
	// A preconfigured endpoint supplied through the environment is also an
	// unsupported place for --tool-hang-after.
	t.Setenv(adapter.AdapterSocketEnv, "/tmp/env-a")
	var stdout, stderr bytes.Buffer
	if code := hermesCLIWithIO([]string{"--tool-hang-after", "5m", "--", "true"}, &stdout, &stderr); code != 2 {
		t.Fatalf("env adapter socket with --tool-hang-after exit = %d, want 2 (stderr=%q)", code, stderr.String())
	}
}

// TestHermesCLIHelper re-executes the CLI in a subprocess with arguments from
// HERMES_CLI_HELPER_ARGS so adapter-check can drive `agentstatus adapter
// hermes` as a command.
func TestHermesCLIHelper(t *testing.T) {
	raw := os.Getenv("HERMES_CLI_HELPER_ARGS")
	if raw == "" {
		return
	}
	var args []string
	if err := json.Unmarshal([]byte(raw), &args); err != nil {
		fmt.Fprintf(os.Stderr, "hermes cli helper args: %v\n", err)
		os.Exit(2)
	}
	os.Exit(realMain(args))
}

// TestHermesLeakyShimHelper is the deliberately leaky fixture shim used by
// the strict contract test. It replays the fixture lines verbatim (including
// canary fields a careless shim would forward) and then keeps the harness
// alive until adapter-check stops the process group.
func TestHermesLeakyShimHelper(t *testing.T) {
	fixture := os.Getenv("HERMES_LEAKY_FIXTURE")
	if fixture == "" {
		return
	}
	socketPath := os.Getenv("AGENTSTATUS_HERMES_EVENTS")
	if socketPath == "" {
		fmt.Fprintln(os.Stderr, "missing AGENTSTATUS_HERMES_EVENTS")
		os.Exit(1)
	}
	conn, err := net.DialTimeout("unix", socketPath, 2*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "leaky shim connect: %v\n", err)
		os.Exit(1)
	}
	data, err := os.ReadFile(fixture)
	if err != nil {
		fmt.Fprintf(os.Stderr, "leaky shim fixture: %v\n", err)
		os.Exit(1)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	for _, line := range lines {
		if _, err := conn.Write([]byte(line + "\n")); err != nil {
			os.Exit(1)
		}
		time.Sleep(400 * time.Millisecond)
	}
	// Keep the shim connection and harness alive; adapter-check terminates
	// the adapter process group at the end of the run.
	time.Sleep(30 * time.Second)
	_ = conn.Close()
	os.Exit(0)
}

func TestHermesAdapterCheckStrictContractWithLeakyShim(t *testing.T) {
	fixture, err := filepath.Abs(filepath.Join("..", "..", "testdata", "hermes", "leaky_canary.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	harness := []string{os.Args[0], "-test.run=^TestHermesLeakyShimHelper$"}
	sidecarArgs := append([]string{
		"adapter", "hermes",
		"--agent-id", "agent-hermes-contract",
		"--shim-wait", "2s",
		"--",
	}, harness...)
	argsJSON, err := json.Marshal(sidecarArgs)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HERMES_CLI_HELPER_ARGS", string(argsJSON))
	t.Setenv("HERMES_LEAKY_FIXTURE", fixture)
	report, err := adapter.RunCheck(context.Background(), adapter.CheckConfig{
		Command:  []string{os.Args[0], "-test.run=^TestHermesCLIHelper$"},
		Duration: 6300 * time.Millisecond,
		Strict:   true,
		Stdout:   io.Discard,
		Stderr:   io.Discard,
	})
	if err != nil {
		t.Fatalf("RunCheck: %v", err)
	}
	if !report.Pass {
		for _, check := range report.Checks {
			if !check.Pass {
				t.Errorf("contract check %s failed: %s", check.Name, check.Detail)
			}
		}
		t.Fatalf("strict adapter-check failed: %+v", report)
	}
	names := make(map[string]bool)
	for _, check := range report.Checks {
		names[check.Name] = check.Pass
	}
	for _, want := range []string{"hello_first", "schema", "ingestion", "declared_signals", "heartbeat_interval", "coalescing"} {
		if pass, ok := names[want]; !ok || !pass {
			t.Errorf("strict contract check %q missing or failed: pass=%v", want, pass)
		}
	}
}
