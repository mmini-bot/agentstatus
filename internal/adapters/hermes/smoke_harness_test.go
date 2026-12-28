//go:build harness_hermes

package hermes

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestRealHermesSmoke is an optional manual smoke test. It needs the real
// Hermes Agent CLI on PATH and a configured model backend, and is not part of
// the default test suite. It installs the verified plugin layout into a
// temporary HERMES_HOME, runs one real non-interactive turn through the
// sidecar, and asserts the complete shim-to-endpoint integration.
func TestRealHermesSmoke(t *testing.T) {
	hermesPath, err := exec.LookPath("hermes")
	if err != nil {
		t.Skip("hermes not found on PATH; skipping real-harness smoke test")
	}
	home := t.TempDir()
	pluginDir := filepath.Join(home, "plugins", "agentstatus")
	if err := InstallShim(pluginDir); err != nil {
		t.Fatalf("installing shim into plugin directory: %v", err)
	}
	if _, err := os.Stat(filepath.Join(pluginDir, "__init__.py")); err != nil {
		t.Fatalf("installed plugin missing __init__.py: %v", err)
	}
	if _, err := os.Stat(filepath.Join(pluginDir, "plugin.yaml")); err != nil {
		t.Fatalf("installed plugin missing plugin.yaml: %v", err)
	}
	configPath := filepath.Join(home, "config.yaml")
	config := "plugins:\n  enabled:\n    - agentstatus-hermes\n"
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatalf("writing temporary Hermes config: %v", err)
	}
	t.Setenv("HERMES_HOME", home)
	t.Setenv("AGENTSTATUS_HERMES_MODE", "cli")

	prompt := os.Getenv("HERMES_SMOKE_PROMPT")
	if strings.TrimSpace(prompt) == "" {
		prompt = "Reply with the single word OK and do not call any tools."
	}
	args := []string{"chat", "--oneshot", "-q", prompt}
	if extra := strings.Fields(os.Getenv("HERMES_SMOKE_ARGS")); len(extra) > 0 {
		args = extra
	}

	ep := newFakeEndpoint(t, nil)
	defer ep.Close()
	cfg := testSidecarConfig(ep.path)
	cfg.Command = append([]string{hermesPath}, args...)
	cfg.ShimWait = 5 * time.Second
	cfg.IdleAfter = 2 * time.Second
	cfg.ProcessCheckInterval = 50 * time.Millisecond
	cfg.PipeDrainTimeout = 2 * time.Second
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	res, err := Run(ctx, cfg)
	if err != nil {
		t.Fatalf("Run real hermes turn: %v", err)
	}
	if res.Signaled || res.ExitCode != 0 {
		t.Fatalf("real hermes turn result = %+v, want clean exit", res)
	}

	records := ep.snapshot()
	if len(records) == 0 {
		t.Fatal("no adapter messages from real harness turn")
	}
	var (
		fullHello      bool
		sawProgress    bool
		progressActive bool
		runtimeMeta    runtimeMetadata
		busySeen       bool
		idleAfterBusy  bool
	)
	for _, rec := range records {
		switch msgType(rec.msg) {
		case "hello":
			ptype := rec.msg["type"]
			if ptype != "hello" {
				continue
			}
			signals := stringList(rec.msg["signals"])
			has := func(want string) bool {
				for _, got := range signals {
					if got == want {
						return true
					}
				}
				return false
			}
			if rec.msg["adapter"] == AdapterName && has("heartbeat") && has("process") &&
				has("progress") && has("runtime") {
				fullHello = true
			}
		case "progress":
			sawProgress = true
			phase, _ := rec.msg["phase"].(string)
			if phase != "" && phase != "idle" {
				progressActive = true
				busySeen = true
			} else if phase == "idle" && busySeen {
				idleAfterBusy = true
			}
		case "heartbeat":
			state, _ := rec.msg["state"].(string)
			if state == "busy" {
				busySeen = true
			}
			if state == "idle" && busySeen {
				idleAfterBusy = true
			}
		case "runtime":
			runtimeMeta.observe(rec.msg)
		}
	}
	if !fullHello {
		t.Fatal("missing full shim-connected hello (heartbeat, process, progress, runtime)")
	}
	if !sawProgress || !progressActive {
		t.Fatalf("missing progress from a real turn: saw=%v active=%v", sawProgress, progressActive)
	}
	if !runtimeMeta.hasHarnessIdentity() {
		if runtimeMeta.otherHarness != "" {
			t.Fatalf("runtime harness = %q, want %q", runtimeMeta.otherHarness, AdapterName)
		}
		t.Fatal("missing runtime message identifying the hermes-agent harness")
	}
	if !runtimeMeta.complete() {
		t.Fatalf("missing runtime harness_version and model metadata: version=%q model=%q",
			runtimeMeta.harnessVersion, runtimeMeta.model)
	}
	if !idleAfterBusy {
		t.Fatal("turn completion was not observed (busy was never followed by idle)")
	}
}
