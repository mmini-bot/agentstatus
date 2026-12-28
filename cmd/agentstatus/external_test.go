package main

import (
	"context"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/serve"
)

func shortRuntimeDir(t *testing.T) string {
	t.Helper()
	base := ""
	if runtime.GOOS == "darwin" {
		// macOS TMPDIR is long and Unix socket paths are limited to 104 bytes.
		base = "/tmp"
	}
	dir, err := os.MkdirTemp(base, "ascmd-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestRunExternalAdapterSocketAndExitCode(t *testing.T) {
	runtimeDir := shortRuntimeDir(t)
	ep, err := serve.Start(context.Background(), serve.Config{
		AgentID:              "agent-ext-cmd",
		RuntimeDir:           runtimeDir,
		Listen:               "127.0.0.1:0",
		Retention:            serve.Duration(time.Hour),
		ProcessCheckInterval: serve.Duration(50 * time.Millisecond),
		PersistInterval:      serve.Duration(50 * time.Millisecond),
	}, nil)
	if err != nil {
		t.Fatalf("start endpoint: %v", err)
	}
	defer func() {
		ep.Stop()
		_ = ep.Wait()
	}()
	sock := serve.LayoutFor(runtimeDir, "agent-ext-cmd").AdapterSocket
	code := runCLI([]string{
		"--agent-id", "agent-ext-cmd",
		"--adapter-socket", sock,
		"--heartbeat-interval", "50ms",
		"--", "sh", "-c", "exit 7",
	})
	if code != 7 {
		t.Fatalf("run exit code = %d, want 7", code)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		snap := ep.Store().Snapshot()
		if snap.Availability.Effective == endpoint.StateGone {
			if snap.Runtime.ExitCode == nil || *snap.Runtime.ExitCode != 7 {
				t.Errorf("gone runtime exit code = %v, want 7", snap.Runtime.ExitCode)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("endpoint did not observe agent gone: %+v", snap.Availability)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
