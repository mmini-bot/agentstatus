package mcpserver

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mmini-bot/agentstatus/internal/adapter"
)

func TestM5E2EStdioAttachSubscribeWatch(t *testing.T) {
	runtimeDir := shortRuntimeDir(t)
	proc := startRunProcess(t, []string{
		"serve",
		"--agent-id", "agent-m5-attach",
		"--runtime-dir", runtimeDir,
		"--http", "127.0.0.1:0",
		"--retention", "5s",
	}, nil)
	proc.waitURL(t, 5*time.Second)

	adapterPath := filepath.Join(runtimeDir, "agents", "agent-m5-attach", "adapter.sock")
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(adapterPath); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("adapter socket not created; stderr=%s", proc.stderr.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	start, err := adapter.ProcessStartTime(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	ac := adapter.NewClient(adapter.ClientConfig{
		SocketPath: adapterPath,
		Hello: adapter.Hello{
			Adapter:    "m5-e2e-adapter",
			Version:    "1.0",
			Signals:    []string{adapter.SignalHeartbeat, adapter.SignalProcess, adapter.SignalProgress},
			AgentPID:   os.Getpid(),
			AgentStart: start,
		},
	})
	defer ac.Close()
	if err := ac.Connect(); err != nil {
		t.Fatalf("adapter connect: %v", err)
	}
	if err := ac.SendHeartbeat("busy"); err != nil {
		t.Fatal(err)
	}
	step := int64(1)
	total := int64(5)
	if err := ac.SendProgress(adapter.Progress{Phase: "before", Step: &step, StepsTotal: &total}); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(agentstatusBin, "serve", "--stdio", "--attach", "agent-m5-attach", "--stdio-level", "3", "--runtime-dir", runtimeDir)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stderrBuf := &lockedBuffer{}
	go func() { _, _ = stderrBuf.Write(readAll(stderrPipe)) }()
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	t.Cleanup(func() {
		select {
		case <-done:
		default:
			_ = cmd.Process.Kill()
			<-done
		}
	})

	updates, opts := m5Updates()
	client := mcp.NewClient(&mcp.Implementation{Name: "m5-attach-client", Version: "1"}, opts)
	transport := &mcp.IOTransport{Reader: stdoutPipe, Writer: stdin}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("attach Connect: %v (stderr=%s)", err, stderrBuf.String())
	}
	if err := session.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		t.Fatalf("attach Subscribe: %v", err)
	}
	expectNoUpdate(t, updates, 100*time.Millisecond)
	step2 := int64(2)
	if err := ac.SendProgress(adapter.Progress{Phase: "after", Step: &step2, StepsTotal: &total}); err != nil {
		t.Fatal(err)
	}
	req := waitUpdate(t, updates, 3*time.Second)
	if req.Params.URI != StatusURI {
		t.Fatalf("attach notification URI = %q", req.Params.URI)
	}
	snap := readSnapshot(t, session, StatusURI)
	if prog, _ := snap["progress"].(map[string]any); prog["phase"] != "after" {
		t.Fatalf("attach snapshot after watch = %v", snap["progress"])
	}
	_ = session.Close()
	_ = stdin.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("attach process did not exit after stdin close")
	}
	proc.terminate(t)
}
