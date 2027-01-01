package mcpserver

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/policy"
	"github.com/mmini-bot/agentstatus/internal/socketauth"
)

func TestE2EServeAdapterProtocolLevel3AndStdioAttach(t *testing.T) {
	runtimeDir := shortRuntimeDir(t)
	token2, token3 := "ast_serve_l2", "ast_serve_l3"
	now := time.Now().UTC().Add(-time.Hour)
	entries := []policy.Entry{
		policy.NewEntry("l2", policy.LevelProgress, token2, []string{"agent-serve"}, nil, now, now.Add(2*time.Hour)),
		policy.NewEntry("l3", policy.LevelRuntime, token3, []string{"agent-serve"}, nil, now, now.Add(2*time.Hour)),
	}
	policyData, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(t.TempDir(), "tokens.json")
	if err := os.WriteFile(policyPath, policyData, 0o600); err != nil {
		t.Fatal(err)
	}

	proc := startRunProcess(t, []string{
		"serve",
		"--agent-id", "agent-serve",
		"--runtime-dir", runtimeDir,
		"--token-file", policyPath,
		"--http", "127.0.0.1:0",
		"--retention", "5s",
	}, nil)
	url := proc.waitURL(t, 5*time.Second)
	adapterPath := filepath.Join(runtimeDir, "agents", "agent-serve", "adapter.sock")
	deadline := time.Now().Add(3 * time.Second)
	for {
		if st, err := os.Stat(adapterPath); err == nil {
			if runtime.GOOS == "windows" {
				if err := socketauth.VerifyPrivateFile(adapterPath); err != nil {
					t.Errorf("adapter socket ACL: %v", err)
				}
			} else if st.Mode().Perm() != 0o600 {
				t.Errorf("adapter socket mode = %o, want 600", st.Mode().Perm())
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("adapter socket not created; stderr=%s", proc.stderr.String())
		}
		time.Sleep(20 * time.Millisecond)
	}

	agentStart, err := adapter.ProcessStartTime(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	startedAt := endpoint.FormatTime(time.Now().Add(-time.Minute))
	client := adapter.NewClient(adapter.ClientConfig{
		SocketPath: adapterPath,
		Hello: adapter.Hello{
			Adapter:        "e2e-adapter",
			Version:        "1.0",
			Signals:        []string{adapter.SignalHeartbeat, adapter.SignalProcess, adapter.SignalProgress, adapter.SignalRuntime},
			AgentPID:       os.Getpid(),
			AgentStart:     agentStart,
			AgentStartedAt: startedAt,
		},
	})
	defer client.Close()
	if err := client.Connect(); err != nil {
		t.Fatalf("adapter connect: %v", err)
	}
	step := int64(2)
	total := int64(5)
	if err := client.SendRuntime(adapter.Runtime{
		Harness:        "hermes",
		HarnessVersion: "0.9",
		Model:          "example-model",
		Host:           "e2e-host",
		PID:            os.Getpid(),
		StartedAt:      startedAt,
		RSSBytes:       4096,
	}); err != nil {
		t.Fatal(err)
	}
	if err := client.SendProgress(adapter.Progress{Phase: "testing", Step: &step, StepsTotal: &total}); err != nil {
		t.Fatal(err)
	}
	if err := client.SendHeartbeat("busy"); err != nil {
		t.Fatal(err)
	}

	baseURL := strings.TrimSuffix(url, "/mcp")
	s2 := connectHTTP(t, baseURL, token2, nil)
	snap2 := readSnapshot(t, s2, StatusURI)
	if snap2["level"] != "progress" {
		t.Fatalf("level2 snapshot level = %v", snap2["level"])
	}
	if _, ok := snap2["runtime"]; ok {
		t.Errorf("level2 leaked runtime: %v", snap2)
	}
	avail, _ := snap2["availability"].(map[string]any)
	if avail == nil || avail["effective"] != endpoint.StateBusy {
		t.Errorf("availability = %v, want busy", snap2["availability"])
	}

	s3 := connectHTTP(t, baseURL, token3, nil)
	snap3 := readSnapshot(t, s3, StatusURI)
	if snap3["level"] != "runtime" {
		t.Fatalf("level3 snapshot level = %v", snap3["level"])
	}
	rt, ok := snap3["runtime"].(map[string]any)
	if !ok || rt["harness"] != "hermes" || rt["model"] != "example-model" {
		t.Errorf("level3 runtime = %v", snap3["runtime"])
	}

	// Stdio attach reads the same running endpoint read-only.
	cmd := exec.Command(agentstatusBin, "serve", "--stdio", "--attach", "agent-serve", "--stdio-level", "3", "--runtime-dir", runtimeDir)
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
	mcpClient := mcp.NewClient(&mcp.Implementation{Name: "attach-client", Version: "1"}, nil)
	transport := &mcp.IOTransport{Reader: stdoutPipe, Writer: stdin}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	session, err := mcpClient.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("attach Connect: %v (stderr=%s)", err, stderrBuf.String())
	}
	res, err := session.ReadResource(ctx, &mcp.ReadResourceParams{URI: StatusURI})
	if err != nil {
		t.Fatalf("attach ReadResource: %v", err)
	}
	var attached map[string]any
	if err := json.Unmarshal([]byte(res.Contents[0].Text), &attached); err != nil {
		t.Fatal(err)
	}
	if attached["agent_id"] != "agent-serve" || attached["level"] != "runtime" {
		t.Errorf("attached snapshot metadata = %v", attached)
	}
	attachedRT, ok := attached["runtime"].(map[string]any)
	if !ok || attachedRT["model"] != "example-model" {
		t.Errorf("attached runtime = %v", attached["runtime"])
	}
	_ = session.Close()
	_ = stdin.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatal("attach process did not exit")
	}
	proc.terminate(t)
}

func readAll(r interface{ Read([]byte) (int, error) }) []byte {
	var out []byte
	buf := make([]byte, 4096)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
		}
		if err != nil {
			return out
		}
	}
}
