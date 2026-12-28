package mcpserver

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/policy"
)

func TestE2EServeHolderHTTPAndAdapterRedaction(t *testing.T) {
	runtimeDir := shortRuntimeDir(t)
	const agentID = "agent-m3-e2e"
	const holderToken = "ast_m3_e2e_holder"
	const runtimeToken = "ast_m3_e2e_runtime"
	now := time.Now().UTC().Add(-time.Hour)
	entries := []policy.Entry{
		policy.NewEntry("holder", policy.LevelHolder, holderToken, []string{agentID}, []string{agentID}, now, now.Add(2*time.Hour)),
		policy.NewEntry("runtime", policy.LevelRuntime, runtimeToken, []string{agentID}, nil, now, now.Add(2*time.Hour)),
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
		"--agent-id", agentID,
		"--runtime-dir", runtimeDir,
		"--token-file", policyPath,
		"--http", "127.0.0.1:0",
		"--retention", "5s",
	}, nil)
	url := proc.waitURL(t, 5*time.Second)
	adapterPath := filepath.Join(runtimeDir, "agents", agentID, "adapter.sock")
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
	agentStart, err := adapter.ProcessStartTime(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	startedAt := endpoint.FormatTime(time.Now().Add(-time.Minute))
	client := adapter.NewClient(adapter.ClientConfig{
		SocketPath: adapterPath,
		Hello: adapter.Hello{
			Adapter:        "m3-e2e-adapter",
			Version:        "1.0",
			Signals:        []string{adapter.SignalHeartbeat, adapter.SignalProcess, adapter.SignalProgress, adapter.SignalRuntime, adapter.SignalSummary, adapter.SignalWorkItems, adapter.SignalOperator},
			AgentPID:       os.Getpid(),
			AgentStart:     agentStart,
			AgentStartedAt: startedAt,
		},
	})
	defer client.Close()
	if err := client.Connect(); err != nil {
		t.Fatalf("adapter connect: %v", err)
	}
	const summary = "E2E holder summary marker M3E2ESUMMARY73."
	const operator = "M3E2EOPERATOR84"
	if err := client.SendSummary(summary); err != nil {
		t.Fatalf("send summary: %v", err)
	}
	if err := client.SendWorkItems([]string{"issue#123"}); err != nil {
		t.Fatalf("send work_items: %v", err)
	}
	if err := client.SendOperator(operator); err != nil {
		t.Fatalf("send operator: %v", err)
	}
	if err := client.SendHeartbeat("busy"); err != nil {
		t.Fatalf("send heartbeat: %v", err)
	}

	baseURL := strings.TrimSuffix(url, "/mcp")
	holder := connectHTTP(t, baseURL, holderToken, nil)
	snap := readSnapshot(t, holder, StatusURI)
	if snap["level"] != "holder" {
		t.Fatalf("holder level = %v, want holder", snap["level"])
	}
	sens, ok := snap["sensitive"].(map[string]any)
	if !ok {
		t.Fatalf("holder snapshot missing sensitive block: %v", snap)
	}
	if sens["conversation_summary"] != summary || sens["operator"] != operator {
		t.Errorf("holder sensitive = %v", sens)
	}

	runtimeSession := connectHTTP(t, baseURL, runtimeToken, nil)
	rsnap := readSnapshot(t, runtimeSession, StatusURI)
	if rsnap["level"] != "runtime" {
		t.Fatalf("runtime level = %v, want runtime", rsnap["level"])
	}
	if _, ok := rsnap["sensitive"]; ok {
		t.Errorf("runtime token saw sensitive block: %v", rsnap)
	}
	rdata, _ := json.Marshal(rsnap)
	if strings.Contains(string(rdata), "M3E2ESUMMARY73") || strings.Contains(string(rdata), operator) {
		t.Errorf("runtime token leaked sensitive content: %s", rdata)
	}

	// A secret summary is rejected over the real adapter socket and reported
	// in withheld, with no partial content stored.
	secret := "prefix sk-SYNTHETIC0000000000000000 suffix"
	err = client.SendSummary(secret)
	var rej *adapter.RejectError
	if !errors.As(err, &rej) || len(rej.Rejected) != 1 || rej.Rejected[0] != "sensitive.conversation_summary" || rej.Reason != "redaction" {
		t.Fatalf("secret summary reply = %v, want redaction rejection", err)
	}
	after := readSnapshot(t, holder, StatusURI)
	if sens, ok := after["sensitive"].(map[string]any); ok {
		if _, present := sens["conversation_summary"]; present {
			t.Errorf("rejected summary field survived: %v", after)
		}
	}
	w, _ := after["withheld"].([]any)
	found := false
	for _, v := range w {
		if v == "sensitive.conversation_summary" {
			found = true
		}
	}
	if !found {
		t.Errorf("withheld missing sensitive.conversation_summary: %v", after["withheld"])
	}
	adata, _ := json.Marshal(after)
	if strings.Contains(string(adata), "prefix") || strings.Contains(string(adata), "sk-SYNTHETIC") {
		t.Errorf("rejected summary content leaked: %s", adata)
	}
	if strings.Contains(proc.stderr.String(), "sk-SYNTHETIC") || strings.Contains(proc.stderr.String(), "M3E2ESUMMARY73") {
		t.Errorf("endpoint stderr leaked sensitive content: %s", proc.stderr.String())
	}
	proc.terminate(t)
}
