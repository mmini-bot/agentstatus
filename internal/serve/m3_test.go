package serve

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/policy"
)

func m3AdapterClient(t *testing.T, socketPath string, agentPID int, agentStart, startedAt string) *adapter.Client {
	t.Helper()
	client := adapter.NewClient(adapter.ClientConfig{
		SocketPath: socketPath,
		Hello: adapter.Hello{
			Adapter:        "m3-test-adapter",
			Version:        "1.0",
			Signals:        []string{adapter.SignalHeartbeat, adapter.SignalProcess, adapter.SignalProgress, adapter.SignalRuntime, adapter.SignalSummary, adapter.SignalWorkItems, adapter.SignalOperator},
			AgentPID:       agentPID,
			AgentStart:     agentStart,
			AgentStartedAt: startedAt,
		},
	})
	if err := client.Connect(); err != nil {
		t.Fatalf("adapter connect: %v", err)
	}
	t.Cleanup(client.Close)
	return client
}

func assertRejected(t *testing.T, err error, wantPath string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected rejection for %s, got nil", wantPath)
	}
	var rej *adapter.RejectError
	if !errors.As(err, &rej) {
		t.Fatalf("expected RejectError for %s, got %v", wantPath, err)
	}
	if len(rej.Rejected) != 1 || rej.Rejected[0] != wantPath {
		t.Fatalf("rejected = %v, want [%s]", rej.Rejected, wantPath)
	}
	if rej.Reason != "redaction" {
		t.Fatalf("reject reason = %q, want redaction", rej.Reason)
	}
}

func TestServeSensitiveIngestionRedactionPersistenceAndLogs(t *testing.T) {
	runtimeDir := shortRuntimeDir(t)
	agent := startSleep(t, "30")
	startToken, err := adapter.ProcessStartTime(agent.Process.Pid)
	if err != nil {
		t.Fatalf("process start time: %v", err)
	}
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	cfg := Config{
		AgentID:              "agent-m3-serve",
		Harness:              "generic-wrapper",
		Listen:               "127.0.0.1:0",
		RuntimeDir:           runtimeDir,
		Retention:            Duration(time.Hour),
		PersistInterval:      Duration(50 * time.Millisecond),
		ProcessCheckInterval: Duration(50 * time.Millisecond),
	}
	ep, err := Start(context.Background(), cfg, logger)
	if err != nil {
		t.Fatalf("start endpoint: %v", err)
	}
	defer func() {
		ep.Stop()
		_ = ep.Wait()
	}()
	layout := LayoutFor(runtimeDir, cfg.AgentID)

	startedAt := endpoint.FormatTime(time.Now().Add(-time.Minute))
	client := m3AdapterClient(t, layout.AdapterSocket, agent.Process.Pid, startToken, startedAt)
	if err := client.SendRuntime(adapter.Runtime{
		Harness:        "generic-wrapper",
		HarnessVersion: "1.0",
		Model:          "example-model",
		Host:           "test-host",
		PID:            agent.Process.Pid,
		StartedAt:      startedAt,
		RSSBytes:       123456,
	}); err != nil {
		t.Fatalf("send runtime: %v", err)
	}
	step, total := int64(14), int64(20)
	if err := client.SendProgress(adapter.Progress{Phase: "testing", Step: &step, StepsTotal: &total}); err != nil {
		t.Fatalf("send progress: %v", err)
	}
	const summaryMarker = "M3SUMMARYMARKER49"
	const operatorMarker = "M3OPERATORMARKER51"
	summary := "Working on the parser refactor; " + summaryMarker + "."
	if err := client.SendSummary(summary); err != nil {
		t.Fatalf("send summary: %v", err)
	}
	if err := client.SendWorkItems([]string{"issue#123", "docs#45"}); err != nil {
		t.Fatalf("send work_items: %v", err)
	}
	if err := client.SendOperator("Operator " + operatorMarker); err != nil {
		t.Fatalf("send operator: %v", err)
	}
	if err := client.SendHeartbeat("busy"); err != nil {
		t.Fatalf("send heartbeat: %v", err)
	}

	snap := ep.Store().Snapshot()
	if snap.Sensitive == nil {
		t.Fatal("sensitive block not stored after adapter messages")
	}
	if snap.Sensitive.ConversationSummary != summary ||
		len(snap.Sensitive.WorkItems) != 2 ||
		snap.Sensitive.Operator != "Operator "+operatorMarker {
		t.Fatalf("stored sensitive block = %+v", snap.Sensitive)
	}

	waitFor(t, 3*time.Second, func() bool {
		data, err := os.ReadFile(layout.StateFile)
		return err == nil && strings.Contains(string(data), `"phase": "testing"`)
	})
	rawState, err := os.ReadFile(layout.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	var persisted endpoint.PersistedState
	if err := json.Unmarshal(rawState, &persisted); err != nil {
		t.Fatalf("persisted state JSON: %v", err)
	}
	stateText := string(rawState)
	for _, forbidden := range []string{summaryMarker, operatorMarker, "issue#123", "docs#45", "conversation_summary", `"sensitive"`} {
		if strings.Contains(stateText, forbidden) {
			t.Errorf("persisted state file contains sensitive marker %q: %s", forbidden, stateText)
		}
	}

	// Redaction applies to every free-text adapter field and still returns
	// the existing rejection reply shape.
	secretSummary := "prefix sk-SYNTHETIC0000000000000000 suffix M3SUMMARYMARKER49"
	assertRejected(t, client.SendSummary(secretSummary), "sensitive.conversation_summary")
	assertRejected(t, client.SendWorkItems([]string{"issue#123", "contact alice@evil.invalid"}), "sensitive.work_items")
	assertRejected(t, client.SendOperator("ops alice@evil.invalid"), "sensitive.operator")
	step2 := int64(15)
	assertRejected(t, client.SendProgress(adapter.Progress{Phase: "Bearer sk-SYNTHETIC0000000000000000", Step: &step2}), "progress.phase")
	assertRejected(t, client.SendRuntime(adapter.Runtime{Model: "sk-SYNTHETIC0000000000000000"}), "runtime.model")

	// Rejected fields are absent from memory and reported in withheld; no
	// partial mask or secret content is retained.
	snap = ep.Store().Snapshot()
	if snap.Sensitive != nil && (snap.Sensitive.ConversationSummary != "" || len(snap.Sensitive.WorkItems) != 0 || snap.Sensitive.Operator != "") {
		t.Fatalf("rejected sensitive fields still stored: %+v", snap.Sensitive)
	}
	for _, path := range []string{"sensitive.conversation_summary", "sensitive.work_items", "sensitive.operator", "progress.phase", "runtime.model"} {
		found := false
		for _, got := range snap.Withheld {
			if got == path {
				found = true
			}
		}
		if !found {
			t.Errorf("withheld missing %q: %v", path, snap.Withheld)
		}
	}
	if snap.Progress.Step == nil || *snap.Progress.Step != 15 {
		t.Errorf("numeric progress after rejected phase = %+v", snap.Progress)
	}

	// Wait for another persistence cycle and confirm the rejected content and
	// accepted sensitive content never reached disk.
	waitFor(t, 3*time.Second, func() bool {
		data, err := os.ReadFile(layout.StateFile)
		return err == nil && strings.Contains(string(data), `"step": 15`)
	})
	rawState, err = os.ReadFile(layout.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	stateText = string(rawState)
	for _, forbidden := range []string{summaryMarker, operatorMarker, "sk-SYNTHETIC", "alice@evil.invalid", "prefix", "conversation_summary", `"sensitive"`} {
		if strings.Contains(stateText, forbidden) {
			t.Errorf("persisted state file contains %q after redaction", forbidden)
		}
	}

	// Sensitive content must never appear in endpoint logs.
	logs := logBuf.String()
	for _, forbidden := range []string{summaryMarker, operatorMarker, "sk-SYNTHETIC", "alice@evil.invalid", "prefix", "issue#123"} {
		if strings.Contains(logs, forbidden) {
			t.Errorf("logs contain sensitive content %q: %s", forbidden, logs)
		}
	}
}

func TestServeSensitiveDroppedWhenAgentGone(t *testing.T) {
	runtimeDir := shortRuntimeDir(t)
	agent := startSleep(t, "30")
	startToken, err := adapter.ProcessStartTime(agent.Process.Pid)
	if err != nil {
		t.Fatalf("process start time: %v", err)
	}
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	cfg := Config{
		AgentID:              "agent-m3-gone",
		Listen:               "127.0.0.1:0",
		RuntimeDir:           runtimeDir,
		Retention:            Duration(time.Hour),
		PersistInterval:      Duration(50 * time.Millisecond),
		ProcessCheckInterval: Duration(50 * time.Millisecond),
	}
	ep, err := Start(context.Background(), cfg, logger)
	if err != nil {
		t.Fatalf("start endpoint: %v", err)
	}
	defer func() {
		ep.Stop()
		_ = ep.Wait()
	}()
	layout := LayoutFor(runtimeDir, cfg.AgentID)
	startedAt := endpoint.FormatTime(time.Now().Add(-time.Minute))
	client := m3AdapterClient(t, layout.AdapterSocket, agent.Process.Pid, startToken, startedAt)
	const marker = "M3GONEMARKER77"
	if err := client.SendSummary("Summary before exit " + marker); err != nil {
		t.Fatalf("send summary: %v", err)
	}
	if err := client.SendWorkItems([]string{"issue#123"}); err != nil {
		t.Fatalf("send work_items: %v", err)
	}
	if err := client.SendOperator("Operator " + marker); err != nil {
		t.Fatalf("send operator: %v", err)
	}
	if err := client.SendHeartbeat("busy"); err != nil {
		t.Fatalf("send heartbeat: %v", err)
	}
	if snap := ep.Store().Snapshot(); snap.Sensitive == nil {
		t.Fatal("sensitive block missing before gone")
	}

	if err := agent.Process.Kill(); err != nil {
		t.Fatalf("kill agent: %v", err)
	}
	_, _ = agent.Process.Wait()
	waitFor(t, 3*time.Second, func() bool {
		snap := ep.Store().Snapshot()
		return snap.Availability.Effective == endpoint.StateGone
	})

	snap := ep.Store().Snapshot()
	if snap.Sensitive != nil {
		t.Fatalf("sensitive block not dropped when agent gone: %+v", snap.Sensitive)
	}
	if len(snap.Withheld) != 1 || snap.Withheld[0] != "sensitive" || snap.WithheldReason != "agent_gone" {
		t.Fatalf("gone withheld = %v reason=%q", snap.Withheld, snap.WithheldReason)
	}
	l4, err := snap.MarshalFiltered(policy.LevelHolder)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(l4, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["sensitive"]; ok {
		t.Errorf("holder snapshot after gone has sensitive: %s", l4)
	}
	if m["withheld_reason"] != "agent_gone" {
		t.Errorf("holder snapshot after gone withheld_reason = %v", m["withheld_reason"])
	}
	if strings.Contains(string(l4), marker) || strings.Contains(string(l4), "issue#123") {
		t.Errorf("sensitive content leaked after gone: %s", l4)
	}

	// A late summary is dropped silently and the sensitive block never returns.
	_ = client.SendSummary("Late summary after gone " + marker)
	snap = ep.Store().Snapshot()
	if snap.Sensitive != nil {
		t.Fatalf("sensitive block reappeared after gone: %+v", snap.Sensitive)
	}
	// Wait for a persistence cycle and verify no sensitive marker hit disk.
	waitFor(t, 2*time.Second, func() bool {
		data, err := os.ReadFile(layout.StateFile)
		return err == nil && strings.Contains(string(data), `"gone": true`)
	})
	rawState, err := os.ReadFile(layout.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawState), marker) || strings.Contains(string(rawState), "issue#123") {
		t.Errorf("persisted gone state contains sensitive content")
	}
	if strings.Contains(logBuf.String(), marker) {
		t.Errorf("logs contain sensitive content after gone")
	}
}

func TestServeRedactionConfigWiring(t *testing.T) {
	cfg := Config{Redaction: &RedactionConfig{
		EmailAllowlist:   []string{"example.com"},
		OperatorPatterns: []string{`(?i)project-[0-9]+`},
	}}
	r, err := cfg.BuildRedactor()
	if err != nil {
		t.Fatalf("BuildRedactor: %v", err)
	}
	if r.Reject("Contact alice@example.com about the build.") {
		t.Error("allowlisted email domain rejected")
	}
	if !r.Reject("Contact alice@evil.invalid about the build.") {
		t.Error("non-allowlisted email domain accepted")
	}
	if !r.Reject("Reviewing PROJECT-42 today.") {
		t.Error("configured operator pattern did not reject")
	}
	bad := Config{Redaction: &RedactionConfig{OperatorPatterns: []string{"("}}}
	if _, err := bad.BuildRedactor(); err == nil {
		t.Error("invalid operator pattern should fail BuildRedactor")
	}
}

func TestServeHelloSecretStartTokenRejectedAndNeverPersisted(t *testing.T) {
	runtimeDir := shortRuntimeDir(t)
	cfg := Config{
		AgentID:              "agent-hello-secret-start",
		Listen:               "127.0.0.1:0",
		RuntimeDir:           runtimeDir,
		Retention:            Duration(time.Hour),
		PersistInterval:      Duration(20 * time.Millisecond),
		ProcessCheckInterval: Duration(time.Hour),
	}
	ep, err := Start(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("start endpoint: %v", err)
	}
	defer func() {
		ep.Stop()
		_ = ep.Wait()
	}()
	layout := LayoutFor(runtimeDir, cfg.AgentID)

	child, release := startBlockedExitChild(t, "read line; exit 7")
	pid := child.Process.Pid
	release()
	_ = child.Wait()
	const secret = "sk-SYNTHETIC0000000000000000"
	client := adapter.NewClient(adapter.ClientConfig{
		SocketPath: layout.AdapterSocket,
		Hello: adapter.Hello{
			Adapter:    "terminal-runtime",
			Signals:    []string{adapter.SignalHeartbeat, adapter.SignalRuntime},
			AgentPID:   pid,
			AgentStart: secret,
		},
	})
	err = client.Connect()
	client.Close()
	assertRejected(t, err, "hello.agent_start")

	if gotPID, gotStart := ep.Store().ProcessIdentity(); gotPID != 0 || gotStart != "" {
		t.Fatalf("rejected hello retained identity = %d/%q", gotPID, gotStart)
	}
	data, err := os.ReadFile(layout.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), secret) {
		t.Fatalf("persisted state contains secret start token: %s", data)
	}
	// A malformed non-secret token is also rejected before retention.
	bad := adapter.NewClient(adapter.ClientConfig{
		SocketPath: layout.AdapterSocket,
		Hello: adapter.Hello{
			Adapter:    "terminal-runtime",
			Signals:    []string{adapter.SignalHeartbeat},
			AgentPID:   pid,
			AgentStart: "bad/start@token",
		},
	})
	err = bad.Connect()
	bad.Close()
	if err == nil {
		t.Fatal("malformed start token hello was accepted")
	}
	var rej *adapter.RejectError
	if !errors.As(err, &rej) || len(rej.Rejected) != 1 || rej.Rejected[0] != "hello.agent_start" {
		t.Fatalf("malformed start token rejection = %v", err)
	}
}
