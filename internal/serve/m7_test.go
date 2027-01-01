package serve

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/mcpserver"
	"github.com/mmini-bot/agentstatus/internal/policy"
)

func m7StartElastic(t *testing.T, cfg Config) (*Endpoint, string) {
	t.Helper()
	if cfg.AgentID == "" {
		cfg.AgentID = "agent-m7-elastic"
	}
	if cfg.Harness == "" {
		cfg.Harness = "generic-wrapper"
	}
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:0"
	}
	if cfg.Retention <= 0 {
		cfg.Retention = Duration(time.Hour)
	}
	if cfg.ProcessCheckInterval <= 0 {
		cfg.ProcessCheckInterval = Duration(30 * time.Millisecond)
	}
	if cfg.PersistInterval <= 0 {
		cfg.PersistInterval = Duration(time.Hour)
	}
	cfg.ReattachOnGone = true
	if cfg.RuntimeDir == "" {
		cfg.RuntimeDir = shortRuntimeDir(t)
	}
	ep, err := Start(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("start elastic endpoint: %v", err)
	}
	t.Cleanup(func() {
		ep.Stop()
		_ = ep.Wait()
	})
	return ep, cfg.RuntimeDir
}

func m7NewAdapter(t *testing.T, sock string, pid int, start string, signals ...string) *adapter.Client {
	t.Helper()
	if len(signals) == 0 {
		signals = []string{adapter.SignalHeartbeat, adapter.SignalProgress, adapter.SignalRuntime, adapter.SignalSummary, adapter.SignalWorkItems, adapter.SignalOperator}
	}
	c := adapter.NewClient(adapter.ClientConfig{
		SocketPath: sock,
		Hello: adapter.Hello{
			Adapter:    "m7-test",
			Version:    "1.0",
			Signals:    signals,
			AgentPID:   pid,
			AgentStart: start,
		},
	})
	if err := c.Connect(); err != nil {
		t.Fatalf("adapter connect pid=%d start=%s: %v", pid, start, err)
	}
	t.Cleanup(c.Close)
	return c
}

func m7WaitState(t *testing.T, path string, cond func(string) bool) string {
	t.Helper()
	var last string
	waitFor(t, 3*time.Second, func() bool {
		data, err := os.ReadFile(path)
		if err != nil {
			return false
		}
		last = string(data)
		return cond(last)
	})
	return last
}

func TestM7G1_1ElasticFirstHelloBindsAndSameIdentityReconnect(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("M7 elastic re-attach tests use Unix helper processes and sockets")
	}
	ep, runtimeDir := m7StartElastic(t, Config{AgentID: "agent-m7-g1-1"})
	layout := LayoutFor(runtimeDir, "agent-m7-g1-1")
	agent := startSleep(t, "30")
	start := mustStart(t, agent.Process.Pid)
	client := m7NewAdapter(t, layout.AdapterSocket, agent.Process.Pid, start)
	pid, gotStart := ep.Store().ProcessIdentity()
	if pid != agent.Process.Pid || gotStart != start {
		t.Fatalf("identity = %d/%q, want %d/%q", pid, gotStart, agent.Process.Pid, start)
	}
	state := m7WaitState(t, layout.StateFile, func(s string) bool {
		return strings.Contains(s, fmt.Sprintf(`"pid": %d`, agent.Process.Pid)) &&
			strings.Contains(s, `"expected_start": "`+start+`"`)
	})
	if strings.Contains(state, `"gone": true`) {
		t.Fatalf("fresh bind persisted gone state: %s", state)
	}
	client.Close()

	same := m7NewAdapter(t, layout.AdapterSocket, agent.Process.Pid, start)
	if err := same.SendHeartbeat("busy"); err != nil {
		t.Fatalf("same identity reconnect heartbeat: %v", err)
	}
	snap := ep.Store().Snapshot()
	if snap.Availability.Effective != endpoint.StateBusy {
		t.Fatalf("effective after same identity reconnect = %q, want busy", snap.Availability.Effective)
	}
	pid2, start2 := ep.Store().ProcessIdentity()
	if pid2 != agent.Process.Pid || start2 != start {
		t.Fatalf("identity changed on reconnect: %d/%q", pid2, start2)
	}
}

func TestM7G1_3ElasticReattachResetsStateAndPersists(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("M7 elastic re-attach tests use Unix helper processes and sockets")
	}
	ep, runtimeDir := m7StartElastic(t, Config{AgentID: "agent-m7-g1-3", Harness: "configured-harness"})
	layout := LayoutFor(runtimeDir, "agent-m7-g1-3")
	configuredHost, _ := os.Hostname()
	oldChild := startSleep(t, "30")
	oldStart := mustStart(t, oldChild.Process.Pid)
	oldClient := m7NewAdapter(t, layout.AdapterSocket, oldChild.Process.Pid, oldStart)
	step := int64(3)
	if err := oldClient.SendProgress(adapter.Progress{Phase: "old-phase", Step: &step}); err != nil {
		t.Fatalf("old progress: %v", err)
	}
	if err := oldClient.SendRuntime(adapter.Runtime{
		HarnessVersion: "old-harness-version",
		Model:          "old-model",
		Host:           "old-host",
	}); err != nil {
		t.Fatalf("old runtime: %v", err)
	}
	if err := oldClient.SendSummary("SECRET_OLD_SUMMARY"); err != nil {
		t.Fatalf("old summary: %v", err)
	}
	if err := oldClient.SendOperator("SECRET_OLD_OPERATOR"); err != nil {
		t.Fatalf("old operator: %v", err)
	}
	if err := oldClient.SendHeartbeat("busy"); err != nil {
		t.Fatalf("old heartbeat: %v", err)
	}
	if snap := ep.Store().Snapshot(); snap.Sensitive == nil || snap.Progress.Phase != "old-phase" {
		t.Fatalf("old snapshot not established: %+v", snap)
	}
	oldClient.Close()

	_ = oldChild.Process.Kill()
	_, _ = oldChild.Process.Wait()
	waitFor(t, 3*time.Second, func() bool {
		gone, _ := ep.Store().IsGone()
		return gone
	})
	m7WaitState(t, layout.StateFile, func(s string) bool {
		return strings.Contains(s, `"gone": true`)
	})

	newChild := startSleep(t, "30")
	newStart := mustStart(t, newChild.Process.Pid)
	newClient := m7NewAdapter(t, layout.AdapterSocket, newChild.Process.Pid, newStart,
		adapter.SignalHeartbeat, adapter.SignalRuntime)
	pid, start := ep.Store().ProcessIdentity()
	if pid != newChild.Process.Pid || start != newStart {
		t.Fatalf("reattached identity = %d/%q, want %d/%q", pid, start, newChild.Process.Pid, newStart)
	}
	if gone, _ := ep.Store().IsGone(); gone {
		t.Fatal("store still gone after in-place re-attach")
	}
	snap := ep.Store().Snapshot()
	if snap.Availability.Effective != endpoint.StateUnknown {
		t.Fatalf("availability after reattach before heartbeat = %q, want unknown", snap.Availability.Effective)
	}
	if snap.Progress.Phase != "" || snap.Progress.Step != nil || snap.Progress.StepsTotal != nil || snap.Progress.LastProgressAgeMS != nil {
		t.Fatalf("old progress retained after reattach: %+v", snap.Progress)
	}
	if snap.Runtime.Model != "" || snap.Runtime.HarnessVersion != "" {
		t.Fatalf("old runtime model/version retained after reattach: %+v", snap.Runtime)
	}
	if snap.Runtime.ExitCode != nil || snap.Runtime.Signal != nil || snap.Runtime.RSSBytes != 0 {
		t.Fatalf("old exit/rss metadata retained after reattach: %+v", snap.Runtime)
	}
	if snap.Runtime.PID != newChild.Process.Pid || snap.Runtime.StartedAt == "" {
		t.Fatalf("new runtime identity not set: %+v", snap.Runtime)
	}
	if snap.Runtime.Harness != "configured-harness" {
		t.Fatalf("configured harness = %q, want configured-harness", snap.Runtime.Harness)
	}
	if configuredHost != "" && snap.Runtime.Host != configuredHost {
		t.Fatalf("configured host = %q, want %q", snap.Runtime.Host, configuredHost)
	}
	if snap.Sensitive != nil || snap.WithheldReason != "" || len(snap.Withheld) != 0 {
		t.Fatalf("sensitive/withheld state retained after reattach: sensitive=%+v withheld=%v reason=%q",
			snap.Sensitive, snap.Withheld, snap.WithheldReason)
	}
	state := m7WaitState(t, layout.StateFile, func(s string) bool {
		return strings.Contains(s, fmt.Sprintf(`"pid": %d`, newChild.Process.Pid)) &&
			strings.Contains(s, `"expected_start": "`+newStart+`"`)
	})
	for _, forbidden := range []string{`"gone": true`, "SECRET_OLD", "old-model", "old-phase"} {
		if strings.Contains(state, forbidden) {
			t.Fatalf("persisted state retained %q after reattach: %s", forbidden, state)
		}
	}
	if err := newClient.SendHeartbeat("busy"); err != nil {
		t.Fatalf("new heartbeat: %v", err)
	}
	snap = ep.Store().Snapshot()
	if snap.Availability.Effective != endpoint.StateBusy {
		t.Fatalf("effective after new heartbeat = %q, want busy", snap.Availability.Effective)
	}
}

func TestM7G1_4ServeRestartPreservesGoneRetentionForReattach(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("M7 elastic re-attach tests use Unix helper processes and sockets")
	}
	runtimeDir := shortRuntimeDir(t)
	const agentID = "agent-m7-g1-4"
	cfg := Config{
		AgentID:              agentID,
		Harness:              "generic-wrapper",
		Listen:               "127.0.0.1:0",
		RuntimeDir:           runtimeDir,
		Retention:            Duration(time.Hour),
		ProcessCheckInterval: Duration(30 * time.Millisecond),
		PersistInterval:      Duration(time.Hour),
		ReattachOnGone:       true,
	}
	ep, err := Start(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("start endpoint: %v", err)
	}
	layout := LayoutFor(runtimeDir, agentID)
	oldChild := startSleep(t, "30")
	oldStart := mustStart(t, oldChild.Process.Pid)
	oldClient := m7NewAdapter(t, layout.AdapterSocket, oldChild.Process.Pid, oldStart,
		adapter.SignalHeartbeat, adapter.SignalRuntime)
	if err := oldClient.SendHeartbeat("busy"); err != nil {
		t.Fatalf("old heartbeat: %v", err)
	}
	oldClient.Close()
	_ = oldChild.Process.Kill()
	_, _ = oldChild.Process.Wait()
	waitFor(t, 3*time.Second, func() bool {
		gone, _ := ep.Store().IsGone()
		return gone
	})
	_, goneAt := ep.Store().IsGone()
	m7WaitState(t, layout.StateFile, func(s string) bool { return strings.Contains(s, `"gone": true`) })
	ep.Stop()
	if err := ep.Wait(); err != nil {
		t.Fatalf("old endpoint wait: %v", err)
	}

	ep2, err := Start(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("restart endpoint: %v", err)
	}
	t.Cleanup(func() {
		ep2.Stop()
		_ = ep2.Wait()
	})
	gone, restoredGoneAt := ep2.Store().IsGone()
	if !gone || !restoredGoneAt.Equal(goneAt) {
		t.Fatalf("restored gone=%v goneAt=%v, want true and %v", gone, restoredGoneAt, goneAt)
	}
	if pid, start := ep2.Store().ProcessIdentity(); pid != oldChild.Process.Pid || start != oldStart {
		t.Fatalf("restored old identity = %d/%q", pid, start)
	}
	newChild := startSleep(t, "30")
	newStart := mustStart(t, newChild.Process.Pid)
	m7NewAdapter(t, layout.AdapterSocket, newChild.Process.Pid, newStart,
		adapter.SignalHeartbeat, adapter.SignalRuntime)
	if pid, start := ep2.Store().ProcessIdentity(); pid != newChild.Process.Pid || start != newStart {
		t.Fatalf("reattach after serve restart identity = %d/%q", pid, start)
	}
	if gone, _ := ep2.Store().IsGone(); gone {
		t.Fatal("store still gone after reattach following serve restart")
	}
}

func TestM7G1_5DeadNewPIDAndPinnedPostGoneRejected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("M7 elastic re-attach tests use Unix helper processes and sockets")
	}
	t.Run("dead new pid elastic", func(t *testing.T) {
		ep, runtimeDir := m7StartElastic(t, Config{AgentID: "agent-m7-g1-5-dead"})
		layout := LayoutFor(runtimeDir, "agent-m7-g1-5-dead")
		oldChild := startSleep(t, "30")
		oldStart := mustStart(t, oldChild.Process.Pid)
		oldClient := m7NewAdapter(t, layout.AdapterSocket, oldChild.Process.Pid, oldStart,
			adapter.SignalHeartbeat)
		oldClient.Close()
		_ = oldChild.Process.Kill()
		_, _ = oldChild.Process.Wait()
		waitFor(t, 3*time.Second, func() bool {
			gone, _ := ep.Store().IsGone()
			return gone
		})
		_, goneAt := ep.Store().IsGone()

		dead := startSleep(t, "30")
		deadPID := dead.Process.Pid
		_ = dead.Process.Kill()
		_, _ = dead.Process.Wait()
		bad := adapter.NewClient(adapter.ClientConfig{
			SocketPath: layout.AdapterSocket,
			Hello: adapter.Hello{
				Adapter:  "dead",
				Signals:  []string{adapter.SignalHeartbeat},
				AgentPID: deadPID,
			},
		})
		err := bad.Connect()
		var rej *adapter.RejectError
		if !errors.As(err, &rej) {
			t.Fatalf("dead new pid error = %v, want RejectError", err)
		}
		if len(rej.Rejected) != 1 || rej.Rejected[0] != "hello.agent_pid" {
			t.Fatalf("rejected paths = %v, want hello.agent_pid", rej.Rejected)
		}
		if rej.Reason != "new agent process is not alive for re-attach" {
			t.Fatalf("reason = %q", rej.Reason)
		}
		gone, afterGoneAt := ep.Store().IsGone()
		if !gone || !afterGoneAt.Equal(goneAt) {
			t.Fatalf("rejected hello changed gone state: gone=%v goneAt=%v old=%v", gone, afterGoneAt, goneAt)
		}
		if pid, start := ep.Store().ProcessIdentity(); pid != oldChild.Process.Pid || start != oldStart {
			t.Fatalf("rejected hello changed identity: %d/%q", pid, start)
		}
	})

	t.Run("pinned post gone", func(t *testing.T) {
		runtimeDir := shortRuntimeDir(t)
		const agentID = "agent-m7-g1-5-pinned"
		ep, err := Start(context.Background(), Config{
			AgentID:              agentID,
			Harness:              "generic-wrapper",
			Listen:               "127.0.0.1:0",
			RuntimeDir:           runtimeDir,
			Retention:            Duration(time.Hour),
			ProcessCheckInterval: Duration(30 * time.Millisecond),
			PersistInterval:      Duration(time.Hour),
		}, nil)
		if err != nil {
			t.Fatalf("start pinned endpoint: %v", err)
		}
		t.Cleanup(func() {
			ep.Stop()
			_ = ep.Wait()
		})
		layout := LayoutFor(runtimeDir, agentID)
		oldChild := startSleep(t, "30")
		oldStart := mustStart(t, oldChild.Process.Pid)
		oldClient := m7NewAdapter(t, layout.AdapterSocket, oldChild.Process.Pid, oldStart,
			adapter.SignalHeartbeat)
		oldClient.Close()
		_ = oldChild.Process.Kill()
		_, _ = oldChild.Process.Wait()
		waitFor(t, 3*time.Second, func() bool {
			gone, _ := ep.Store().IsGone()
			return gone
		})
		_, goneAt := ep.Store().IsGone()

		newChild := startSleep(t, "30")
		newStart := mustStart(t, newChild.Process.Pid)
		bad := adapter.NewClient(adapter.ClientConfig{
			SocketPath: layout.AdapterSocket,
			Hello: adapter.Hello{
				Adapter:    "pinned-new",
				Signals:    []string{adapter.SignalHeartbeat},
				AgentPID:   newChild.Process.Pid,
				AgentStart: newStart,
			},
		})
		err = bad.Connect()
		var rej *adapter.RejectError
		if !errors.As(err, &rej) {
			t.Fatalf("pinned post-gone error = %v, want RejectError", err)
		}
		if len(rej.Rejected) != 1 || rej.Rejected[0] != "hello.agent_pid" {
			t.Fatalf("rejected paths = %v, want hello.agent_pid", rej.Rejected)
		}
		if rej.Reason != "re-attach not allowed for pinned agent identity" {
			t.Fatalf("reason = %q", rej.Reason)
		}
		gone, afterGoneAt := ep.Store().IsGone()
		if !gone || !afterGoneAt.Equal(goneAt) {
			t.Fatalf("pinned rejection changed gone state: gone=%v goneAt=%v old=%v", gone, afterGoneAt, goneAt)
		}
	})
}

func TestM7G1_PinnedStandaloneServeDisablesReattachWithExplicitIdentity(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("M7 elastic re-attach tests use Unix helper processes and sockets")
	}
	cases := []struct {
		name     string
		identity func(pid int, start string) (int, string)
	}{
		{"agent_pid only", func(pid int, start string) (int, string) { return pid, "" }},
		{"agent_start only", func(pid int, start string) (int, string) { return 0, start }},
		{"both", func(pid int, start string) (int, string) { return pid, start }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runtimeDir := shortRuntimeDir(t)
			const agentID = "agent-m7-explicit-identity"
			oldChild := startSleep(t, "30")
			oldStart := mustStart(t, oldChild.Process.Pid)
			cfgPID, cfgStart := tc.identity(oldChild.Process.Pid, oldStart)
			cfg := Config{
				AgentID:              agentID,
				Harness:              "generic-wrapper",
				Listen:               "127.0.0.1:0",
				RuntimeDir:           runtimeDir,
				Retention:            Duration(time.Hour),
				ProcessCheckInterval: Duration(30 * time.Millisecond),
				PersistInterval:      Duration(time.Hour),
				ReattachOnGone:       true,
				AgentPID:             cfgPID,
				AgentStart:           cfgStart,
			}
			ep, err := Start(context.Background(), cfg, nil)
			if err != nil {
				t.Fatalf("start endpoint with explicit identity: %v", err)
			}
			t.Cleanup(func() {
				ep.Stop()
				_ = ep.Wait()
			})
			if ep.cfg.ReattachOnGone {
				t.Fatal("explicit configured identity did not disable re-attachment")
			}
			layout := LayoutFor(runtimeDir, agentID)
			oldClient := m7NewAdapter(t, layout.AdapterSocket, oldChild.Process.Pid, oldStart,
				adapter.SignalHeartbeat)
			oldClient.Close()
			_ = oldChild.Process.Kill()
			_, _ = oldChild.Process.Wait()
			waitFor(t, 3*time.Second, func() bool {
				gone, _ := ep.Store().IsGone()
				return gone
			})
			_, goneAt := ep.Store().IsGone()

			newChild := startSleep(t, "30")
			newStart := mustStart(t, newChild.Process.Pid)
			bad := adapter.NewClient(adapter.ClientConfig{
				SocketPath: layout.AdapterSocket,
				Hello: adapter.Hello{
					Adapter:    "m7-explicit-new",
					Signals:    []string{adapter.SignalHeartbeat},
					AgentPID:   newChild.Process.Pid,
					AgentStart: newStart,
				},
			})
			err = bad.Connect()
			var rej *adapter.RejectError
			if !errors.As(err, &rej) {
				t.Fatalf("new identity hello = %v, want RejectError", err)
			}
			if rej.Reason != "re-attach not allowed for pinned agent identity" ||
				len(rej.Rejected) != 1 || rej.Rejected[0] != "hello.agent_pid" {
				t.Fatalf("new identity rejection = %+v", rej)
			}
			if gone, afterGoneAt := ep.Store().IsGone(); !gone || !afterGoneAt.Equal(goneAt) {
				t.Fatalf("rejected hello changed gone state: gone=%v goneAt=%v want=%v", gone, afterGoneAt, goneAt)
			}
			if pid, start := ep.Store().ProcessIdentity(); pid != oldChild.Process.Pid || start != oldStart {
				t.Fatalf("rejected hello changed identity: %d/%q", pid, start)
			}
		})
	}
}

func TestM7G1_7OpenSubscriptionSurvivesInPlaceReattach(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("M7 elastic re-attach tests use Unix helper processes and sockets")
	}
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	const token = "tok_m7_g1_7"
	const agentID = "agent-m7-g1-7"
	entry := policy.NewEntry("m7-reader", policy.LevelRuntime, token, []string{agentID}, nil, now.Add(-time.Hour), now.Add(2*time.Hour))
	data, err := json.MarshalIndent([]policy.Entry{entry}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(dir, "tokens.json")
	if err := os.WriteFile(tokenPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	ep, runtimeDir := m7StartElastic(t, Config{
		AgentID:    agentID,
		Listen:     freeTCPAddr(t, "127.0.0.1"),
		RuntimeDir: shortRuntimeDir(t),
		TokenFile:  tokenPath,
	})
	layout := LayoutFor(runtimeDir, agentID)
	client := &http.Client{Transport: m5ServeAuthRoundTripper{base: http.DefaultTransport, token: token}}
	endpointURL := "http://" + ep.Addr() + mcpserver.MCPPath
	post := func(sessionID, body string) ([]byte, *http.Response) {
		req, err := http.NewRequest(http.MethodPost, endpointURL, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version", "2025-11-25")
		if sessionID != "" {
			req.Header.Set("Mcp-Session-Id", sessionID)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST: %v", err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return raw, resp
	}
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"m7-raw","version":"1"}}}`
	initResp, resp := post("", initBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("initialize status=%d body=%s", resp.StatusCode, initResp)
	}
	sessionID := resp.Header.Get("Mcp-Session-Id")
	if sessionID == "" {
		t.Fatal("initialize did not return Mcp-Session-Id")
	}
	if _, resp := post(sessionID, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		t.Fatalf("initialized status=%d", resp.StatusCode)
	}
	subBody, resp := post(sessionID, `{"jsonrpc":"2.0","id":2,"method":"resources/subscribe","params":{"uri":"status://self"}}`)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(subBody), `"error"`) {
		t.Fatalf("subscribe status=%d body=%s", resp.StatusCode, subBody)
	}
	getCtx, cancelGet := context.WithCancel(context.Background())
	defer cancelGet()
	getReq, _ := http.NewRequestWithContext(getCtx, http.MethodGet, endpointURL, nil)
	getReq.Header.Set("Accept", "text/event-stream")
	getReq.Header.Set("Mcp-Session-Id", sessionID)
	getReq.Header.Set("MCP-Protocol-Version", "2025-11-25")
	getResp, err := client.Do(getReq)
	if err != nil {
		t.Fatalf("GET stream: %v", err)
	}
	defer getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET stream status=%d", getResp.StatusCode)
	}
	reader := bufio.NewReader(getResp.Body)
	if line, err := reader.ReadString('\n'); err != nil || !strings.HasPrefix(line, ":") {
		t.Fatalf("initial SSE line = %q err=%v", line, err)
	}
	events := make(chan string, 16)
	go func() {
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			if strings.Contains(line, "notifications/resources/updated") {
				select {
				case events <- line:
				default:
				}
			}
		}
	}()

	oldChild := startSleep(t, "30")
	oldStart := mustStart(t, oldChild.Process.Pid)
	oldClient := m7NewAdapter(t, layout.AdapterSocket, oldChild.Process.Pid, oldStart)
	if err := oldClient.SendProgress(adapter.Progress{Phase: "old-phase"}); err != nil {
		t.Fatalf("old progress: %v", err)
	}
	if err := oldClient.SendSummary("SECRET_M7_OLD"); err != nil {
		t.Fatalf("old summary: %v", err)
	}
	if err := oldClient.SendHeartbeat("busy"); err != nil {
		t.Fatalf("old heartbeat: %v", err)
	}
	oldClient.Close()
	_ = oldChild.Process.Kill()
	_, _ = oldChild.Process.Wait()
	waitFor(t, 3*time.Second, func() bool {
		gone, _ := ep.Store().IsGone()
		return gone
	})
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-events:
		default:
			deadline = time.Now()
		}
	}

	newChild := startSleep(t, "30")
	newStart := mustStart(t, newChild.Process.Pid)
	m7NewAdapter(t, layout.AdapterSocket, newChild.Process.Pid, newStart,
		adapter.SignalHeartbeat, adapter.SignalRuntime)
	select {
	case <-events:
	case <-time.After(3 * time.Second):
		t.Fatal("open subscription did not receive update after in-place reattach")
	}
	readBody, resp := post(sessionID, `{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"status://self"}}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("resources/read status=%d body=%s", resp.StatusCode, readBody)
	}
	if !strings.Contains(string(readBody), fmt.Sprintf(`"pid":%d`, newChild.Process.Pid)) &&
		!strings.Contains(string(readBody), fmt.Sprintf(`\"pid\":%d`, newChild.Process.Pid)) {
		t.Fatalf("updated snapshot missing new pid %d: %s", newChild.Process.Pid, readBody)
	}
	if strings.Contains(string(readBody), "old-phase") || strings.Contains(string(readBody), "SECRET_M7_OLD") {
		t.Fatalf("updated snapshot retained old data: %s", readBody)
	}
	full := ep.Store().Snapshot()
	if full.Sensitive != nil {
		t.Fatalf("old sensitive state resurrected: %+v", full.Sensitive)
	}
	filtered, err := full.MarshalFiltered(policy.LevelHolder)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(filtered), "SECRET_M7_OLD") {
		t.Fatalf("old sensitive data in holder snapshot: %s", filtered)
	}
}

func TestM7G1_5OverdueRestoredStateRejectsReattach(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("M7 elastic re-attach tests use Unix helper processes and sockets")
	}
	runtimeDir := shortRuntimeDir(t)
	const agentID = "agent-m7-overdue-restored"
	cfg := Config{
		AgentID:              agentID,
		Harness:              "generic-wrapper",
		Listen:               "127.0.0.1:0",
		RuntimeDir:           runtimeDir,
		Retention:            Duration(time.Hour),
		ProcessCheckInterval: Duration(time.Hour),
		PersistInterval:      Duration(time.Hour),
		ReattachOnGone:       true,
	}
	layout := LayoutFor(runtimeDir, agentID)
	if err := os.MkdirAll(layout.AgentDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldChild := startSleep(t, "30")
	oldStart := mustStart(t, oldChild.Process.Pid)
	_ = oldChild.Process.Kill()
	_, _ = oldChild.Process.Wait()
	oldGoneAt := time.Now().Add(-2 * time.Hour).UTC().Truncate(time.Second)
	ps := endpoint.PersistedState{
		SchemaVersion: endpoint.SchemaVersion,
		AgentID:       agentID,
		PID:           oldChild.Process.Pid,
		ExpectedStart: oldStart,
		Gone:          true,
		GoneAt:        oldGoneAt,
	}
	data, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(layout.StateFile, data, 0o600); err != nil {
		t.Fatal(err)
	}
	ep, err := Start(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("start endpoint with overdue restored state: %v", err)
	}
	t.Cleanup(func() {
		ep.Stop()
		_ = ep.Wait()
	})
	if gone, goneAt := ep.Store().IsGone(); !gone || !goneAt.Equal(oldGoneAt) {
		t.Fatalf("restored gone=%v goneAt=%v, want true and %v", gone, goneAt, oldGoneAt)
	}
	live := startSleep(t, "30")
	liveStart := mustStart(t, live.Process.Pid)
	err = ep.OnAdapterHello(adapter.Peer{PID: 100, Generation: 1}, &adapter.Hello{
		Adapter: "m7-overdue", Signals: []string{adapter.SignalHeartbeat},
		AgentPID: live.Process.Pid, AgentStart: liveStart,
	}, time.Now())
	var rej *adapter.RejectError
	if !errors.As(err, &rej) {
		t.Fatalf("overdue restored hello = %v, want RejectError", err)
	}
	if rej.Reason != "re-attach not allowed after retention expired" ||
		len(rej.Rejected) != 1 || rej.Rejected[0] != "hello.agent_pid" {
		t.Fatalf("overdue restored rejection = %+v", rej)
	}
	if pid, start := ep.Store().ProcessIdentity(); pid != oldChild.Process.Pid || start != oldStart {
		t.Fatalf("overdue restored rejection changed identity: %d/%q", pid, start)
	}
	if gone, afterGoneAt := ep.Store().IsGone(); !gone || !afterGoneAt.Equal(oldGoneAt) {
		t.Fatalf("overdue restored rejection changed gone state: %v %v", gone, afterGoneAt)
	}
}

func TestM7StaleProcessObservationCannotMarkReattachedIncarnationGone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("M7 elastic re-attach tests use Unix helper processes and sockets")
	}
	fixed := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	store := endpoint.NewStore(endpoint.Config{
		AgentID: "agent-m7-stale-obs", AdapterTracking: true, Retention: time.Hour,
		Now: func() time.Time { return fixed },
	})
	store.SetProcess(111, "old-start", fixed)
	ep := &Endpoint{store: store, cfg: Config{AgentID: "agent-m7-stale-obs"}}
	ep.checkProcessSample = func(pid int, expectedStart string) (endpoint.ProcessObservation, string) {
		if pid != 111 || expectedStart != "old-start" {
			t.Fatalf("unexpected sampled identity %d/%q", pid, expectedStart)
		}
		// Interleave a successful in-place re-attach between sampling the old
		// identity and applying the old Gone observation.
		if result := store.TryResetForReattach(111, "old-start", 222, "new-start", fixed.Add(time.Second), fixed.Add(time.Second)); result != endpoint.ReattachAccepted {
			t.Fatalf("interleaved reattach result = %v, want accepted", result)
		}
		return endpoint.ProcessObservationGone, ""
	}
	ep.checkProcess(fixed.Add(time.Second))
	if gone, _ := store.IsGone(); gone {
		t.Fatal("stale old-identity observation marked the new incarnation gone")
	}
	if pid, start := store.ProcessIdentity(); pid != 222 || start != "new-start" {
		t.Fatalf("identity after stale observation = %d/%q, want 222/new-start", pid, start)
	}
	snap := store.Snapshot()
	if snap.Availability.Effective == endpoint.StateGone || snap.Availability.Process == endpoint.ProcessGone {
		t.Fatalf("new incarnation availability became gone: %+v", snap.Availability)
	}
}

func TestM7PolicyValidationRejectsUnknownAndMixed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("M7 elastic re-attach tests use Unix helper processes and sockets")
	}
	cases := []struct {
		name string
		cfg  Config
	}{
		{
			name: "empty policy object",
			cfg:  Config{Policy: &PolicyRef{}},
		},
		{
			name: "unknown backend",
			cfg:  Config{Policy: &PolicyRef{Backend: "mystery"}},
		},
		{
			name: "roster policy with token_file",
			cfg: Config{Policy: &PolicyRef{
				Backend: "roster", RosterFile: "/r.json", AnchorFile: "/a.json", NodeID: "node-a",
				TokenFile: "/tokens.json",
			}},
		},
		{
			name: "static-token policy with roster fields",
			cfg: Config{Policy: &PolicyRef{
				Backend: "static-token", Path: "/tokens.json", RosterFile: "/r.json",
			}},
		},
		{
			name: "roster policy with flat token_file",
			cfg: Config{
				TokenFile: "/tokens.json",
				Policy: &PolicyRef{
					Backend: "roster", RosterFile: "/r.json", AnchorFile: "/a.json", NodeID: "node-a",
				},
			},
		},
		{
			name: "flat roster fields with token_file",
			cfg: Config{
				TokenFile: "/tokens.json", RosterFile: "/r.json", AnchorFile: "/a.json", NodeID: "node-a",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			cfg.AgentID = "agent-m7-policy-validation"
			cfg.Listen = "127.0.0.1:0"
			cfg.RuntimeDir = shortRuntimeDir(t)
			ep, err := Start(context.Background(), cfg, nil)
			if err == nil {
				ep.Stop()
				_ = ep.Wait()
				t.Fatalf("invalid policy configuration started: %+v", tc.cfg)
			}
		})
	}
}
