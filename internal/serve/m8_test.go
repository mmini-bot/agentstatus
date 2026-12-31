package serve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/policy"
)

func m8StartEndpoint(t *testing.T, cfg Config) (*Endpoint, Layout) {
	t.Helper()
	if cfg.AgentID == "" {
		cfg.AgentID = "agent-m8"
	}
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:0"
	}
	if cfg.RuntimeDir == "" {
		cfg.RuntimeDir = shortRuntimeDir(t)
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
	ep, err := Start(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("start endpoint: %v", err)
	}
	t.Cleanup(func() {
		ep.Stop()
		_ = ep.Wait()
	})
	return ep, LayoutFor(cfg.RuntimeDir, cfg.AgentID)
}

func m8ObserverIdentity(t *testing.T) (int, string) {
	t.Helper()
	pid := os.Getpid()
	token, err := adapter.ProcessStartTime(pid)
	if err != nil {
		t.Fatalf("observer start token: %v", err)
	}
	return pid, token
}

func m8ExternalHello(agentPID int, agentStart string, obsPID int, obsToken, instance string, gen int64) adapter.Hello {
	corroborated := true
	return adapter.Hello{
		Adapter:     "m8-attach",
		Version:     "1.0",
		Signals:     []string{adapter.SignalHeartbeat, adapter.SignalRuntime, adapter.SignalProgress},
		AgentPID:    agentPID,
		AgentStart:  agentStart,
		Supervision: "external", IdentitySource: "peer_cred",
		IdentityCorroborated: &corroborated,
		ObserverPID:          obsPID,
		ObserverStartToken:   obsToken,
		ObserverInstance:     instance,
		SessionSeq:           1,
		Generation:           gen,
	}
}

func m8Connect(t *testing.T, sock string, hello adapter.Hello) *adapter.Client {
	t.Helper()
	c := adapter.NewClient(adapter.ClientConfig{SocketPath: sock, Hello: hello})
	if err := c.Connect(); err != nil {
		t.Fatalf("adapter connect: %v", err)
	}
	t.Cleanup(c.Close)
	return c
}

func m8SendHeartbeat(t *testing.T, c *adapter.Client, state string, shim bool, stale, conflict bool, dropped int64) {
	t.Helper()
	seq := int64(1)
	msg := &adapter.Heartbeat{
		State: state, ShimConnected: &shim, EventsStale: &stale,
		Conflict: &conflict, DroppedEvents: &dropped, ShimSeq: &seq,
	}
	if _, err := c.Send(msg); err != nil {
		t.Fatalf("send heartbeat: %v", err)
	}
}

// m8HalfCloseAndWait processes every line written on conn before returning:
// the client half-closes its write side and waits for the server to close the
// connection after its handler loop observes EOF.
func m8HalfCloseAndWait(t *testing.T, conn net.Conn) {
	t.Helper()
	if uc, ok := conn.(*net.UnixConn); ok {
		if err := uc.CloseWrite(); err != nil {
			t.Fatalf("close write: %v", err)
		}
	} else {
		_ = conn.Close()
	}
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	var buf [1]byte
	_, err := conn.Read(buf[:])
	if err == nil {
		t.Fatal("control connection still open after half-close")
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("timed out waiting for control connection close: %v", err)
	}
	if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		// Connection reset is also an acceptable server-side rejection close.
		if !stringsContains(err.Error(), "reset") && !stringsContains(err.Error(), "closed") {
			t.Fatalf("unexpected control close error: %v", err)
		}
	}
	_ = conn.Close()
}

func stringsContains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func m8SnapshotMap(t *testing.T, ep *Endpoint, level policy.Level) map[string]any {
	t.Helper()
	data, err := ep.Store().Snapshot().MarshalFiltered(level)
	if err != nil {
		t.Fatalf("snapshot marshal: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("snapshot unmarshal: %v", err)
	}
	return m
}

func TestM8ServeExternalSnapshotAndObserverControl(t *testing.T) {
	ep, layout := m8StartEndpoint(t, Config{AgentID: "agent-m8-snap", ObserverGrace: Duration(time.Second)})
	harness := startSleep(t, "30")
	start := mustStart(t, harness.Process.Pid)
	obsPID, obsToken := m8ObserverIdentity(t)
	c := m8Connect(t, layout.AdapterSocket, m8ExternalHello(harness.Process.Pid, start, obsPID, obsToken, "inst-1", 2))
	m8SendHeartbeat(t, c, "busy", true, false, false, 3)
	if err := c.SendRuntime(adapter.Runtime{Observation: "full", IdentitySource: "peer_cred"}); err != nil {
		t.Fatalf("send runtime: %v", err)
	}
	waitFor(t, 2*time.Second, func() bool {
		snap := ep.Store().Snapshot()
		return snap.Supervision == "external" && snap.Observation == "full" &&
			snap.ObserverConnected != nil && *snap.ObserverConnected &&
			snap.ShimConnected != nil && *snap.ShimConnected &&
			snap.DroppedEvents != nil && *snap.DroppedEvents == 3 &&
			snap.Generation != nil && *snap.Generation == 2 &&
			snap.ObserverLastSeenAt != "" && snap.ObserverState == "attached"
	})
	snap := ep.Store().Snapshot()
	if snap.IdentitySource != "peer_cred" {
		t.Fatalf("identity_source = %q", snap.IdentitySource)
	}
	if snap.HarnessRestarts == nil || *snap.HarnessRestarts != 0 {
		t.Fatalf("harness_restarts = %v", snap.HarnessRestarts)
	}
	if snap.Observer != nil {
		t.Fatalf("observer object present without control messages: %+v", snap.Observer)
	}
	m := m8SnapshotMap(t, ep, policy.LevelProgress)
	for _, key := range []string{"supervision", "observation", "identity_source", "observer_connected", "observer_last_seen_at", "generation", "observer_state", "shim_connected", "dropped_events", "harness_restarts"} {
		if _, ok := m[key]; !ok {
			t.Errorf("snapshot missing %q: %v", key, m)
		}
	}

	info, err := os.Stat(layout.ObserverSocket)
	if err != nil {
		t.Fatalf("observer control socket missing: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("observer control socket mode = %o, want 600", info.Mode().Perm())
	}
	ctrl, err := net.Dial("unix", layout.ObserverSocket)
	if err != nil {
		t.Fatalf("dial observer control socket: %v", err)
	}
	defer ctrl.Close()
	writeControl := func(v any) {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ctrl.Write(append(data, '\n')); err != nil {
			t.Fatalf("write control: %v", err)
		}
	}
	writeControl(map[string]any{
		"type": "observer_hello", "protocol": 1, "agent_id": "agent-m8-snap",
		"observer_id": "obs-id-1", "instance": "inst-1",
	})
	at := "2027-01-01T00:00:05Z"
	writeControl(map[string]any{
		"type": "observer_status", "state": "attached", "generation": 2,
		"pid": harness.Process.Pid, "shim_connected": true,
		"last_shim_seq": 5, "dropped_events": 3, "at": at,
	})
	waitFor(t, 2*time.Second, func() bool {
		snap := ep.Store().Snapshot()
		return snap.Observer != nil && snap.Observer.ID == "obs-id-1" &&
			snap.Observer.Instance == "inst-1" &&
			snap.Observer.Generation != nil && *snap.Observer.Generation == 2 &&
			snap.Observer.PID != nil && *snap.Observer.PID == harness.Process.Pid &&
			snap.Observer.ShimConnected != nil && *snap.Observer.ShimConnected &&
			snap.Observer.LastControlAt == at
	})
	// Control messages never change liveness or the effective state.
	before := ep.Store().Snapshot()
	writeControl(map[string]any{
		"type": "observer_status", "state": "conflict", "generation": 3,
		"pid": harness.Process.Pid, "shim_connected": false, "at": "2027-01-01T00:00:06Z",
	})
	waitFor(t, 2*time.Second, func() bool {
		snap := ep.Store().Snapshot()
		return snap.Observer != nil && snap.Observer.Generation != nil && *snap.Observer.Generation == 3
	})
	after := ep.Store().Snapshot()
	if before.Availability.Effective != after.Availability.Effective ||
		after.Availability.Effective != endpoint.StateBusy {
		t.Fatalf("control changed liveness: before=%q after=%q", before.Availability.Effective, after.Availability.Effective)
	}
	writeControl(map[string]any{"type": "observer_bye"})
	m8HalfCloseAndWait(t, ctrl)
	if got := ep.Store().Snapshot().Availability.Effective; got != endpoint.StateBusy {
		t.Fatalf("observer_bye changed liveness to %q", got)
	}
}

func TestM8ServeGraceLiveContinuesAndExpiredGoesGone(t *testing.T) {
	ep, layout := m8StartEndpoint(t, Config{AgentID: "agent-m8-grace", ObserverGrace: Duration(350 * time.Millisecond)})
	harness := startSleep(t, "30")
	start := mustStart(t, harness.Process.Pid)
	obsPID, obsToken := m8ObserverIdentity(t)
	c := m8Connect(t, layout.AdapterSocket, m8ExternalHello(harness.Process.Pid, start, obsPID, obsToken, "inst-1", 1))
	m8SendHeartbeat(t, c, "busy", true, false, false, 0)
	if _, err := c.Send(&adapter.Heartbeat{State: "busy", ShimConnected: boolPtr(true), EventsStale: boolPtr(false), Conflict: boolPtr(false), DroppedEvents: int64Ptr(0)}); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	c.Close()
	waitFor(t, 2*time.Second, func() bool {
		snap := ep.Store().Snapshot()
		return snap.ObserverConnected != nil && !*snap.ObserverConnected &&
			snap.ObserverState == "waiting" && snap.Availability.Effective == endpoint.StateBusy
	})
	if gone, _ := ep.Store().IsGone(); gone {
		t.Fatal("grace transition marked gone immediately")
	}
	// A same-H hello with a new observer instance continues without gone.
	c2 := m8Connect(t, layout.AdapterSocket, m8ExternalHello(harness.Process.Pid, start, obsPID, obsToken, "inst-2", 1))
	waitFor(t, 2*time.Second, func() bool {
		snap := ep.Store().Snapshot()
		return snap.ObserverConnected != nil && *snap.ObserverConnected && snap.ObserverState == "attached"
	})
	if gone, _ := ep.Store().IsGone(); gone {
		t.Fatal("same-H new-instance hello marked gone")
	}
	m8SendHeartbeat(t, c2, "idle", true, false, false, 0)
	// Disconnect and let the short grace expire while the harness stays live.
	c2.Close()
	waitFor(t, 3*time.Second, func() bool {
		gone, _ := ep.Store().IsGone()
		return gone
	})
	if snap := ep.Store().Snapshot(); snap.Availability.Effective != endpoint.StateGone {
		t.Fatalf("expired grace effective = %q, want gone", snap.Availability.Effective)
	}
}

func TestM8ServeGraceDeadHarnessGoesGone(t *testing.T) {
	ep, layout := m8StartEndpoint(t, Config{AgentID: "agent-m8-grace-dead", ObserverGrace: Duration(10 * time.Second)})
	harness := startSleep(t, "30")
	start := mustStart(t, harness.Process.Pid)
	obsPID, obsToken := m8ObserverIdentity(t)
	c := m8Connect(t, layout.AdapterSocket, m8ExternalHello(harness.Process.Pid, start, obsPID, obsToken, "inst-1", 1))
	m8SendHeartbeat(t, c, "busy", true, false, false, 0)
	c.Close()
	waitFor(t, 2*time.Second, func() bool {
		snap := ep.Store().Snapshot()
		return snap.ObserverConnected != nil && !*snap.ObserverConnected && snap.Availability.Effective == endpoint.StateBusy
	})
	_ = harness.Process.Kill()
	_, _ = harness.Process.Wait()
	waitFor(t, 2*time.Second, func() bool {
		gone, _ := ep.Store().IsGone()
		return gone
	})
}

func TestM8ServeConflictDuplicateAndAutoElastic(t *testing.T) {
	ep, layout := m8StartEndpoint(t, Config{AgentID: "agent-m8-conflict", ObserverGrace: Duration(time.Second)})
	h1 := startSleep(t, "30")
	s1 := mustStart(t, h1.Process.Pid)
	h2 := startSleep(t, "30")
	s2 := mustStart(t, h2.Process.Pid)
	obsPID, obsToken := m8ObserverIdentity(t)
	c1 := m8Connect(t, layout.AdapterSocket, m8ExternalHello(h1.Process.Pid, s1, obsPID, obsToken, "inst-1", 1))
	m8SendHeartbeat(t, c1, "busy", true, false, false, 0)

	dup := adapter.NewClient(adapter.ClientConfig{SocketPath: layout.AdapterSocket, Hello: m8ExternalHello(h1.Process.Pid, s1, obsPID, obsToken, "inst-2", 1)})
	err := dup.Connect()
	var rej *adapter.RejectError
	if !errors.As(err, &rej) || rej.Reason != "duplicate hello" {
		t.Fatalf("duplicate hello error = %v", err)
	}
	if _, err := c1.Send(&adapter.Heartbeat{State: "busy"}); err != nil {
		t.Fatalf("active connection broken after duplicate rejection: %v", err)
	}

	conflicting := adapter.NewClient(adapter.ClientConfig{SocketPath: layout.AdapterSocket, Hello: m8ExternalHello(h2.Process.Pid, s2, obsPID, obsToken, "inst-3", 1)})
	err = conflicting.Connect()
	rej = nil
	if !errors.As(err, &rej) || rej.Reason != "identity_conflict" {
		t.Fatalf("identity conflict error = %v", err)
	}
	if pid, _ := ep.Store().ProcessIdentity(); pid != h1.Process.Pid {
		t.Fatalf("conflict changed binding to %d", pid)
	}
	if _, err := c1.Send(&adapter.Heartbeat{State: "busy"}); err != nil {
		t.Fatalf("active connection broken after conflict rejection: %v", err)
	}

	// Kill H1; the old connection is still open but the identity no longer
	// verifies live, so the new hello fences it and binds H2.
	_ = h1.Process.Kill()
	_, _ = h1.Process.Wait()
	c2 := m8Connect(t, layout.AdapterSocket, m8ExternalHello(h2.Process.Pid, s2, obsPID, obsToken, "inst-3", 2))
	waitFor(t, 2*time.Second, func() bool {
		pid, _ := ep.Store().ProcessIdentity()
		return pid == h2.Process.Pid
	})
	if snap := ep.Store().Snapshot(); snap.HarnessRestarts == nil || *snap.HarnessRestarts != 1 {
		t.Fatalf("harness_restarts after fencing = %v", snap.HarnessRestarts)
	}
	waitFor(t, 2*time.Second, func() bool {
		_, err := c1.Send(&adapter.Heartbeat{State: "busy"})
		return err != nil
	})

	// Exit H2 via runtime exit_observed: gone immediately.
	if err := c2.SendRuntime(adapter.Runtime{ExitObserved: &adapter.ExitObserved{At: time.Now().UTC().Format(time.RFC3339), Via: "wait"}}); err != nil {
		t.Fatalf("exit_observed runtime: %v", err)
	}
	waitFor(t, 2*time.Second, func() bool {
		gone, _ := ep.Store().IsGone()
		return gone
	})
	// Attach mode auto-enables elastic even though ReattachOnGone is false,
	// but H2 is still alive so a different identity must still get conflict.
	h3 := startSleep(t, "30")
	s3 := mustStart(t, h3.Process.Pid)
	conflictingAfterExit := adapter.NewClient(adapter.ClientConfig{SocketPath: layout.AdapterSocket, Hello: m8ExternalHello(h3.Process.Pid, s3, obsPID, obsToken, "inst-1", 3)})
	err = conflictingAfterExit.Connect()
	rej = nil
	if !errors.As(err, &rej) || rej.Reason != "identity_conflict" {
		t.Fatalf("replacement while H2 verifies live = %+v err=%v", rej, err)
	}
	if pid, _ := ep.Store().ProcessIdentity(); pid != h2.Process.Pid {
		t.Fatalf("live H2 replaced after exit_observed: %d", pid)
	}
	_ = h2.Process.Kill()
	_, _ = h2.Process.Wait()
	_ = m8Connect(t, layout.AdapterSocket, m8ExternalHello(h3.Process.Pid, s3, obsPID, obsToken, "inst-1", 3))
	waitFor(t, 2*time.Second, func() bool {
		gone, _ := ep.Store().IsGone()
		pid, _ := ep.Store().ProcessIdentity()
		return !gone && pid == h3.Process.Pid
	})
	if snap := ep.Store().Snapshot(); snap.HarnessRestarts == nil || *snap.HarnessRestarts != 2 {
		t.Fatalf("harness_restarts after reattach = %v", snap.HarnessRestarts)
	}
}

func TestM8ServeParentModeUnchangedAndControlRejectsWrongUID(t *testing.T) {
	cfg := Config{AgentID: "agent-m8-parent"}
	cfg.observerPeerCredentials = func(net.Conn) (adapter.Peer, error) {
		return adapter.Peer{UID: os.Getuid() + 1}, nil
	}
	ep, layout := m8StartEndpoint(t, cfg)
	harness := startSleep(t, "30")
	start := mustStart(t, harness.Process.Pid)
	c := m8Connect(t, layout.AdapterSocket, adapter.Hello{
		Adapter: "old-adapter", Version: "1", Signals: []string{adapter.SignalHeartbeat, adapter.SignalRuntime},
		AgentPID: harness.Process.Pid, AgentStart: start,
	})
	if _, err := c.Send(&adapter.Heartbeat{State: "busy"}); err != nil {
		t.Fatalf("parent heartbeat: %v", err)
	}
	m := m8SnapshotMap(t, ep, policy.LevelProgress)
	for _, key := range []string{"supervision", "observation", "identity_source", "observer_connected", "observer_last_seen_at", "generation", "observer_state", "shim_connected", "dropped_events", "harness_restarts", "observer"} {
		if _, ok := m[key]; ok {
			t.Errorf("parent snapshot unexpectedly has %q: %v", key, m)
		}
	}
	if got := m["availability"].(map[string]any)["effective"]; got != "busy" {
		t.Fatalf("parent effective = %v, want busy", got)
	}
	// A foreign uid injected before the accept goroutine started must be
	// rejected and the snapshot observer object must stay absent.
	conn, err := net.Dial("unix", layout.ObserverSocket)
	if err != nil {
		t.Fatalf("dial control: %v", err)
	}
	data, _ := json.Marshal(map[string]any{
		"type": "observer_hello", "protocol": 1, "agent_id": "agent-m8-parent",
		"observer_id": "obs", "instance": "inst",
	})
	_, _ = conn.Write(append(data, '\n'))
	_, _ = conn.Write([]byte(`{"type":"observer_status","state":"conflict","generation":1,"pid":1,"shim_connected":true,"at":"2027-01-01T00:00:00Z"}` + "\n"))
	m8HalfCloseAndWait(t, conn)
	if snap := ep.Store().Snapshot(); snap.Observer != nil {
		t.Fatalf("foreign control connection changed snapshot: %+v", snap.Observer)
	}
	if got := ep.Store().Snapshot().Availability.Effective; got != endpoint.StateBusy {
		t.Fatalf("parent effective changed to %q", got)
	}
}

func TestM8ServeObserverControlNeverRevivesGone(t *testing.T) {
	ep, layout := m8StartEndpoint(t, Config{AgentID: "agent-m8-ctrl-gone"})
	harness := startSleep(t, "30")
	start := mustStart(t, harness.Process.Pid)
	obsPID, obsToken := m8ObserverIdentity(t)
	c := m8Connect(t, layout.AdapterSocket, m8ExternalHello(harness.Process.Pid, start, obsPID, obsToken, "inst-1", 1))
	m8SendHeartbeat(t, c, "busy", true, false, false, 0)
	if err := c.SendRuntime(adapter.Runtime{ExitObserved: &adapter.ExitObserved{At: time.Now().UTC().Format(time.RFC3339), Via: "wait"}}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		gone, _ := ep.Store().IsGone()
		return gone
	})
	conn, err := net.Dial("unix", layout.ObserverSocket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	lines := []string{
		fmt.Sprintf(`{"type":"observer_hello","protocol":1,"agent_id":"%s","observer_id":"o","instance":"i"}`, "agent-m8-ctrl-gone"),
		`{"type":"observer_status","state":"attached","generation":9,"pid":123,"shim_connected":true,"at":"2027-01-01T00:00:00Z"}`,
	}
	for _, line := range lines {
		if _, err := conn.Write([]byte(line + "\n")); err != nil {
			t.Fatalf("write control: %v", err)
		}
	}
	waitFor(t, 2*time.Second, func() bool {
		snap := ep.Store().Snapshot()
		return snap.Observer != nil && snap.Observer.ID == "o" &&
			snap.Observer.Generation != nil && *snap.Observer.Generation == 9 &&
			snap.Observer.PID != nil && *snap.Observer.PID == 123
	})
	snap := ep.Store().Snapshot()
	if gone, _ := ep.Store().IsGone(); !gone || snap.Availability.Effective != endpoint.StateGone {
		t.Fatalf("control revived gone agent: gone=%v effective=%q", gone, snap.Availability.Effective)
	}
	// Bad protocol/agent hello is ignored. Half-closing and waiting for the
	// server to close proves the rejected line was fully processed.
	if _, err := conn.Write([]byte(`{"type":"observer_hello","protocol":9,"agent_id":"agent-m8-ctrl-gone","observer_id":"bad","instance":"bad"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	m8HalfCloseAndWait(t, conn)
	if snap := ep.Store().Snapshot(); snap.Observer == nil || snap.Observer.ID != "o" || snap.Observer.Generation == nil || *snap.Observer.Generation != 9 {
		t.Fatalf("bad control hello changed observer: %+v", snap.Observer)
	}
}

func boolPtr(v bool) *bool    { return &v }
func int64Ptr(v int64) *int64 { return &v }

func TestM8ServeObserverControlSocketRemovedOnStop(t *testing.T) {
	cfg := Config{AgentID: "agent-m8-close", RuntimeDir: shortRuntimeDir(t)}
	ep, layout := m8StartEndpoint(t, cfg)
	if _, err := os.Stat(layout.ObserverSocket); err != nil {
		t.Fatalf("observer socket missing: %v", err)
	}
	ep.Stop()
	if err := ep.Wait(); err != nil {
		t.Fatalf("wait: %v", err)
	}
	if _, err := os.Stat(layout.ObserverSocket); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("observer socket left after stop: %v", err)
	}
}
