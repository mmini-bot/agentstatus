package serve

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
)

func TestM8ObserverControlSocketStartupSafety(t *testing.T) {
	t.Run("regular file is rejected and preserved", func(t *testing.T) {
		dir := shortRuntimeDir(t)
		path := filepath.Join(dir, "observer.sock")
		if err := os.WriteFile(path, []byte("keep-me"), 0o600); err != nil {
			t.Fatal(err)
		}
		store := endpoint.NewStore(endpoint.Config{AgentID: "m8-sock-file", AdapterTracking: true})
		if srv, err := startObserverControlServer(path, "m8-sock-file", store, nil, nil); err == nil {
			_ = srv.Close()
			t.Fatal("regular file accepted as observer control socket")
		}
		data, err := os.ReadFile(path)
		if err != nil || string(data) != "keep-me" {
			t.Fatalf("regular file removed or changed: data=%q err=%v", data, err)
		}
	})

	t.Run("non owner-only directory is rejected", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Unix directory mode enforcement")
		}
		dir := shortRuntimeDir(t)
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "observer.sock")
		store := endpoint.NewStore(endpoint.Config{AgentID: "m8-sock-dir", AdapterTracking: true})
		if srv, err := startObserverControlServer(path, "m8-sock-dir", store, nil, nil); err == nil {
			_ = srv.Close()
			t.Fatal("non owner-only directory accepted")
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("socket created in rejected directory: %v", err)
		}
	})

	t.Run("stale socket is replaced", func(t *testing.T) {
		dir := shortRuntimeDir(t)
		path := filepath.Join(dir, "observer.sock")
		addr := &net.UnixAddr{Name: path, Net: "unix"}
		ln, err := net.ListenUnix("unix", addr)
		if err != nil {
			t.Fatal(err)
		}
		ln.SetUnlinkOnClose(false)
		_ = ln.Close()
		if _, err := os.Lstat(path); err != nil {
			t.Fatalf("stale socket path missing: %v", err)
		}
		store := endpoint.NewStore(endpoint.Config{AgentID: "m8-sock-stale", AdapterTracking: true})
		srv, err := startObserverControlServer(path, "m8-sock-stale", store, nil, nil)
		if err != nil {
			t.Fatalf("stale socket rejected: %v", err)
		}
		if err := srv.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("socket left after close: %v", err)
		}
	})

	t.Run("live socket is not removed", func(t *testing.T) {
		dir := shortRuntimeDir(t)
		path := filepath.Join(dir, "observer.sock")
		addr := &net.UnixAddr{Name: path, Net: "unix"}
		ln, err := net.ListenUnix("unix", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			ln.SetUnlinkOnClose(true)
			_ = ln.Close()
		}()
		store := endpoint.NewStore(endpoint.Config{AgentID: "m8-sock-live", AdapterTracking: true})
		if srv, err := startObserverControlServer(path, "m8-sock-live", store, nil, nil); err == nil {
			_ = srv.Close()
			t.Fatal("live socket reported as stale")
		}
		if _, err := os.Lstat(path); err != nil {
			t.Fatalf("live socket removed: %v", err)
		}
	})
}

func TestM8ObserverControlOptionalDisableAndRequired(t *testing.T) {
	t.Run("listener failure is nonfatal by default", func(t *testing.T) {
		runtimeDir := shortRuntimeDir(t)
		sockDir := shortRuntimeDir(t)
		blocked := filepath.Join(sockDir, "observer.sock")
		if err := os.WriteFile(blocked, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := Config{
			AgentID: "agent-m8-opt", Listen: "127.0.0.1:0", RuntimeDir: runtimeDir,
			ObserverSocket: blocked, Retention: Duration(time.Hour),
			ProcessCheckInterval: Duration(50 * time.Millisecond), PersistInterval: Duration(time.Hour),
		}
		ep, err := Start(context.Background(), cfg, nil)
		if err != nil {
			t.Fatalf("optional observer listener failure aborted endpoint: %v", err)
		}
		defer func() {
			ep.Stop()
			_ = ep.Wait()
		}()
		if ep.observerSrv != nil {
			t.Fatal("observer server started despite non-socket path")
		}
		if data, err := os.ReadFile(blocked); err != nil || string(data) != "keep" {
			t.Fatalf("blocked path changed: data=%q err=%v", data, err)
		}
	})

	t.Run("listener failure is fatal when explicitly required", func(t *testing.T) {
		runtimeDir := shortRuntimeDir(t)
		sockDir := shortRuntimeDir(t)
		blocked := filepath.Join(sockDir, "observer.sock")
		if err := os.WriteFile(blocked, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := Config{
			AgentID: "agent-m8-req", Listen: "127.0.0.1:0", RuntimeDir: runtimeDir,
			ObserverSocket: blocked, ObserverSocketRequired: true, Retention: Duration(time.Hour),
			ProcessCheckInterval: Duration(50 * time.Millisecond), PersistInterval: Duration(time.Hour),
		}
		if ep, err := Start(context.Background(), cfg, nil); err == nil {
			ep.Stop()
			_ = ep.Wait()
			t.Fatal("required observer listener failure did not abort endpoint")
		}
		if data, err := os.ReadFile(blocked); err != nil || string(data) != "keep" {
			t.Fatalf("blocked path changed: data=%q err=%v", data, err)
		}
	})

	disabled := []struct {
		name string
		cfg  func(*Config)
	}{
		{name: "sentinel off", cfg: func(c *Config) { c.ObserverSocket = "off" }},
		{name: "observer_socket_disabled", cfg: func(c *Config) { c.ObserverSocketDisabled = true }},
		{name: "disable_observer_socket", cfg: func(c *Config) { c.DisableObserverSocket = true }},
		{name: "observer_socket_enabled false", cfg: func(c *Config) { v := false; c.ObserverSocketEnabled = &v }},
	}
	for _, tc := range disabled {
		t.Run("disabled "+tc.name, func(t *testing.T) {
			cfg := Config{AgentID: "agent-m8-off-" + strings.ReplaceAll(tc.name, " ", "-"), RuntimeDir: shortRuntimeDir(t)}
			tc.cfg(&cfg)
			ep, layout := m8StartEndpoint(t, cfg)
			if ep.observerSrv != nil {
				t.Fatal("observer server started while disabled")
			}
			if _, err := os.Lstat(layout.ObserverSocket); !os.IsNotExist(err) {
				t.Fatalf("observer socket exists while disabled: %v", err)
			}
		})
	}
}

func TestM8ObserverControlProtocolValidation(t *testing.T) {
	cfg := Config{AgentID: "agent-m8-ctrl-proto"}
	ep, layout := m8StartEndpoint(t, cfg)
	fixed := time.Now().UTC()
	ep.Store().SetExternalHello("peer_cred", 1, fixed, 0, "")

	dialControl := func() net.Conn {
		t.Helper()
		conn, err := net.Dial("unix", layout.ObserverSocket)
		if err != nil {
			t.Fatalf("dial control: %v", err)
		}
		return conn
	}
	writeControl := func(conn net.Conn, v any) {
		t.Helper()
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(append(data, '\n')); err != nil {
			t.Fatalf("write control: %v", err)
		}
	}
	// Status and bye before any successful hello are ignored.
	pre := dialControl()
	writeControl(pre, map[string]any{
		"type": "observer_status", "state": "attached", "generation": 7,
		"pid": 5, "shim_connected": true, "at": "2027-01-01T00:00:00Z",
	})
	writeControl(pre, map[string]any{"type": "observer_bye", "at": "2027-01-01T00:00:01Z"})
	m8HalfCloseAndWait(t, pre)
	if snap := ep.Store().Snapshot(); snap.Observer != nil {
		t.Fatalf("status/bye before hello applied: %+v", snap.Observer)
	}

	// Unknown members and invalid states are rejected without touching state.
	conn := dialControl()
	writeControl(conn, map[string]any{
		"type": "observer_hello", "protocol": 1, "agent_id": "agent-m8-ctrl-proto",
		"observer_id": "obs-A", "instance": "inst-A",
	})
	writeControl(conn, map[string]any{
		"type": "observer_status", "state": "attached", "generation": 8,
		"pid": 5, "unknown_member": 1, "at": "2027-01-01T00:00:02Z",
	})
	writeControl(conn, map[string]any{
		"type": "observer_status", "state": "bogus", "generation": 9,
		"pid": 5, "at": "2027-01-01T00:00:03Z",
	})
	m8HalfCloseAndWait(t, conn)
	waitFor(t, 2*time.Second, func() bool {
		snap := ep.Store().Snapshot()
		return snap.Observer != nil && snap.Observer.ID == "obs-A" && snap.Observer.Instance == "inst-A"
	})
	if snap := ep.Store().Snapshot(); snap.Observer.Generation != nil || snap.Observer.PID != nil {
		t.Fatalf("malformed status applied: %+v", snap.Observer)
	}

	// A stale session cannot mix its status into a newer instance's object.
	connA := dialControl()
	writeControl(connA, map[string]any{
		"type": "observer_hello", "protocol": 1, "agent_id": "agent-m8-ctrl-proto",
		"observer_id": "obs-A2", "instance": "inst-A2",
	})
	waitFor(t, 2*time.Second, func() bool {
		snap := ep.Store().Snapshot()
		return snap.Observer != nil && snap.Observer.ID == "obs-A2" && snap.Observer.Instance == "inst-A2"
	})
	connB := dialControl()
	writeControl(connB, map[string]any{
		"type": "observer_hello", "protocol": 1, "agent_id": "agent-m8-ctrl-proto",
		"observer_id": "obs-B", "instance": "inst-B",
	})
	waitFor(t, 2*time.Second, func() bool {
		snap := ep.Store().Snapshot()
		return snap.Observer != nil && snap.Observer.ID == "obs-B" && snap.Observer.Instance == "inst-B"
	})
	writeControl(connA, map[string]any{
		"type": "observer_status", "state": "attached", "generation": 42,
		"pid": 42, "shim_connected": true, "at": "2027-01-01T00:00:04Z",
	})
	m8HalfCloseAndWait(t, connA)
	if snap := ep.Store().Snapshot(); snap.Observer == nil || snap.Observer.ID != "obs-B" || snap.Observer.Generation != nil || snap.Observer.PID != nil {
		t.Fatalf("stale session mixed status into current observer: %+v", snap.Observer)
	}
	writeControl(connB, map[string]any{
		"type": "observer_status", "state": "attached", "generation": 9,
		"pid": 9, "shim_connected": true, "at": "2027-01-01T00:00:05Z",
	})
	waitFor(t, 2*time.Second, func() bool {
		snap := ep.Store().Snapshot()
		return snap.Observer != nil && snap.Observer.ID == "obs-B" &&
			snap.Observer.Generation != nil && *snap.Observer.Generation == 9 &&
			snap.Observer.PID != nil && *snap.Observer.PID == 9
	})
	// A rejected hello on a bound connection leaves the session and snapshot
	// unchanged.
	writeControl(connB, map[string]any{
		"type": "observer_hello", "protocol": 9, "agent_id": "agent-m8-ctrl-proto",
		"observer_id": "bad", "instance": "bad",
	})
	m8HalfCloseAndWait(t, connB)
	if snap := ep.Store().Snapshot(); snap.Observer == nil || snap.Observer.ID != "obs-B" ||
		snap.Observer.Generation == nil || *snap.Observer.Generation != 9 {
		t.Fatalf("rejected hello changed bound observer: %+v", snap.Observer)
	}
}

func TestM8LayoutBoundaryKeepsParentAgentDir(t *testing.T) {
	limit := unixSocketPathLimit()
	id := "a"
	var runtimeDir string
	for n := 1; n < 200; n++ {
		candidate := "/tmp/" + strings.Repeat("r", n)
		if len(filepath.Join(candidate, "agents", id, "adapter.sock")) == limit {
			runtimeDir = candidate
			break
		}
	}
	if runtimeDir == "" {
		t.Fatal("could not construct socket-length boundary runtime dir")
	}
	layout := LayoutFor(runtimeDir, id)
	wantDir := filepath.Join(runtimeDir, "agents", id)
	if layout.AgentDir != wantDir {
		t.Fatalf("agent dir = %q, want unshortened %q at adapter.sock boundary", layout.AgentDir, wantDir)
	}
	if layout.AdapterSocket != filepath.Join(wantDir, "adapter.sock") {
		t.Fatalf("adapter socket relocated: %q", layout.AdapterSocket)
	}
	if layout.StateFile != filepath.Join(wantDir, "state.json") {
		t.Fatalf("state file relocated: %q", layout.StateFile)
	}
	if layout.ObserverSocket != filepath.Join(wantDir, "observer.sock") {
		t.Fatalf("observer socket = %q, want %q", layout.ObserverSocket, filepath.Join(wantDir, "observer.sock"))
	}
}
