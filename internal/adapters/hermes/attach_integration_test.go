package hermes

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/socketauth"
)

type attRecordServer struct {
	mu     sync.Mutex
	msgs   []map[string]any
	raw    []string
	conns  []net.Conn
	ln     net.Listener
	dir    string
	path   string
	closed bool
	wg     sync.WaitGroup
	cred   *socketauth.ServerCredential
}

func startAttEndpoint(t *testing.T) *attRecordServer {
	t.Helper()
	base := "/tmp"
	if runtime.GOOS == "windows" {
		base = ""
	}
	dir, err := os.MkdirTemp(base, "as-att-ep-")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "adapter.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		_ = os.RemoveAll(dir)
		t.Fatal(err)
	}
	_ = os.Chmod(path, 0o600)
	var cred *socketauth.ServerCredential
	if socketauth.Enabled() {
		cred, err = socketauth.NewServerCredential(path)
		if err != nil {
			_ = ln.Close()
			_ = os.RemoveAll(dir)
			t.Fatal(err)
		}
	}
	s := &attRecordServer{ln: ln, dir: dir, path: path, cred: cred}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			if s.closed {
				s.mu.Unlock()
				_ = conn.Close()
				return
			}
			s.conns = append(s.conns, conn)
			s.mu.Unlock()
			s.wg.Add(1)
			go func(c net.Conn) {
				defer s.wg.Done()
				defer c.Close()
				if cred != nil {
					if err := cred.AuthenticateConn(c); err != nil {
						return
					}
				}
				r := bufio.NewReaderSize(c, 4096)
				for {
					line, err := readEndpointLine(r, 128*1024)
					if err != nil {
						return
					}
					var m map[string]any
					_ = json.Unmarshal(line, &m)
					s.mu.Lock()
					s.msgs = append(s.msgs, m)
					s.raw = append(s.raw, string(line))
					s.mu.Unlock()
					if _, err := c.Write([]byte(`{"ok":true}` + "\n")); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return s
}

func (s *attRecordServer) snapshot() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]map[string]any, len(s.msgs))
	copy(out, s.msgs)
	return out
}

func (s *attRecordServer) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	conns := append([]net.Conn(nil), s.conns...)
	s.mu.Unlock()
	_ = s.ln.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	if s.cred != nil {
		_ = s.cred.Close()
		s.cred = nil
	}
	_ = os.RemoveAll(s.dir)
}

func waitForAtt(t *testing.T, timeout time.Duration, what string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestAttachObserverEndToEndShimProtocol(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix socket peer credentials attach end-to-end test runs on Unix")
	}
	ep := startAttEndpoint(t)
	defer ep.close()
	reader := newFakeReader()
	myPID := os.Getpid()
	reader.set(myPID, "tok-test-process", true)
	stateDir := t.TempDir()
	runtimeDir, err := os.MkdirTemp("/tmp", "as-att-rt-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(runtimeDir)
	tokenPath := filepath.Join(t.TempDir(), "shim-token")
	if err := writeFileAtomic(tokenPath, []byte(testShimTokenA+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- RunAttach(ctx, AttachConfig{
			AgentID:             "agent-attach-it",
			AdapterSocket:       ep.path,
			RuntimeDir:          runtimeDir,
			StateDir:            stateDir,
			ShimTokenFile:       tokenPath,
			IdentityReader:      reader,
			HeartbeatInterval:   40 * time.Millisecond,
			PollInterval:        40 * time.Millisecond,
			ShimHelloTimeout:    time.Second,
			ReconnectBase:       30 * time.Millisecond,
			ReconnectMax:        100 * time.Millisecond,
			DialTimeout:         300 * time.Millisecond,
			ProgressMinInterval: 20 * time.Millisecond,
			EventsStaleAfter:    500 * time.Millisecond,
		})
	}()
	recordPath := attachRecordPath(stateDir, "agent-attach-it")
	waitForAtt(t, 3*time.Second, "discovery record", func() bool {
		_, err := os.Lstat(recordPath)
		return err == nil
	})
	rec, err := ReadObserverRecord(recordPath)
	if err != nil {
		t.Fatalf("ReadObserverRecord: %v", err)
	}
	if rec.V != 1 || rec.AgentID != "agent-attach-it" || rec.Transport != "unix" || rec.Address == "" {
		t.Fatalf("record = %+v", rec)
	}
	if len(rec.ObserverInstance) != 32 || rec.ObserverPID != os.Getpid() || rec.ObserverStartToken == "" {
		t.Fatalf("observer identity in record = %+v", rec)
	}
	conn, err := net.Dial("unix", rec.Address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	hello := map[string]any{
		"type":            "shim_hello",
		"v":               1,
		"agent_id":        "agent-attach-it",
		"pid":             myPID,
		"harness_version": "1.0.6",
		"plugin_version":  "0.1.0",
		"shim_token":      testShimTokenA,
	}
	line, _ := json.Marshal(hello)
	if _, err := conn.Write(append(line, '\n')); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	welcomeLine, err := r.ReadString('\n')
	if err != nil {
		t.Fatalf("reading welcome: %v", err)
	}
	var welcome map[string]any
	if err := json.Unmarshal([]byte(welcomeLine), &welcome); err != nil {
		t.Fatal(err)
	}
	if welcome["type"] != "shim_welcome" || welcome["v"] != float64(1) || welcome["bound"] != true ||
		welcome["observer_instance"] != rec.ObserverInstance {
		t.Fatalf("welcome = %s", welcomeLine)
	}
	waitForAtt(t, 3*time.Second, "adapter hello", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "hello" {
				return true
			}
		}
		return false
	})
	var helloMsg map[string]any
	for _, m := range ep.snapshot() {
		if m["type"] == "hello" {
			helloMsg = m
			break
		}
	}
	if helloMsg["supervision"] != "external" || helloMsg["identity_source"] != "peer_cred" {
		t.Fatalf("attach hello = %v", helloMsg)
	}
	if helloMsg["observer_pid"] != float64(rec.ObserverPID) ||
		helloMsg["observer_start_token"] != rec.ObserverStartToken ||
		helloMsg["observer_instance"] != rec.ObserverInstance ||
		helloMsg["session_seq"] != float64(1) || helloMsg["generation"] != float64(1) {
		t.Fatalf("attach hello metadata = %v", helloMsg)
	}
	if helloMsg["agent_pid"] != float64(myPID) || helloMsg["agent_start"] != "tok-test-process" {
		t.Fatalf("attach hello identity = %v", helloMsg)
	}
	sig := stringList(helloMsg["signals"])
	if strings.Join(sig, ",") != "heartbeat,process,progress,runtime" {
		t.Fatalf("attach hello signals = %v", sig)
	}

	// Existing shim event payloads are ingested unchanged.
	evLine := `{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"shim_hello","harness_version":"1.0.6","shim_version":"0.1.0","mode":"cli"}` + "\n"
	if _, err := conn.Write([]byte(evLine)); err != nil {
		t.Fatal(err)
	}
	waitForAtt(t, 3*time.Second, "runtime harness_version", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "runtime" && m["harness_version"] == "1.0.6" {
				return true
			}
		}
		return false
	})
	var firstSession string
	waitForAtt(t, 3*time.Second, "attach heartbeat fields", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] != "heartbeat" {
				continue
			}
			if m["shim_connected"] == true && m["conflict"] == false {
				if s, ok := m["shim_session"].(string); ok && s != "" {
					if _, ok := m["events_stale"]; !ok {
						t.Fatalf("heartbeat missing events_stale: %v", m)
					}
					if _, ok := m["dropped_events"]; !ok {
						t.Fatalf("heartbeat missing dropped_events: %v", m)
					}
					firstSession = s
					return true
				}
			}
		}
		return false
	})
	if _, err := conn.Write([]byte(`{"type":"shim_ping","seq":7}` + "\n")); err != nil {
		t.Fatal(err)
	}
	waitForAtt(t, 3*time.Second, "heartbeat shim_seq", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "heartbeat" && m["shim_seq"] == float64(7) {
				return true
			}
		}
		return false
	})

	// Same-H reconnect attaches without a new adapter hello and without
	// bumping generation.
	conn2, err := net.Dial("unix", rec.Address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	line2, _ := json.Marshal(hello)
	if _, err := conn2.Write(append(line2, '\n')); err != nil {
		t.Fatal(err)
	}
	r2 := bufio.NewReader(conn2)
	_ = conn2.SetReadDeadline(time.Now().Add(2 * time.Second))
	welcome2, err := r2.ReadString('\n')
	if err != nil {
		t.Fatalf("reading second welcome: %v", err)
	}
	if !strings.Contains(welcome2, `"shim_welcome"`) {
		t.Fatalf("second welcome = %s", welcome2)
	}
	waitForAtt(t, 3*time.Second, "heartbeat new shim session", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "heartbeat" {
				if s, ok := m["shim_session"].(string); ok && s != "" && s != firstSession {
					return true
				}
			}
		}
		return false
	})
	time.Sleep(150 * time.Millisecond)
	hellos := 0
	for _, m := range ep.snapshot() {
		if m["type"] == "hello" {
			hellos++
			if m["generation"] != float64(1) {
				t.Fatalf("same-H reconnect changed generation: %v", m)
			}
		}
	}
	if hellos != 1 {
		t.Fatalf("same-H reconnect sent %d adapter hellos, want 1", hellos)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunAttach: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunAttach did not stop on cancel")
	}
	if _, err := os.Lstat(rec.Address); !os.IsNotExist(err) {
		t.Fatalf("event socket still exists after shutdown: %v", err)
	}
	if _, err := os.Lstat(recordPath); !os.IsNotExist(err) {
		t.Fatalf("discovery record still exists after shutdown: %v", err)
	}
}

func TestRunAttachLockHeldExitsZero(t *testing.T) {
	stateDir := t.TempDir()
	agentDir := attachAgentDir(stateDir, "agent-locked")
	if err := ensureAttachStateRoot(stateDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ensurePrivateDir(agentDir); err != nil {
		t.Fatal(err)
	}
	lock, ok, err := acquireObserverLock(attachLockPath(stateDir, "agent-locked"))
	if err != nil || !ok {
		t.Fatalf("acquire lock = %v %v", ok, err)
	}
	defer lock.Close()
	tokenPath := filepath.Join(t.TempDir(), "token")
	if err := writeFileAtomic(tokenPath, []byte(testShimTokenA+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err = RunAttach(ctx, AttachConfig{
		AgentID:        "agent-locked",
		AdapterSocket:  filepath.Join(t.TempDir(), "missing.sock"),
		RuntimeDir:     t.TempDir(),
		StateDir:       stateDir,
		ShimTokenFile:  tokenPath,
		IdentityReader: newFakeReader(),
	})
	if err != nil {
		t.Fatalf("RunAttach with held lock returned error: %v", err)
	}
}

func TestAttachObserverConflictExitAndNewIdentity(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix socket peer credentials attach conflict test runs on Unix")
	}
	ep := startAttEndpoint(t)
	defer ep.close()
	reader := newFakeReader()
	reader.set(9001, "tok-9001", true)
	reader.set(9002, "tok-9002", true)
	var peerMu sync.Mutex
	peerPIDs := []int{9001, 9002, 9002}
	peerCreds := func(net.Conn) (adapter.Peer, error) {
		peerMu.Lock()
		defer peerMu.Unlock()
		pid := 9002
		if len(peerPIDs) > 0 {
			pid = peerPIDs[0]
			peerPIDs = peerPIDs[1:]
		}
		return adapter.Peer{PID: pid, UID: os.Getuid()}, nil
	}
	stateDir := t.TempDir()
	runtimeDir, err := os.MkdirTemp("/tmp", "as-att-rt-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(runtimeDir)
	tokenPath := filepath.Join(t.TempDir(), "shim-token")
	if err := writeFileAtomic(tokenPath, []byte(testShimTokenB+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- RunAttach(ctx, AttachConfig{
			AgentID:           "agent-conflict",
			AdapterSocket:     ep.path,
			RuntimeDir:        runtimeDir,
			StateDir:          stateDir,
			ShimTokenFile:     tokenPath,
			IdentityReader:    reader,
			PeerCredentials:   peerCreds,
			HeartbeatInterval: 30 * time.Millisecond,
			PollInterval:      30 * time.Millisecond,
			ShimHelloTimeout:  time.Second,
			ReconnectBase:     30 * time.Millisecond,
			ReconnectMax:      100 * time.Millisecond,
			DialTimeout:       300 * time.Millisecond,
		})
	}()
	recordPath := attachRecordPath(stateDir, "agent-conflict")
	waitForAtt(t, 3*time.Second, "discovery record", func() bool {
		_, err := os.Lstat(recordPath)
		return err == nil
	})
	rec, err := ReadObserverRecord(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	connectHello := func(pid int) (net.Conn, *bufio.Reader) {
		t.Helper()
		conn, err := net.Dial("unix", rec.Address)
		if err != nil {
			t.Fatal(err)
		}
		hello := map[string]any{
			"type": "shim_hello", "v": 1, "agent_id": "agent-conflict",
			"pid": pid, "harness_version": "1.0.6", "plugin_version": "0.1.0",
			"shim_token": testShimTokenB,
		}
		line, _ := json.Marshal(hello)
		if _, err := conn.Write(append(line, '\n')); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		return conn, bufio.NewReader(conn)
	}
	conn1, r1 := connectHello(9001)
	defer conn1.Close()
	welcome1, err := r1.ReadString('\n')
	if err != nil || !strings.Contains(welcome1, `"shim_welcome"`) {
		t.Fatalf("welcome1 = %q err=%v", welcome1, err)
	}
	waitForAtt(t, 3*time.Second, "first adapter hello", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "hello" && m["agent_pid"] == float64(9001) {
				return true
			}
		}
		return false
	})
	// A second live identity is rejected with conflict and flagged on heartbeat.
	conn2, r2 := connectHello(9002)
	defer conn2.Close()
	rejectLine, err := r2.ReadString('\n')
	if err != nil {
		t.Fatalf("reading conflict reject: %v", err)
	}
	var rej map[string]any
	if err := json.Unmarshal([]byte(rejectLine), &rej); err != nil {
		t.Fatal(err)
	}
	if rej["type"] != "shim_reject" || rej["reason"] != "conflict" {
		t.Fatalf("conflict reply = %s", rejectLine)
	}
	waitForAtt(t, 3*time.Second, "heartbeat conflict flag", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "heartbeat" && m["conflict"] == true {
				return true
			}
		}
		return false
	})
	// Old identity exits: final runtime carries exit_observed, then a new
	// identity binds with a new hello and generation.
	reader.setAlive(9001, false)
	waitForAtt(t, 3*time.Second, "exit_observed runtime", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] != "runtime" {
				continue
			}
			if eo, ok := m["exit_observed"].(map[string]any); ok && eo["via"] == "poll" {
				return true
			}
		}
		return false
	})
	conn3, r3 := connectHello(9002)
	defer conn3.Close()
	welcome3, err := r3.ReadString('\n')
	if err != nil || !strings.Contains(welcome3, `"shim_welcome"`) {
		t.Fatalf("welcome3 = %q err=%v", welcome3, err)
	}
	waitForAtt(t, 3*time.Second, "second identity hello", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "hello" && m["agent_pid"] == float64(9002) {
				if m["generation"] != float64(3) {
					t.Fatalf("new identity hello generation = %v, want 3", m["generation"])
				}
				return true
			}
		}
		return false
	})
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunAttach: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunAttach did not stop")
	}
}
