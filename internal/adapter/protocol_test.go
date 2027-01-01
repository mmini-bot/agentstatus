package adapter

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/socketauth"
)

type testSink struct {
	mu          sync.Mutex
	peers       []Peer
	hellos      []*Hello
	heartbeats  int
	disconnects int
	helloCh     chan *Hello
}

func newTestSink() *testSink {
	return &testSink{helloCh: make(chan *Hello, 8)}
}

func (s *testSink) OnAdapterHello(peer Peer, msg *Hello, at time.Time) error {
	s.mu.Lock()
	s.peers = append(s.peers, peer)
	cp := *msg
	s.hellos = append(s.hellos, &cp)
	s.mu.Unlock()
	select {
	case s.helloCh <- &cp:
	default:
	}
	return nil
}
func (s *testSink) OnAdapterHeartbeat(peer Peer, msg *Heartbeat, at time.Time) error {
	s.mu.Lock()
	s.heartbeats++
	s.mu.Unlock()
	return nil
}
func (s *testSink) OnAdapterProgress(peer Peer, msg *Progress, at time.Time) error   { return nil }
func (s *testSink) OnAdapterRuntime(peer Peer, msg *Runtime, at time.Time) error     { return nil }
func (s *testSink) OnAdapterSummary(peer Peer, msg *Summary, at time.Time) error     { return nil }
func (s *testSink) OnAdapterWorkItems(peer Peer, msg *WorkItems, at time.Time) error { return nil }
func (s *testSink) OnAdapterOperator(peer Peer, msg *Operator, at time.Time) error   { return nil }
func (s *testSink) OnAdapterDisconnect(peer Peer) {
	s.mu.Lock()
	s.disconnects++
	s.mu.Unlock()
}

func startTestServer(t *testing.T, sink MessageSink) (*Server, string) {
	t.Helper()
	base := ""
	if runtime.GOOS == "darwin" {
		// macOS TMPDIR is long and Unix socket paths are limited to 104 bytes.
		base = "/tmp"
	}
	dir, err := os.MkdirTemp(base, "adproto-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "adapter.sock")
	srv := NewServer(sock, sink, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("server start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv, sock
}

func rawSendRead(t *testing.T, conn net.Conn, r *bufio.Reader, line string) map[string]any {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte(line + "\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	resp, err := r.ReadBytes('\n')
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(resp, &m); err != nil {
		t.Fatalf("reply JSON %q: %v", resp, err)
	}
	return m
}

func TestAdapterProtocolHelloFirstUndeclaredAndLengthLimits(t *testing.T) {
	sink := newTestSink()
	_, sock := startTestServer(t, sink)

	if runtime.GOOS == "windows" {
		if err := socketauth.VerifyPrivateFile(sock); err != nil {
			t.Errorf("socket ACL: %v", err)
		}
	} else {
		info, err := os.Stat(sock)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("socket mode = %o, want 600", info.Mode().Perm())
		}
	}

	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r := bufio.NewReader(conn)

	// Non-hello before hello is rejected.
	reply := rawSendRead(t, conn, r, `{"type":"heartbeat","seq":1,"state":"busy"}`)
	if reply["ok"] != false || reply["reason"] == "" {
		t.Fatalf("heartbeat before hello reply = %v", reply)
	}

	// hello must come first and succeed.
	reply = rawSendRead(t, conn, r, `{"type":"hello","adapter":"test","version":"1","signals":["heartbeat","summary"],"agent_pid":1,"agent_start":"x"}`)
	if reply["ok"] != true {
		t.Fatalf("valid hello reply = %v", reply)
	}
	// Undeclared signal is rejected.
	reply = rawSendRead(t, conn, r, `{"type":"progress","phase":"testing"}`)
	if reply["ok"] != false {
		t.Fatalf("undeclared progress reply = %v", reply)
	}
	rej, ok := reply["rejected"].([]any)
	if !ok || len(rej) == 0 || rej[0] != "progress" {
		t.Errorf("undeclared rejected shape = %v", reply)
	}
	if reply["reason"] != "undeclared signal" {
		t.Errorf("undeclared reason = %v", reply["reason"])
	}
	// Declared heartbeat succeeds.
	reply = rawSendRead(t, conn, r, `{"type":"heartbeat","seq":2,"state":"busy"}`)
	if reply["ok"] != true {
		t.Fatalf("declared heartbeat reply = %v", reply)
	}

	// Oversized summary must be rejected with the documented reply shape.
	longSummary, _ := json.Marshal(map[string]any{
		"type": "summary",
		"text": strings.Repeat("a", MaxSummaryBytes+1),
	})
	reply = rawSendRead(t, conn, r, string(longSummary))
	if reply["ok"] != false {
		t.Fatalf("oversized summary reply = %v", reply)
	}
	rej, ok = reply["rejected"].([]any)
	if !ok || len(rej) == 0 || rej[0] != "sensitive.conversation_summary" {
		t.Errorf("oversized summary rejected = %v", reply["rejected"])
	}
	if reason, _ := reply["reason"].(string); reason == "" {
		t.Errorf("oversized summary reply missing reason: %v", reply)
	}
	if _, present := reply["rejected"]; !present {
		t.Errorf("rejected field missing from reply: %v", reply)
	}

	// Exactly 2 KiB is accepted.
	okSummary, _ := json.Marshal(map[string]any{
		"type": "summary",
		"text": strings.Repeat("b", MaxSummaryBytes),
	})
	reply = rawSendRead(t, conn, r, string(okSummary))
	if reply["ok"] != true {
		t.Fatalf("2KiB summary reply = %v", reply)
	}

	// Unknown fields are rejected at ingestion.
	reply = rawSendRead(t, conn, r, `{"type":"heartbeat","state":"busy","extra":1}`)
	if reply["ok"] != false || reply["reason"] == "" {
		t.Fatalf("unknown field reply = %v", reply)
	}
}

func TestAdapterProtocolRecordsPeerPIDSeparatelyFromAgentPID(t *testing.T) {
	sink := newTestSink()
	_, sock := startTestServer(t, sink)
	// Use a different real PID as the agent PID so adapter/agent identity differs.
	agent := exec.Command("sleep", "5")
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = agent.Process.Kill()
		_, _ = agent.Process.Wait()
	}()

	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(conn)
	payload, _ := json.Marshal(map[string]any{
		"type":        "hello",
		"adapter":     "test",
		"signals":     []string{"heartbeat"},
		"agent_pid":   agent.Process.Pid,
		"agent_start": "agent-start-token",
	})
	reply := rawSendRead(t, conn, r, string(payload))
	if reply["ok"] != true {
		t.Fatalf("hello reply = %v", reply)
	}
	_ = conn.Close()

	select {
	case h := <-sink.helloCh:
		sink.mu.Lock()
		peer := sink.peers[len(sink.peers)-1]
		sink.mu.Unlock()
		if peer.PID != os.Getpid() {
			t.Errorf("peer adapter pid = %d, want test process pid %d", peer.PID, os.Getpid())
		}
		if h.AgentPID == peer.PID {
			t.Errorf("agent pid %d should be separate from adapter pid %d", h.AgentPID, peer.PID)
		}
		if h.AgentPID != agent.Process.Pid {
			t.Errorf("agent pid = %d, want %d", h.AgentPID, agent.Process.Pid)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("hello not delivered to sink")
	}
}

func TestAdapterClientReconnectsAfterEndpointRestart(t *testing.T) {
	sink1 := newTestSink()
	srv1, sock := startTestServer(t, sink1)
	client := NewClient(ClientConfig{
		SocketPath: sock,
		Hello:      Hello{Adapter: "test", Signals: []string{"heartbeat"}},
	})
	defer client.Close()
	if err := client.Connect(); err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := client.SendHeartbeat("busy"); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	_ = srv1.Close()

	sink2 := newTestSink()
	srv2 := NewServer(sock, sink2, nil)
	if err := srv2.Start(); err != nil {
		t.Fatalf("restart server: %v", err)
	}
	defer srv2.Close()
	if err := client.SendHeartbeat("idle"); err != nil {
		t.Fatalf("heartbeat after restart: %v", err)
	}
	select {
	case h := <-sink2.helloCh:
		if h.Adapter != "test" {
			t.Errorf("reconnected hello = %+v", h)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("client did not send hello after reconnect")
	}
	sink2.mu.Lock()
	hb := sink2.heartbeats
	sink2.mu.Unlock()
	if hb == 0 {
		t.Errorf("heartbeat not received after reconnect")
	}
}

type generationSink struct {
	mu          sync.Mutex
	hellos      int
	heartbeats  int
	disconnects []Peer
}

func (s *generationSink) OnAdapterHello(peer Peer, msg *Hello, at time.Time) error {
	s.mu.Lock()
	s.hellos++
	s.mu.Unlock()
	return nil
}
func (s *generationSink) OnAdapterHeartbeat(peer Peer, msg *Heartbeat, at time.Time) error {
	s.mu.Lock()
	s.heartbeats++
	s.mu.Unlock()
	return nil
}
func (s *generationSink) OnAdapterProgress(peer Peer, msg *Progress, at time.Time) error {
	return nil
}
func (s *generationSink) OnAdapterRuntime(peer Peer, msg *Runtime, at time.Time) error {
	return nil
}
func (s *generationSink) OnAdapterSummary(peer Peer, msg *Summary, at time.Time) error {
	return nil
}
func (s *generationSink) OnAdapterWorkItems(peer Peer, msg *WorkItems, at time.Time) error {
	return nil
}
func (s *generationSink) OnAdapterOperator(peer Peer, msg *Operator, at time.Time) error {
	return nil
}
func (s *generationSink) OnAdapterDisconnect(peer Peer) {
	s.mu.Lock()
	s.disconnects = append(s.disconnects, peer)
	s.mu.Unlock()
}

func (s *generationSink) counts() (int, int, []Peer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hellos, s.heartbeats, append([]Peer(nil), s.disconnects...)
}

func TestAdapterConnectionGenerationReplacementAndShutdown(t *testing.T) {
	sink := &generationSink{}
	srv, sock := startTestServer(t, sink)

	conn1, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn1.Close()
	r1 := bufio.NewReader(conn1)
	if reply := rawSendRead(t, conn1, r1, `{"type":"hello","adapter":"one","signals":["heartbeat"]}`); reply["ok"] != true {
		t.Fatalf("conn1 hello = %v", reply)
	}
	if reply := rawSendRead(t, conn1, r1, `{"type":"heartbeat","state":"busy"}`); reply["ok"] != true {
		t.Fatalf("conn1 heartbeat = %v", reply)
	}

	// A malformed hello on a second connection must not displace the active
	// connection.
	conn2, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	r2 := bufio.NewReader(conn2)
	if reply := rawSendRead(t, conn2, r2, `{"type":"hello","signals":["heartbeat"]}`); reply["ok"] != false {
		t.Fatalf("invalid conn2 hello = %v", reply)
	}
	if reply := rawSendRead(t, conn1, r1, `{"type":"heartbeat","state":"idle"}`); reply["ok"] != true {
		t.Fatalf("conn1 was displaced by failed hello: %v", reply)
	}
	// Successful hello on conn2 replaces conn1 and reports one disconnect for
	// the old connection generation.
	if reply := rawSendRead(t, conn2, r2, `{"type":"hello","adapter":"two","signals":["heartbeat"]}`); reply["ok"] != true {
		t.Fatalf("conn2 hello = %v", reply)
	}
	if reply := rawSendRead(t, conn2, r2, `{"type":"heartbeat","state":"busy"}`); reply["ok"] != true {
		t.Fatalf("conn2 heartbeat = %v", reply)
	}
	waitForCondition(t, 2*time.Second, func() bool {
		hellos, _, disc := sink.counts()
		return hellos == 2 && len(disc) == 1
	})
	hellos, heartbeats, disc := sink.counts()
	if hellos != 2 || heartbeats != 3 {
		t.Fatalf("hellos=%d heartbeats=%d disconnects=%d", hellos, heartbeats, len(disc))
	}
	if disc[0].Generation == 0 {
		t.Fatalf("disconnect generation was zero: %+v", disc[0])
	}

	// Close waits for pending handlers blocked on reads.
	pending, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer pending.Close()
	closed := make(chan struct{})
	go func() {
		_ = srv.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("Server.Close did not wait for pending handler")
	}
}

func waitForCondition(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met")
}

func TestAdapterOversizedLineRejectedAndBounded(t *testing.T) {
	sink := newTestSink()
	_, sock := startTestServer(t, sink)
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r := bufio.NewReader(conn)
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	line := strings.Repeat("a", MaxLineBytes+1024) + "\n"
	if _, err := conn.Write([]byte(line)); err != nil {
		t.Fatalf("write oversized line: %v", err)
	}
	reply, err := r.ReadBytes('\n')
	if err != nil {
		t.Fatalf("expected rejection reply: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(reply, &m); err != nil {
		t.Fatalf("reply JSON: %v", err)
	}
	if m["ok"] != false {
		t.Fatalf("oversized line reply = %v", m)
	}
	if reason, _ := m["reason"].(string); !strings.Contains(reason, "line limit") {
		t.Fatalf("oversized line reason = %v", m["reason"])
	}
}

func TestAdapterRuntimeRejectsFractionalAndExponentialNumbers(t *testing.T) {
	sink := newTestSink()
	_, sock := startTestServer(t, sink)
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r := bufio.NewReader(conn)
	if reply := rawSendRead(t, conn, r, `{"type":"hello","adapter":"test","signals":["heartbeat","runtime"]}`); reply["ok"] != true {
		t.Fatalf("hello reply = %v", reply)
	}
	for _, value := range []string{"1.5", "1e3", "1E3", "-2"} {
		line := `{"type":"runtime","rss_bytes":` + value + `}`
		reply := rawSendRead(t, conn, r, line)
		if reply["ok"] != false {
			t.Errorf("rss_bytes=%s accepted: %v", value, reply)
		}
	}
	reply := rawSendRead(t, conn, r, `{"type":"runtime","rss_bytes":18446744073709551615}`)
	if reply["ok"] != true {
		t.Errorf("valid max uint64 rss_bytes rejected: %v", reply)
	}
}
