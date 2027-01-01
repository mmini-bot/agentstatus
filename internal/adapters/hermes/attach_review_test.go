package hermes

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
)

func startTestObserver(t *testing.T, ep *attRecordServer, agentID string, reader IdentityReader, tune func(*AttachConfig)) ObserverRecord {
	t.Helper()
	stateDir := t.TempDir()
	base := "/tmp"
	if runtime.GOOS == "windows" {
		base = ""
	}
	runtimeDir, err := os.MkdirTemp(base, "as-att-rt-")
	if err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(t.TempDir(), "shim-token")
	if err := writeFileAtomic(tokenPath, []byte(testShimTokenA+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := AttachConfig{
		AgentID:             agentID,
		AdapterSocket:       ep.path,
		RuntimeDir:          runtimeDir,
		StateDir:            stateDir,
		ShimTokenFile:       tokenPath,
		IdentityReader:      reader,
		HeartbeatInterval:   40 * time.Millisecond,
		PollInterval:        50 * time.Millisecond,
		ShimHelloTimeout:    time.Second,
		ReconnectBase:       30 * time.Millisecond,
		ReconnectMax:        100 * time.Millisecond,
		DialTimeout:         300 * time.Millisecond,
		ProgressMinInterval: 20 * time.Millisecond,
		EventsStaleAfter:    500 * time.Millisecond,
	}
	if tune != nil {
		tune(&cfg)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- RunAttach(ctx, cfg) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("RunAttach: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("RunAttach did not stop")
		}
		_ = os.RemoveAll(runtimeDir)
	})
	recordPath := attachRecordPath(stateDir, agentID)
	waitForAtt(t, 3*time.Second, "discovery record", func() bool {
		_, err := os.Lstat(recordPath)
		return err == nil
	})
	rec, err := ReadObserverRecord(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func writeShimHello(t *testing.T, conn net.Conn, agentID string, pid int, token string) {
	t.Helper()
	hello := map[string]any{
		"type":            "shim_hello",
		"v":               1,
		"agent_id":        agentID,
		"pid":             pid,
		"harness_version": "1.0.6",
		"plugin_version":  "0.1.0",
		"shim_token":      token,
	}
	line, _ := json.Marshal(hello)
	if _, err := conn.Write(append(line, '\n')); err != nil {
		t.Fatalf("writing shim hello: %v", err)
	}
}

func readShimLineWithDeadline(t *testing.T, r *bufio.Reader, conn net.Conn, d time.Duration) (string, error) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(d))
	return r.ReadString('\n')
}

type signalingIdentityReader struct {
	*fakeIdentityReader
	calls int32
	first chan struct{}
	once  sync.Once
}

func (s *signalingIdentityReader) StartToken(pid int) (string, error) {
	if atomic.AddInt32(&s.calls, 1) == 1 {
		s.once.Do(func() { close(s.first) })
	}
	return s.fakeIdentityReader.StartToken(pid)
}

func TestAttachHandshakeBracketsHelloWithIdentityReads(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix peer credential handshake test runs on Unix")
	}
	ep := startAttEndpoint(t)
	defer ep.close()
	reader := &signalingIdentityReader{
		fakeIdentityReader: newFakeReader(),
		first:              make(chan struct{}),
	}
	reader.script(42, "tok-a", "tok-b")
	rec := startTestObserver(t, ep, "agent-bracket", reader, func(c *AttachConfig) {
		c.PeerCredentials = func(net.Conn) (adapter.Peer, error) {
			return adapter.Peer{PID: 42, UID: os.Getuid()}, nil
		}
	})

	conn, err := net.Dial("unix", rec.Address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// T0 must be read after peer credentials and before shim_hello arrives.
	select {
	case <-reader.first:
	case <-time.After(time.Second):
		t.Fatal("observer did not read peer start token before reading shim_hello")
	}
	writeShimHello(t, conn, "agent-bracket", 42, testShimTokenA)
	r := bufio.NewReader(conn)
	line, err := readShimLineWithDeadline(t, r, conn, 2*time.Second)
	if err != nil {
		t.Fatalf("reading identity rejection: %v", err)
	}
	var rej map[string]any
	if err := json.Unmarshal([]byte(line), &rej); err != nil {
		t.Fatal(err)
	}
	if rej["type"] != "shim_reject" || rej["reason"] != "identity" {
		t.Fatalf("rejection after T0 != T1 = %s", line)
	}
	if len(ep.snapshot()) != 0 {
		t.Fatalf("rejected handshake published adapter messages: %+v", ep.snapshot())
	}
}

func TestAttachHandshakeNegativeRejections(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix peer credential handshake test runs on Unix")
	}
	ep := startAttEndpoint(t)
	defer ep.close()
	myPID := os.Getpid()
	reader := newFakeReader()
	reader.set(myPID, "tok-test-process", true)
	rec := startTestObserver(t, ep, "agent-neg", reader, func(c *AttachConfig) {
		c.ShimHelloTimeout = 120 * time.Millisecond
	})

	t.Run("forged pid", func(t *testing.T) {
		conn, err := net.Dial("unix", rec.Address)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		writeShimHello(t, conn, "agent-neg", myPID+1, testShimTokenA)
		line, err := readShimLineWithDeadline(t, bufio.NewReader(conn), conn, 2*time.Second)
		if err != nil {
			t.Fatalf("reading forged-pid rejection: %v", err)
		}
		var rej map[string]any
		_ = json.Unmarshal([]byte(line), &rej)
		if rej["type"] != "shim_reject" || rej["reason"] != "identity" {
			t.Fatalf("forged pid reply = %s", line)
		}
	})

	t.Run("wrong token", func(t *testing.T) {
		conn, err := net.Dial("unix", rec.Address)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		writeShimHello(t, conn, "agent-neg", myPID, testShimTokenB)
		line, err := readShimLineWithDeadline(t, bufio.NewReader(conn), conn, 2*time.Second)
		if err != nil {
			t.Fatalf("reading wrong-token rejection: %v", err)
		}
		var rej map[string]any
		_ = json.Unmarshal([]byte(line), &rej)
		if rej["type"] != "shim_reject" || rej["reason"] != "token" {
			t.Fatalf("wrong token reply = %s", line)
		}
	})

	t.Run("missing hello", func(t *testing.T) {
		conn, err := net.Dial("unix", rec.Address)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := conn.Write([]byte(`{"type":"shim_ping","seq":1}` + "\n")); err != nil {
			t.Fatal(err)
		}
		line, err := readShimLineWithDeadline(t, bufio.NewReader(conn), conn, 2*time.Second)
		if err == nil {
			t.Fatalf("connection without shim_hello was not closed; got %q", line)
		}
	})

	t.Run("oversized frame", func(t *testing.T) {
		conn, err := net.Dial("unix", rec.Address)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		payload := append([]byte(strings.Repeat("a", maxShimEventLineBytes+1024)), '\n')
		_, _ = conn.Write(payload)
		line, err := readShimLineWithDeadline(t, bufio.NewReader(conn), conn, 2*time.Second)
		if err == nil && strings.Contains(line, "shim_welcome") {
			t.Fatalf("oversized frame accepted: %q", line)
		}
	})

	t.Run("handshake timeout", func(t *testing.T) {
		conn, err := net.Dial("unix", rec.Address)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		line, err := readShimLineWithDeadline(t, bufio.NewReader(conn), conn, 2*time.Second)
		if err == nil {
			t.Fatalf("idle handshake was not closed; got %q", line)
		}
	})

	time.Sleep(80 * time.Millisecond)
	if got := ep.snapshot(); len(got) != 0 {
		t.Fatalf("rejected handshakes published adapter messages: %+v", got)
	}
}

func TestAttachRejectsZombiePeer(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("attach mode is Unix-only")
	}
	cmd := exec.Command("sh", "-c", "exit 0")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Wait() })
	zombiePID := cmd.Process.Pid
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && adapter.PIDAlive(zombiePID) {
		time.Sleep(10 * time.Millisecond)
	}
	if adapter.PIDAlive(zombiePID) {
		t.Fatal("child did not become a zombie")
	}

	ep := startAttEndpoint(t)
	defer ep.close()
	rec := startTestObserver(t, ep, "agent-zombie", OSIdentityReader{}, func(c *AttachConfig) {
		c.PeerCredentials = func(net.Conn) (adapter.Peer, error) {
			return adapter.Peer{PID: zombiePID, UID: os.Getuid()}, nil
		}
	})
	conn, err := net.Dial("unix", rec.Address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// The zombie is rejected from the peer credentials and T0 check before
	// any shim_hello is read.
	line, err := readShimLineWithDeadline(t, bufio.NewReader(conn), conn, 2*time.Second)
	if err != nil {
		t.Fatalf("reading zombie rejection: %v", err)
	}
	var rej map[string]any
	_ = json.Unmarshal([]byte(line), &rej)
	if rej["type"] != "shim_reject" || rej["reason"] != "identity" {
		t.Fatalf("zombie peer reply = %q", line)
	}
	time.Sleep(80 * time.Millisecond)
	if got := ep.snapshot(); len(got) != 0 {
		t.Fatalf("zombie peer published adapter messages: %+v", got)
	}
}

func TestAttachEventActivityAndPingValidation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix peer credential attach event test runs on Unix")
	}
	ep := startAttEndpoint(t)
	defer ep.close()
	myPID := os.Getpid()
	reader := newFakeReader()
	reader.set(myPID, "tok-test-process", true)
	var clockMu sync.Mutex
	clock := time.Unix(1700000000, 0)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return clock
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		clock = clock.Add(d)
		clockMu.Unlock()
	}
	rec := startTestObserver(t, ep, "agent-events", reader, func(c *AttachConfig) {
		c.Now = nowFn
	})
	conn, err := net.Dial("unix", rec.Address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	writeShimHello(t, conn, "agent-events", myPID, testShimTokenA)
	r := bufio.NewReader(conn)
	if line, err := readShimLineWithDeadline(t, r, conn, 2*time.Second); err != nil || !strings.Contains(line, `"shim_welcome"`) {
		t.Fatalf("welcome = %q err=%v", line, err)
	}
	t0 := "2023-11-14T22:13:20Z"
	t1 := "2023-11-14T22:13:30Z"
	t2 := "2023-11-14T22:13:40Z"

	waitForAtt(t, 3*time.Second, "initial attach heartbeat", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "heartbeat" && m["shim_connected"] == true {
				return true
			}
		}
		return false
	})

	if _, err := conn.Write([]byte(`{"type":"shim_ping","seq":5,"dropped":2}` + "\n")); err != nil {
		t.Fatal(err)
	}
	waitForAtt(t, 3*time.Second, "valid ping heartbeat", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "heartbeat" && m["shim_seq"] == float64(5) && m["dropped_events"] == float64(2) {
				return true
			}
		}
		return false
	})
	heartbeatSeq := func() float64 {
		var max float64
		for _, m := range ep.snapshot() {
			if m["type"] == "heartbeat" {
				if seq, ok := m["seq"].(float64); ok && seq > max {
					max = seq
				}
			}
		}
		return max
	}
	waitHeartbeats := func(extra int, what string) {
		t.Helper()
		target := heartbeatSeq() + float64(extra)
		waitForAtt(t, 3*time.Second, what, func() bool {
			return heartbeatSeq() >= target
		})
	}
	latestHeartbeat := func() map[string]any {
		var latest map[string]any
		var seq float64
		for _, m := range ep.snapshot() {
			if m["type"] == "heartbeat" {
				if s, ok := m["seq"].(float64); ok && s >= seq {
					seq = s
					latest = m
				}
			}
		}
		return latest
	}

	// A malformed event must not refresh shim activity.
	advance(10 * time.Second)
	if _, err := conn.Write([]byte(`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"session_start","session":"not-hex"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	waitHeartbeats(2, "heartbeat after malformed event")
	hb := latestHeartbeat()
	if hb["last_shim_event_at"] != t0 || hb["shim_seq"] != float64(5) {
		t.Fatalf("malformed event refreshed activity: %v", hb)
	}

	// An unknown event must not refresh shim activity either.
	advance(10 * time.Second)
	if _, err := conn.Write([]byte(`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"future_event"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	waitHeartbeats(2, "heartbeat after unknown event")
	if hb := latestHeartbeat(); hb["last_shim_event_at"] != t0 {
		t.Fatalf("unknown event refreshed activity: %v", hb)
	}

	// A ping without seq must be rejected rather than decoded as zero.
	if _, err := conn.Write([]byte(`{"type":"shim_ping"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	waitHeartbeats(2, "heartbeat after missing-seq ping")
	if hb := latestHeartbeat(); hb["shim_seq"] != float64(5) || hb["last_shim_event_at"] != t0 {
		t.Fatalf("missing-seq ping was accepted: %v", hb)
	}

	// A valid event refreshes activity at the current clock.
	if _, err := conn.Write([]byte(`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"session_start","session":"0123456789abcdef"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	waitForAtt(t, 3*time.Second, "valid event heartbeat", func() bool {
		hb := latestHeartbeat()
		return hb != nil && hb["last_shim_event_at"] == t2
	})
	_ = t1
}

func newTestCoreFromState(t *testing.T, reader IdentityReader, now *time.Time, stateDir string, st ObserverStateFile) *attachCore {
	t.Helper()
	cfg := &AttachConfig{
		AgentID:        "agent-one",
		StateDir:       stateDir,
		IdentityReader: reader,
		Now:            func() time.Time { return *now },
	}
	core, err := newAttachCore(cfg, nil, st)
	if err != nil {
		t.Fatal(err)
	}
	return core
}

func TestPersistenceFailureDoesNotPublishGeneration(t *testing.T) {
	now := time.Unix(7000, 0)
	r := newFakeReader()
	r.set(10, "tok-10", true)
	r.set(20, "tok-20", true)
	core, statePath := newTestCore(t, r, &now)
	realPersist := core.persist
	core.persist = func(ObserverStateFile) error { return errors.New("disk full") }

	id10 := AttachIdentity{PID: 10, StartToken: "tok-10", StartedAt: now}
	if out := core.admitShimIdentity(id10, "peer_cred"); out != bindPersistFailed {
		t.Fatalf("bind with failed persist = %v, want bindPersistFailed", out)
	}
	snap := core.snapshot()
	if snap.Bound != nil || snap.Generation != 0 {
		t.Fatalf("failed persist published binding: %+v", snap)
	}
	st, err := readObserverState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Generation != 0 || st.LastIdentity != nil {
		t.Fatalf("state changed despite failed persist: %+v", st)
	}
	if notices := core.takeExitNotices(); len(notices) != 0 {
		t.Fatalf("failed persist queued exit notices: %+v", notices)
	}

	// Now allow binding, then fail exit publication: the exit must be retried
	// and not published until persisted.
	core.persist = realPersist
	if out := core.admitShimIdentity(id10, "peer_cred"); out != bindNew {
		t.Fatalf("bind after persist recovery = %v", out)
	}
	core.persist = func(ObserverStateFile) error { return errors.New("disk full") }
	r.setAlive(10, false)
	if core.pollExit(now.Add(time.Second)) {
		t.Fatal("pollExit published exit despite failed persist")
	}
	snap = core.snapshot()
	if snap.Bound == nil || snap.Bound.Identity.PID != 10 || snap.Generation != 1 {
		t.Fatalf("failed exit persist changed state: %+v", snap)
	}
	if notices := core.takeExitNotices(); len(notices) != 0 {
		t.Fatalf("failed exit persist queued notices: %+v", notices)
	}
	st, err = readObserverState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Generation != 1 || st.LastIdentity == nil || st.LastIdentity.PID != 10 {
		t.Fatalf("persisted state changed after failed exit: %+v", st)
	}
	core.persist = realPersist
	if !core.pollExit(now.Add(2 * time.Second)) {
		t.Fatal("pollExit did not retry after persist recovered")
	}
	snap = core.snapshot()
	if snap.Bound != nil || snap.Generation != 2 {
		t.Fatalf("after recovered exit: %+v", snap)
	}
	if notices := core.takeExitNotices(); len(notices) != 1 || notices[0].Identity.PID != 10 {
		t.Fatalf("recovered exit notices = %+v", notices)
	}

	// Replacement with a failed persist must keep the old binding untouched.
	r.setAlive(20, true)
	if out := core.admitShimIdentity(AttachIdentity{PID: 20, StartToken: "tok-20", StartedAt: now}, "peer_cred"); out != bindNew {
		t.Fatalf("bind 20 = %v", out)
	}
	core.persist = func(ObserverStateFile) error { return errors.New("disk full") }
	r.setAlive(20, false)
	id30 := AttachIdentity{PID: 30, StartToken: "tok-30", StartedAt: now}
	r.set(30, "tok-30", true)
	if out := core.admitShimIdentity(id30, "peer_cred"); out != bindPersistFailed {
		t.Fatalf("replacement with failed persist = %v", out)
	}
	snap = core.snapshot()
	if snap.Bound == nil || snap.Bound.Identity.PID != 20 || snap.Generation != 3 {
		t.Fatalf("failed replacement changed binding: %+v", snap)
	}
	if notices := core.takeExitNotices(); len(notices) != 0 {
		t.Fatalf("failed replacement queued notices: %+v", notices)
	}
}

func TestRestoredLastIdentityContinuityAcrossRestart(t *testing.T) {
	now := time.Unix(8000, 0)
	r := newFakeReader()
	r.set(77, "tok-77", true)
	r.set(88, "tok-88", true)
	core1, statePath := newTestCore(t, r, &now)
	id77 := AttachIdentity{PID: 77, StartToken: "tok-77", StartedAt: now}
	if out := core1.admitShimIdentity(id77, "peer_cred"); out != bindNew {
		t.Fatalf("first bind = %v", out)
	}
	if snap := core1.snapshot(); snap.Generation != 1 {
		t.Fatalf("first generation = %d", snap.Generation)
	}
	st, err := readObserverState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if st.LastIdentity == nil || st.LastIdentity.StartedAt == "" {
		t.Fatalf("first bind did not persist started_at: %+v", st.LastIdentity)
	}
	stateDir := filepath.Dir(filepath.Dir(filepath.Dir(statePath)))

	core2 := newTestCoreFromState(t, r, &now, stateDir, st)
	out := core2.admitShimIdentity(AttachIdentity{PID: 77, StartToken: "tok-77", StartedAt: now.Add(time.Minute)}, "peer_cred")
	if out != bindNew {
		t.Fatalf("restart reattach outcome = %v", out)
	}
	snap := core2.snapshot()
	if snap.Bound == nil || snap.Bound.Identity.PID != 77 || snap.Generation != 1 {
		t.Fatalf("restart continuity changed generation: %+v", snap)
	}
	if !snap.Bound.Identity.StartedAt.Equal(now) {
		t.Fatalf("restart reattach started_at = %v, want persisted %v", snap.Bound.Identity.StartedAt, now)
	}
	st2, err := readObserverState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if st2.Generation != 1 || st2.LastIdentity == nil || st2.LastIdentity.PID != 77 {
		t.Fatalf("persisted state after continuity = %+v", st2)
	}

	// A different surviving identity after restart still increments generation.
	core3 := newTestCoreFromState(t, r, &now, stateDir, st2)
	if out := core3.admitShimIdentity(AttachIdentity{PID: 88, StartToken: "tok-88", StartedAt: now.Add(2 * time.Minute)}, "peer_cred"); out != bindNew {
		t.Fatalf("different identity bind = %v", out)
	}
	if snap := core3.snapshot(); snap.Generation != 2 || snap.Bound == nil || snap.Bound.Identity.PID != 88 {
		t.Fatalf("different identity generation = %+v", snap)
	}
}

func TestRestoredLegacyIdentityKeepsStartedAtUnknown(t *testing.T) {
	now := time.Unix(8100, 0)
	r := newFakeReader()
	r.set(77, "tok-77", true)
	core, statePath := newTestCore(t, r, &now)
	_ = core
	initial, err := readObserverState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	legacy := ObserverStateFile{
		ObserverID:   initial.ObserverID,
		Generation:   1,
		LastIdentity: &PersistedIdentity{PID: 77, StartToken: "tok-77"},
	}
	if err := writeObserverState(statePath, legacy); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Dir(filepath.Dir(filepath.Dir(statePath)))

	// Legacy reattach must not write a new bind time, so a failing persist
	// hook cannot block the bind.
	core2 := newTestCoreFromState(t, r, &now, stateDir, legacy)
	persistCalls := 0
	core2.persist = func(ObserverStateFile) error {
		persistCalls++
		return errors.New("disk full")
	}
	out := core2.admitShimIdentity(AttachIdentity{PID: 77, StartToken: "tok-77", StartedAt: now.Add(time.Minute)}, "peer_cred")
	if out != bindNew {
		t.Fatalf("legacy reattach outcome = %v, want bindNew", out)
	}
	if persistCalls != 0 {
		t.Fatalf("legacy reattach attempted %d backfill write(s), want 0", persistCalls)
	}
	snap := core2.snapshot()
	if snap.Bound == nil || snap.Bound.Identity.PID != 77 || snap.Generation != 1 {
		t.Fatalf("legacy reattach binding = %+v", snap)
	}
	if !snap.Bound.Identity.StartedAt.IsZero() {
		t.Fatalf("legacy reattach started_at = %v, want unknown", snap.Bound.Identity.StartedAt)
	}
	st, err := readObserverState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if st.LastIdentity == nil || st.LastIdentity.PID != 77 || st.LastIdentity.StartedAt != "" {
		t.Fatalf("legacy persisted state after reattach = %+v", st.LastIdentity)
	}

	// Another restart with the same legacy state still binds with unknown
	// started_at rather than inventing a bind time.
	core3 := newTestCoreFromState(t, r, &now, stateDir, st)
	if out := core3.admitShimIdentity(AttachIdentity{PID: 77, StartToken: "tok-77", StartedAt: now.Add(2 * time.Minute)}, "peer_cred"); out != bindNew {
		t.Fatalf("second legacy reattach outcome = %v, want bindNew", out)
	}
	if bound := core3.snapshot().Bound; bound == nil || !bound.Identity.StartedAt.IsZero() {
		t.Fatalf("second legacy reattach binding = %+v", bound)
	}
}

func TestMalformedPersistedStartedAtFailsClosed(t *testing.T) {
	now := time.Unix(8200, 0)
	r := newFakeReader()
	r.set(77, "tok-77", true)
	core, statePath := newTestCore(t, r, &now)
	_ = core
	initial, err := readObserverState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	malformed := ObserverStateFile{
		ObserverID: initial.ObserverID,
		Generation: 1,
		LastIdentity: &PersistedIdentity{
			PID:        77,
			StartToken: "tok-77",
			StartedAt:  "not-a-timestamp",
		},
	}
	if err := writeObserverState(statePath, malformed); err != nil {
		t.Fatal(err)
	}
	if _, err := readObserverState(statePath); err == nil || !strings.Contains(err.Error(), "started_at") {
		t.Fatalf("readObserverState malformed started_at error = %v, want started_at error", err)
	}

	// Even if a malformed state reaches the core directly, admission refuses
	// the bind instead of replacing the recorded value.
	stateDir := filepath.Dir(filepath.Dir(filepath.Dir(statePath)))
	core2 := newTestCoreFromState(t, r, &now, stateDir, malformed)
	persistCalls := 0
	core2.persist = func(ObserverStateFile) error {
		persistCalls++
		return nil
	}
	out := core2.admitShimIdentity(AttachIdentity{PID: 77, StartToken: "tok-77", StartedAt: now.Add(time.Minute)}, "peer_cred")
	if out != bindInvalidState {
		t.Fatalf("malformed persisted state outcome = %v, want bindInvalidState", out)
	}
	if persistCalls != 0 {
		t.Fatalf("malformed persisted state triggered %d persist call(s), want 0", persistCalls)
	}
	snap := core2.snapshot()
	if snap.Bound != nil || snap.Generation != 1 {
		t.Fatalf("malformed persisted state changed binding: %+v", snap)
	}
	st, err := readObserverState(statePath)
	if err == nil {
		t.Fatalf("malformed persisted state was rewritten: %+v", st)
	}
}

func TestCountersResetOnIdentityReplacementAndEventFencing(t *testing.T) {
	now := time.Unix(9000, 0)
	r := newFakeReader()
	r.set(10, "tok-10", true)
	r.set(20, "tok-20", true)
	r.set(30, "tok-30", true)
	core, _ := newTestCore(t, r, &now)
	id10 := AttachIdentity{PID: 10, StartToken: "tok-10", StartedAt: now}
	if out, _, _ := core.admitShimConnection(id10, "peer_cred", 1, "sess-1", now, nil, nil); out != bindNew {
		t.Fatalf("bind 10 = %v", out)
	}
	core.noteShimPing(1, 7, 5, now.Add(time.Second))
	snap := core.snapshot()
	if !snap.HasShimSeq || snap.ShimSeq != 7 || snap.DroppedEvents != 5 {
		t.Fatalf("ping not recorded: %+v", snap)
	}
	called := false
	if !core.commitShimEvent(1, now, true, func() { called = true }) || !called {
		t.Fatal("active connection event was not committed")
	}

	r.setAlive(10, false)
	exited, activeID := core.pollExitAndReset(now.Add(2*time.Second), nil)
	if !exited || activeID != 1 {
		t.Fatalf("pollExitAndReset = (%v, %d)", exited, activeID)
	}
	snap = core.snapshot()
	if snap.HasShimSeq || snap.ShimSeq != 0 || snap.DroppedEvents != 0 {
		t.Fatalf("counters survived identity exit: %+v", snap)
	}

	id20 := AttachIdentity{PID: 20, StartToken: "tok-20", StartedAt: now}
	if out, _, _ := core.admitShimConnection(id20, "peer_cred", 2, "sess-2", now, nil, nil); out != bindNew {
		t.Fatalf("bind 20 = %v", out)
	}
	core.noteShimPing(2, 4, 3, now.Add(3*time.Second))
	if snap := core.snapshot(); !snap.HasShimSeq || snap.ShimSeq != 4 || snap.DroppedEvents != 3 {
		t.Fatalf("ping on 20 not recorded: %+v", snap)
	}

	r.setAlive(20, false)
	id30 := AttachIdentity{PID: 30, StartToken: "tok-30", StartedAt: now}
	if out, oldID, hadOld := core.admitShimConnection(id30, "peer_cred", 3, "sess-3", now, nil, nil); out != bindReplaced || !hadOld || oldID != 2 {
		t.Fatalf("replace 20 with 30 = (%v, old=%d had=%v)", out, oldID, hadOld)
	}
	snap = core.snapshot()
	if snap.HasShimSeq || snap.ShimSeq != 0 || snap.DroppedEvents != 0 {
		t.Fatalf("counters survived identity replacement: %+v", snap)
	}
	called = false
	if core.commitShimEvent(2, now, true, func() { called = true }) {
		t.Fatal("old connection committed an event into replacement harness")
	}
	if called {
		t.Fatal("old connection callback ran after replacement")
	}
	core.noteShimPing(2, 99, 8, now.Add(4*time.Second))
	if snap := core.snapshot(); snap.HasShimSeq {
		t.Fatalf("old connection ping reached replacement harness: %+v", snap)
	}
	if !core.commitShimEvent(3, now, true, func() { called = true }) || !called {
		t.Fatal("new connection event was not committed")
	}
}

func TestShimTokenFormatEnforced(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"short":   "abc",
		"long":    strings.Repeat("a", 65),
		"non-hex": strings.Repeat("g", 64),
	}
	for name, token := range cases {
		path := filepath.Join(dir, name)
		if err := writeFileAtomic(path, []byte(token+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readShimTokenFile(path); err == nil {
			t.Fatalf("readShimTokenFile accepted %s token", name)
		}
	}
	good := filepath.Join(dir, "good")
	if err := writeFileAtomic(good, []byte(testShimTokenA+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tok, err := readShimTokenFile(good)
	if err != nil || tok != testShimTokenA {
		t.Fatalf("readShimTokenFile good = (%q, %v)", tok, err)
	}
	h := shimHello{Type: "shim_hello", V: 1, AgentID: "a", PID: 1, ShimToken: "abc"}
	if reason := validateShimHello(h, "a", 1, testShimTokenA); reason != shimRejectToken {
		t.Fatalf("short hello token reason = %q", reason)
	}
}

func startTestAttachSender(t *testing.T, epPath string, core *attachCore, start time.Time) (*Sidecar, func()) {
	t.Helper()
	return startTestAttachSenderWithHook(t, epPath, core, start, nil)
}

func startTestAttachSenderWithHook(t *testing.T, epPath string, core *attachCore, start time.Time, hook func()) (*Sidecar, func()) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := Config{
		AgentID:             "agent-one",
		SocketPath:          epPath,
		AdapterVersion:      AdapterVersion,
		Hostname:            "test-host",
		HeartbeatInterval:   30 * time.Millisecond,
		IdleAfter:           100 * time.Millisecond,
		ShimIdleAfter:       100 * time.Millisecond,
		ProgressMinInterval: 20 * time.Millisecond,
		ReconnectBase:       20 * time.Millisecond,
		ReconnectMax:        100 * time.Millisecond,
		DialTimeout:         300 * time.Millisecond,
		Logger:              logger,
	}
	s := &Sidecar{
		cfg:              cfg,
		log:              logger,
		activity:         newActivityTracker(start),
		wakeCh:           make(chan struct{}, 1),
		senderStop:       make(chan struct{}),
		sessions:         make(map[string]*sessionState),
		rejLog:           make(map[string]time.Time),
		attach:           core,
		attachAfterDrain: hook,
	}
	s.adapterSocket = epPath
	core.notify = s.notify
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.attachEndpointLoop()
	}()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			close(s.senderStop)
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Errorf("attach endpoint loop did not stop")
			}
		})
	}
	t.Cleanup(stop)
	return s, stop
}

func TestAttachSourceUpgradeSenderDoesNotRehello(t *testing.T) {
	ep := startAttEndpoint(t)
	defer ep.close()
	now := time.Unix(10000, 0)
	r := newFakeReader()
	r.set(30, "tok-30", true)
	core, _ := newTestCore(t, r, &now)
	id := AttachIdentity{PID: 30, StartToken: "tok-30", StartedAt: now}
	if out := core.bindSupervisor(id); out != bindNew {
		t.Fatalf("supervisor bind = %v", out)
	}
	_, stop := startTestAttachSender(t, ep.path, core, now)
	defer stop()

	waitForAtt(t, 3*time.Second, "supervisor hello", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "hello" && m["agent_pid"] == float64(30) && m["identity_source"] == "supervisor" {
				return true
			}
		}
		return false
	})
	if out := core.admitShimIdentity(id, "peer_cred"); out != bindUpgrade {
		t.Fatalf("source upgrade = %v", out)
	}
	core.notifyChange()
	waitForAtt(t, 3*time.Second, "peer_cred runtime update", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "runtime" && m["identity_source"] == "peer_cred" {
				return true
			}
		}
		return false
	})
	time.Sleep(120 * time.Millisecond)
	hellos := 0
	for _, m := range ep.snapshot() {
		if m["type"] == "hello" {
			hellos++
		}
	}
	if hellos != 1 {
		t.Fatalf("source upgrade re-sent %d endpoint hellos, want 1", hellos)
	}
}

func TestAttachSenderReportsLivenessOnlyShimMissingTransitions(t *testing.T) {
	ep := startAttEndpoint(t)
	defer ep.close()
	now := time.Unix(11500, 0)
	r := newFakeReader()
	r.set(45, "tok-45", true)
	core, _ := newTestCore(t, r, &now)
	id := AttachIdentity{PID: 45, StartToken: "tok-45", StartedAt: now}
	if out, _, _ := core.admitShimConnection(id, "peer_cred", 1, "sess-1", now, nil, nil); out != bindNew {
		t.Fatalf("bind = %v", out)
	}
	_, stop := startTestAttachSender(t, ep.path, core, now)
	defer stop()

	hasRuntime := func(wantObs string, wantMissing bool) bool {
		for _, m := range ep.snapshot() {
			if m["type"] != "runtime" {
				continue
			}
			if m["observation"] == wantObs && m["shim_missing"] == wantMissing {
				return true
			}
		}
		return false
	}
	waitForAtt(t, 3*time.Second, "full runtime with shim_missing false", func() bool {
		return hasRuntime("full", false)
	})

	// Shim disconnect while the bound harness stays live.
	if !core.disconnectShim(1, id, nil) {
		t.Fatal("active shim disconnect not detected")
	}
	core.notifyChange()
	waitForAtt(t, 3*time.Second, "liveness_only runtime with shim_missing true", func() bool {
		return hasRuntime("liveness_only", true)
	})

	// Same-H shim reconnect returns to full without a new adapter hello.
	if out, _, _ := core.admitShimConnection(id, "peer_cred", 2, "sess-2", now, nil, nil); out != bindReconnect {
		t.Fatalf("same-H reconnect = %v", out)
	}
	core.notifyChange()
	waitForAtt(t, 3*time.Second, "reconnected full runtime with shim_missing false", func() bool {
		count := 0
		for _, m := range ep.snapshot() {
			if m["type"] == "runtime" && m["observation"] == "full" && m["shim_missing"] == false {
				count++
			}
		}
		return count >= 2
	})
	time.Sleep(120 * time.Millisecond)
	hellos := 0
	for _, m := range ep.snapshot() {
		if m["type"] == "hello" {
			hellos++
		}
	}
	if hellos != 1 {
		t.Fatalf("same-H shim reconnect sent %d adapter hellos, want 1", hellos)
	}
}

func TestAttachSenderInitialSupervisorBoundReportsMissingShim(t *testing.T) {
	ep := startAttEndpoint(t)
	defer ep.close()
	now := time.Unix(11600, 0)
	r := newFakeReader()
	r.set(46, "tok-46", true)
	core, _ := newTestCore(t, r, &now)
	id := AttachIdentity{PID: 46, StartToken: "tok-46", StartedAt: now}
	if out := core.bindSupervisor(id); out != bindNew {
		t.Fatalf("supervisor bind = %v", out)
	}
	_, stop := startTestAttachSender(t, ep.path, core, now)
	defer stop()

	// A bound harness discovered before its first shim connection reports
	// liveness_only with shim_missing:true immediately.
	waitForAtt(t, 3*time.Second, "initial liveness_only shim_missing runtime", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "runtime" && m["observation"] == "liveness_only" && m["shim_missing"] == true {
				return true
			}
		}
		return false
	})
	for _, m := range ep.snapshot() {
		if m["type"] == "runtime" && m["observation"] == "full" {
			t.Fatalf("supervisor-only binding reported full runtime: %v", m)
		}
	}

	// The first shim connection clears the flag and moves to full.
	if out, _, _ := core.admitShimConnection(id, "peer_cred", 1, "sess-1", now, nil, nil); out != bindUpgrade {
		t.Fatalf("first shim connection for supervisor-bound identity = %v", out)
	}
	core.notifyChange()
	waitForAtt(t, 3*time.Second, "full runtime after first shim connection", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "runtime" && m["observation"] == "full" && m["shim_missing"] == false {
				return true
			}
		}
		return false
	})
}

func TestAttachSenderAdvertisesProgressAfterSameHShimReconnect(t *testing.T) {
	ep := startAttEndpoint(t)
	defer ep.close()
	now := time.Unix(11000, 0)
	r := newFakeReader()
	r.set(40, "tok-40", true)
	core, _ := newTestCore(t, r, &now)
	id := AttachIdentity{PID: 40, StartToken: "tok-40", StartedAt: now}
	if out := core.admitShimIdentity(id, "peer_cred"); out != bindNew {
		t.Fatalf("bind = %v", out)
	}
	_, stop := startTestAttachSender(t, ep.path, core, now)
	defer stop()

	waitForAtt(t, 3*time.Second, "initial non-progress hello", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "hello" {
				return true
			}
		}
		return false
	})
	var firstHello map[string]any
	for _, m := range ep.snapshot() {
		if m["type"] == "hello" {
			firstHello = m
			break
		}
	}
	if sig := stringList(firstHello["signals"]); strings.Contains(strings.Join(sig, ","), "progress") {
		t.Fatalf("hello while shim disconnected advertised progress: %v", sig)
	}
	// Same-H shim reconnect: no new binding identity, but the endpoint session
	// negotiated without progress must be refreshed with a full hello.
	if out, _, _ := core.admitShimConnection(id, "peer_cred", 1, "sess-1", now, nil, nil); out != bindReconnect {
		t.Fatalf("same-H shim reconnect = %v", out)
	}
	core.notifyChange()
	waitForAtt(t, 3*time.Second, "reconnected hello with progress", func() bool {
		hellos := 0
		for _, m := range ep.snapshot() {
			if m["type"] == "hello" {
				hellos++
				if hellos >= 2 && strings.Contains(strings.Join(stringList(m["signals"]), ","), "progress") {
					return true
				}
			}
		}
		return false
	})
	hellos := 0
	for _, m := range ep.snapshot() {
		if m["type"] == "hello" {
			hellos++
			if m["generation"] != float64(1) {
				t.Fatalf("same-H reconnect hello generation = %v, want 1", m["generation"])
			}
		}
	}
	if hellos < 2 {
		t.Fatalf("hellos = %d, want refreshed hello with progress", hellos)
	}
}

func TestAttachSenderPinnedIdentityFencing(t *testing.T) {
	now := time.Unix(12000, 0)
	r := newFakeReader()
	r.set(50, "tok-50", true)
	r.set(60, "tok-60", true)
	core, _ := newTestCore(t, r, &now)
	id60 := AttachIdentity{PID: 60, StartToken: "tok-60", StartedAt: now}
	if out := core.admitShimIdentity(id60, "peer_cred"); out != bindNew {
		t.Fatalf("bind 60 = %v", out)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := &Sidecar{
		cfg: Config{
			AgentID:             "agent-one",
			AdapterVersion:      AdapterVersion,
			Hostname:            "test-host",
			HeartbeatInterval:   time.Second,
			ProgressMinInterval: time.Second,
			IdleAfter:           100 * time.Millisecond,
			ShimIdleAfter:       100 * time.Millisecond,
			Logger:              logger,
		},
		log:        logger,
		activity:   newActivityTracker(now),
		wakeCh:     make(chan struct{}, 1),
		senderStop: make(chan struct{}),
		sessions:   make(map[string]*sessionState),
		rejLog:     make(map[string]time.Time),
		attach:     core,
	}

	// A pending old-H exit notice must not close a new-H pinned session.
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	ss := newSender(s)
	ss.conn = &endpointConn{
		conn:    client,
		reader:  bufio.NewReader(client),
		writer:  bufio.NewWriter(client),
		timeout: 100 * time.Millisecond,
	}
	id50 := AttachIdentity{PID: 50, StartToken: "tok-50", StartedAt: now}
	ss.attachPinned = id60
	ss.hasAttachPinned = true
	ss.finishAttachExit(now, attachExitNotice{Identity: id50, At: now, Via: "poll"})
	if ss.conn == nil || !ss.hasAttachPinned || !ss.attachPinned.sameProcess(id60) {
		t.Fatal("old-H exit notice closed new-H pinned session")
	}

	// A pinned old-H session must not publish new-H runtime or progress.
	ss.attachPinned = id50
	ss.hasAttachPinned = true
	if acted, err := ss.maybeSendAttachRuntime(now); !errors.Is(err, errAttachSessionStale) || acted {
		t.Fatalf("stale pinned runtime = (%v, %v), want errAttachSessionStale", acted, err)
	}
	ss.forceProgress = true
	if acted, err := ss.maybeSendAttachProgress(now); !errors.Is(err, errAttachSessionStale) || acted {
		t.Fatalf("stale pinned progress = (%v, %v), want errAttachSessionStale", acted, err)
	}

	// A matching notice sends exit_observed and closes the session.
	ss.attachPinned = id60
	ss.hasAttachPinned = true
	ss.runtimeBaseSent = true
	done := make(chan struct{})
	go func() {
		defer close(done)
		r := bufio.NewReader(peer)
		line, err := readEndpointLine(r, 128*1024)
		if err != nil {
			return
		}
		var msg map[string]any
		_ = json.Unmarshal(line, &msg)
		if _, ok := msg["exit_observed"]; ok {
			_, _ = peer.Write([]byte(`{"ok":true}` + "\n"))
		}
	}()
	ss.finishAttachExit(now, attachExitNotice{Identity: id60, At: now, Via: "poll"})
	<-done
	if ss.conn != nil || ss.hasAttachPinned {
		t.Fatal("matching exit notice did not close pinned session")
	}
}

func TestAttachExitQueuedAfterDrainIsDeliveredBeforeClose(t *testing.T) {
	ep := startAttEndpoint(t)
	defer ep.close()
	now := time.Unix(13000, 0)
	r := newFakeReader()
	r.set(70, "tok-70", true)
	core, _ := newTestCore(t, r, &now)
	id70 := AttachIdentity{PID: 70, StartToken: "tok-70", StartedAt: now}
	if out := core.admitShimIdentity(id70, "peer_cred"); out != bindNew {
		t.Fatalf("bind 70 = %v", out)
	}

	var armed atomic.Bool
	var polledOnce atomic.Bool
	s, stop := startTestAttachSenderWithHook(t, ep.path, core, now, func() {
		if !armed.Load() || !polledOnce.CompareAndSwap(false, true) {
			return
		}
		// Simulate the poller queueing an exit immediately after the loop
		// drained exit notices, before the binding check.
		r.setAlive(70, false)
		core.pollExit(now.Add(time.Second))
	})
	defer stop()

	waitForAtt(t, 3*time.Second, "initial attach hello", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "hello" {
				return true
			}
		}
		return false
	})
	armed.Store(true)
	s.notify()

	waitForAtt(t, 3*time.Second, "exit_observed runtime after post-drain poll exit", func() bool {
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
	if !polledOnce.Load() {
		t.Fatal("test hook did not simulate post-drain poll exit")
	}
}

func TestOldShimDisconnectCannotClearCurrentConnection(t *testing.T) {
	now := time.Unix(14000, 0)
	r := newFakeReader()
	r.set(10, "tok-10", true)
	r.set(20, "tok-20", true)
	core, _ := newTestCore(t, r, &now)
	id10 := AttachIdentity{PID: 10, StartToken: "tok-10", StartedAt: now}
	if out, _, _ := core.admitShimConnection(id10, "peer_cred", 1, "sess-1", now, nil, nil); out != bindNew {
		t.Fatalf("bind conn 1 = %v", out)
	}
	if out, oldID, hadOld := core.admitShimConnection(id10, "peer_cred", 2, "sess-2", now, nil, nil); out != bindReconnect || !hadOld || oldID != 1 {
		t.Fatalf("same-H reconnect = (%v, old=%d had=%v)", out, oldID, hadOld)
	}

	called := false
	if core.disconnectShim(1, id10, func() { called = true }) {
		t.Fatal("old conn 1 disconnect cleared newly installed conn 2")
	}
	if called {
		t.Fatal("old conn 1 disconnect ran sidecar bookkeeping")
	}
	snap := core.snapshot()
	if !snap.ShimConnected || snap.ShimSession != "sess-2" {
		t.Fatalf("new shim state was cleared by old disconnect: %+v", snap)
	}

	// A disconnect presenting the wrong identity must not clear the current
	// connection for the bound identity either.
	if core.disconnectShim(2, AttachIdentity{PID: 10, StartToken: "tok-wrong", StartedAt: now}, func() { called = true }) {
		t.Fatal("mismatched identity disconnect cleared current connection")
	}
	if called {
		t.Fatal("mismatched identity disconnect ran sidecar bookkeeping")
	}

	if !core.disconnectShim(2, id10, func() { called = true }) {
		t.Fatal("current connection disconnect was rejected")
	}
	if !called {
		t.Fatal("current connection disconnect did not run sidecar bookkeeping")
	}
	if snap := core.snapshot(); snap.ShimConnected || snap.ShimSession != "" {
		t.Fatalf("current disconnect did not clear shim state: %+v", snap)
	}

	// A poll exit clears the bound identity and runs disconnect bookkeeping
	// inside the same critical section only for that identity's current shim.
	r.setAlive(10, false)
	id20 := AttachIdentity{PID: 20, StartToken: "tok-20", StartedAt: now}
	if out, _, _ := core.admitShimConnection(id20, "peer_cred", 3, "sess-3", now, nil, nil); out != bindReplaced {
		t.Fatalf("replace with 20 = %v", out)
	}
	r.setAlive(20, false)
	called = false
	exited, activeID := core.pollExitAndReset(now.Add(2*time.Second), nil, func() { called = true })
	if !exited || activeID != 3 || !called {
		t.Fatalf("poll exit = (exited=%v active=%d called=%v)", exited, activeID, called)
	}
}
