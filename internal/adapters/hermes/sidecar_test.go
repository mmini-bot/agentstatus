package hermes

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/adapters/hermes/hermessim"
)

type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

type fakeRecord struct {
	connID int
	at     time.Time
	raw    string
	msg    map[string]any
}

type fakeEndpoint struct {
	path string
	dir  string
	ln   net.Listener

	mu       sync.Mutex
	records  []fakeRecord
	conns    []net.Conn
	connSeq  int
	closed   bool
	reject   func(connID int, msg map[string]any) (bool, []string, string)
	dropOnce int // close this connection after N messages

	wg sync.WaitGroup
}

func newFakeEndpoint(t *testing.T, reject func(int, map[string]any) (bool, []string, string)) *fakeEndpoint {
	t.Helper()
	base := ""
	if runtime.GOOS == "darwin" {
		base = "/tmp"
	}
	dir, err := os.MkdirTemp(base, "as-fep-")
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
	f := &fakeEndpoint{path: path, dir: dir, ln: ln, reject: reject}
	f.wg.Add(1)
	go f.acceptLoop()
	return f
}

func (f *fakeEndpoint) acceptLoop() {
	defer f.wg.Done()
	for {
		conn, err := f.ln.Accept()
		if err != nil {
			return
		}
		f.mu.Lock()
		if f.closed {
			f.mu.Unlock()
			_ = conn.Close()
			return
		}
		f.connSeq++
		id := f.connSeq
		f.conns = append(f.conns, conn)
		f.mu.Unlock()
		f.wg.Add(1)
		go f.handle(conn, id)
	}
}

func (f *fakeEndpoint) handle(conn net.Conn, id int) {
	defer f.wg.Done()
	defer conn.Close()
	reader := bufio.NewReaderSize(conn, 4096)
	count := 0
	for {
		line, err := readEndpointLine(reader, 128*1024)
		if err != nil {
			return
		}
		if len(line) == 0 {
			continue
		}
		var msg map[string]any
		if err := json.Unmarshal(line, &msg); err != nil {
			msg = map[string]any{}
		}
		f.mu.Lock()
		f.records = append(f.records, fakeRecord{connID: id, at: time.Now(), raw: string(line), msg: msg})
		f.mu.Unlock()
		count++
		ok := true
		var rejected []string
		reason := ""
		if f.reject != nil {
			if rok, paths, why := f.reject(id, msg); !rok {
				ok, rejected, reason = false, paths, why
			}
		}
		var data []byte
		if ok {
			data = []byte(`{"ok":true}` + "\n")
		} else {
			data, _ = json.Marshal(map[string]any{"ok": false, "rejected": rejected, "reason": reason})
			data = append(data, '\n')
		}
		if _, err := conn.Write(data); err != nil {
			return
		}
		if f.dropOnce == id && count >= 1 {
			return
		}
	}
}

func (f *fakeEndpoint) snapshot() []fakeRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]fakeRecord, len(f.records))
	copy(out, f.records)
	return out
}

func (f *fakeEndpoint) Close() {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}
	f.closed = true
	conns := append([]net.Conn(nil), f.conns...)
	f.mu.Unlock()
	_ = f.ln.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	f.wg.Wait()
	_ = os.RemoveAll(f.dir)
}

func testSidecarConfig(sock string) Config {
	return Config{
		AgentID:              "agent-hermes-test",
		SocketPath:           sock,
		Command:              []string{os.Args[0], "-test.run=^TestHermesSimHelper$"},
		Stdout:               io.Discard,
		Stderr:               io.Discard,
		Logger:               slog.New(slog.NewTextHandler(io.Discard, nil)),
		ShimWait:             120 * time.Millisecond,
		HeartbeatInterval:    50 * time.Millisecond,
		IdleAfter:            100 * time.Millisecond,
		ProcessCheckInterval: 20 * time.Millisecond,
		KillAfter:            500 * time.Millisecond,
		PipeDrainTimeout:     100 * time.Millisecond,
		ShimIdleAfter:        200 * time.Millisecond,
		ProgressMinInterval:  100 * time.Millisecond,
		ReconnectBase:        100 * time.Millisecond,
		ReconnectMax:         400 * time.Millisecond,
		DialTimeout:          500 * time.Millisecond,
	}
}

func msgType(msg map[string]any) string {
	s, _ := msg["type"].(string)
	return s
}

func stringList(v any) []string {
	arr, _ := v.([]any)
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func TestSidecarCanaryLeakAndProtocolMessages(t *testing.T) {
	ep := newFakeEndpoint(t, nil)
	defer ep.Close()
	setSimSpec(t, hermessim.HelperSpec{
		Connect:     true,
		Fixture:     fixturePath(t, "leaky_canary.jsonl"),
		LineDelayMS: 40,
		HoldMS:      350,
	})
	var logBuf safeBuffer
	var cfg = testSidecarConfig(ep.path)
	cfg.Logger = slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 0 || res.Signaled {
		t.Fatalf("result = %+v", res)
	}
	records := ep.snapshot()
	if len(records) == 0 {
		t.Fatal("no adapter messages received")
	}
	if msgType(records[0].msg) != "hello" {
		t.Fatalf("first message = %q, want hello", msgType(records[0].msg))
	}
	if records[0].msg["adapter"] != AdapterName {
		t.Fatalf("hello adapter = %v, want %s", records[0].msg["adapter"], AdapterName)
	}
	gotSig := stringList(records[0].msg["signals"])
	wantSig := []string{"heartbeat", "process", "progress", "runtime"}
	if strings.Join(gotSig, ",") != strings.Join(wantSig, ",") {
		t.Fatalf("hello signals = %v, want %v", gotSig, wantSig)
	}
	var sawRuntime, sawHeartbeat, sawProgress, sawModel, sawVersion bool
	for _, rec := range records {
		typ := msgType(rec.msg)
		switch typ {
		case "summary", "work_items", "operator":
			t.Errorf("unexpected message type %q", typ)
		case "runtime":
			sawRuntime = true
			if rec.msg["harness_version"] == "1.0.6" && rec.msg["harness"] == AdapterName {
				sawVersion = true
			}
			if rec.msg["model"] == "safe-model" {
				sawModel = true
			}
		case "heartbeat":
			sawHeartbeat = true
		case "progress":
			sawProgress = true
		}
	}
	if !sawRuntime || !sawHeartbeat || !sawProgress || !sawModel || !sawVersion {
		t.Errorf("missing messages: runtime=%v heartbeat=%v progress=%v model=%v version=%v",
			sawRuntime, sawHeartbeat, sawProgress, sawModel, sawVersion)
	}
	canaries := []string{
		"CANARY_SESSION_ALPHA_7f3c",
		"CANARY_PROMPT_BETA_91d2",
		"CANARY_ARGS_GAMMA_44e8",
		"CANARY_RESULT_DELTA_2a6b",
		"CANARY_PATH_EPSILON_8c1d",
		"CANARY_MESSAGE_ZETA_5f0a",
		"CANARY_CONTENT_ETA_3b7e",
		"CANARY_TEXT_THETA_6d9c",
	}
	for _, rec := range records {
		for _, canary := range canaries {
			if strings.Contains(rec.raw, canary) {
				t.Errorf("canary %q leaked into endpoint message: %s", canary, rec.raw)
			}
		}
	}
	logs := logBuf.String()
	for _, canary := range canaries {
		if strings.Contains(logs, canary) {
			t.Errorf("canary %q leaked into logs: %s", canary, logs)
		}
	}
}

func TestSidecarFallbackHelloSignalsWithoutShim(t *testing.T) {
	ep := newFakeEndpoint(t, nil)
	defer ep.Close()
	setSimSpec(t, hermessim.HelperSpec{Connect: false, HoldMS: 250})
	cfg := testSidecarConfig(ep.path)
	cfg.ShimWait = 50 * time.Millisecond
	cfg.Operator = "on-call-alice"
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("result = %+v", res)
	}
	records := ep.snapshot()
	if len(records) == 0 || msgType(records[0].msg) != "hello" {
		t.Fatalf("records = %+v", records)
	}
	gotSig := stringList(records[0].msg["signals"])
	want := []string{"heartbeat", "process", "runtime"}
	if strings.Join(gotSig, ",") != strings.Join(want, ",") {
		t.Fatalf("fallback hello signals = %v, want %v", gotSig, want)
	}
	for _, rec := range records {
		switch msgType(rec.msg) {
		case "operator", "progress":
			t.Errorf("fallback mode sent %s: %s", msgType(rec.msg), rec.raw)
		}
	}
}

func TestSidecarOperatorStaticOnceWithShim(t *testing.T) {
	ep := newFakeEndpoint(t, nil)
	defer ep.Close()
	setSimSpec(t, hermessim.HelperSpec{Connect: true, HoldMS: 300})
	cfg := testSidecarConfig(ep.path)
	cfg.Operator = "on-call-alice"
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("result = %+v", res)
	}
	records := ep.snapshot()
	if len(records) == 0 || msgType(records[0].msg) != "hello" {
		t.Fatal("missing hello")
	}
	gotSig := stringList(records[0].msg["signals"])
	want := []string{"heartbeat", "process", "progress", "runtime", "operator"}
	if strings.Join(gotSig, ",") != strings.Join(want, ",") {
		t.Fatalf("full hello signals = %v, want %v", gotSig, want)
	}
	operatorCount := 0
	for _, rec := range records {
		switch msgType(rec.msg) {
		case "operator":
			operatorCount++
			if rec.msg["operator"] != "on-call-alice" {
				t.Errorf("operator message = %v", rec.msg)
			}
		case "summary", "work_items":
			t.Errorf("unexpected message %s", msgType(rec.msg))
		}
	}
	if operatorCount != 1 {
		t.Fatalf("operator messages = %d, want 1", operatorCount)
	}
}

func TestSidecarProgressPhaseRejectionFallsBackToTool(t *testing.T) {
	ep := newFakeEndpoint(t, func(connID int, msg map[string]any) (bool, []string, string) {
		if msgType(msg) == "progress" {
			if phase, _ := msg["phase"].(string); strings.HasPrefix(phase, "tool:canarysecret") {
				return false, []string{"progress.phase"}, "redaction"
			}
		}
		return true, nil, ""
	})
	defer ep.Close()
	fixture := filepath.Join(t.TempDir(), "reject.jsonl")
	lines := []string{
		`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"shim_hello","harness_version":"1.0.6","shim_version":"0.1.0","mode":"cli"}`,
		`{"v":1,"ts":"2026-12-27T09:00:01Z","ev":"session_start","session":"a1b2c3d4e5f60718"}`,
		`{"v":1,"ts":"2026-12-27T09:00:01Z","ev":"turn_start","session":"a1b2c3d4e5f60718"}`,
		`{"v":1,"ts":"2026-12-27T09:00:01Z","ev":"llm_start","session":"a1b2c3d4e5f60718","model":"example-model"}`,
		`{"v":1,"ts":"2026-12-27T09:00:02Z","ev":"llm_end","session":"a1b2c3d4e5f60718","model":"example-model"}`,
		`{"v":1,"ts":"2026-12-27T09:00:02Z","ev":"tool_start","session":"a1b2c3d4e5f60718","tool":"canarysecretzeta"}`,
	}
	if err := os.WriteFile(fixture, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setSimSpec(t, hermessim.HelperSpec{Connect: true, Fixture: fixture, HoldMS: 700})
	var logBuf safeBuffer
	cfg := testSidecarConfig(ep.path)
	cfg.ProgressMinInterval = 150 * time.Millisecond
	cfg.Logger = slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("result = %+v", res)
	}
	records := ep.snapshot()
	var rejected *fakeRecord
	var fallback *fakeRecord
	rejectedCount := 0
	for i := range records {
		rec := &records[i]
		if msgType(rec.msg) != "progress" {
			continue
		}
		phase, _ := rec.msg["phase"].(string)
		if phase == "tool:canarysecretzeta" {
			rejectedCount++
			if rejected == nil {
				rejected = rec
			}
		}
		if phase == "tool" && fallback == nil {
			fallback = rec
		}
	}
	if rejected == nil {
		t.Fatal("rejected progress phase was never sent")
	}
	if rejectedCount != 1 {
		t.Fatalf("rejected phase sent %d times, want 1", rejectedCount)
	}
	if fallback == nil {
		t.Fatal("fallback phase tool was never sent")
	}
	if fallback.at.Sub(rejected.at) < 100*time.Millisecond {
		t.Fatalf("fallback sent too soon after rejected phase: %s", fallback.at.Sub(rejected.at))
	}
	logs := logBuf.String()
	if !strings.Contains(logs, "progress.phase") || !strings.Contains(logs, "redaction") {
		t.Fatalf("rejection was not logged with path and reason: %s", logs)
	}
	if strings.Contains(logs, "canarysecretzeta") {
		t.Fatalf("rejected phase content leaked into logs: %s", logs)
	}
}

func TestRecordRejectionDedupesAndLogsSchemaAtError(t *testing.T) {
	var buf safeBuffer
	cfg := Config{Command: []string{"true"}, SocketPath: "/tmp/x"}
	cfg.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	s := &Sidecar{
		cfg:    cfg,
		log:    cfg.Logger,
		rejLog: make(map[string]time.Time),
	}
	now := time.Unix(1000, 0)
	reply := &adapter.Reply{Rejected: []string{"progress.phase"}, Reason: "redaction"}
	s.recordRejection("progress", reply, now)
	s.recordRejection("progress", reply, now.Add(30*time.Second))
	if got := strings.Count(buf.String(), "progress.phase"); got != 1 {
		t.Fatalf("rejection logged %d times within one minute, want 1: %s", got, buf.String())
	}
	if strings.Contains(buf.String(), "level=ERROR") {
		t.Fatalf("redaction logged at error level: %s", buf.String())
	}
	s.recordRejection("progress", reply, now.Add(61*time.Second))
	if got := strings.Count(buf.String(), "progress.phase"); got != 2 {
		t.Fatalf("rejection not logged again after a minute: %s", buf.String())
	}
	schemaReply := &adapter.Reply{Rejected: []string{"progress"}, Reason: "undeclared signal"}
	s.recordRejection("progress", schemaReply, now)
	if !strings.Contains(buf.String(), "level=ERROR") {
		t.Fatalf("schema rejection not logged at error level: %s", buf.String())
	}
	if strings.Contains(buf.String(), "CANARY") {
		t.Fatalf("unexpected content in logs")
	}
}

func TestSenderReconnectBackoffDoublesTo30s(t *testing.T) {
	cfg := Config{Command: []string{"true"}, SocketPath: "/tmp/x", ReconnectBase: time.Second, ReconnectMax: 30 * time.Second}
	if err := normalizeConfig(&cfg); err != nil {
		t.Fatal(err)
	}
	s := newTestSidecar()
	s.cfg.ReconnectBase = time.Second
	s.cfg.ReconnectMax = 30 * time.Second
	ss := newSender(s)
	now := time.Unix(100, 0)
	wantDelays := []time.Duration{
		1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second,
		16 * time.Second, 30 * time.Second, 30 * time.Second,
	}
	for i, want := range wantDelays {
		ss.scheduleRetry(now)
		got := ss.nextAttempt.Sub(now)
		if got != want {
			t.Fatalf("retry %d delay = %s, want %s", i, got, want)
		}
		now = ss.nextAttempt
	}
}

func TestHeartbeatCadenceUnderSustainedModelChanges(t *testing.T) {
	ep := newFakeEndpoint(t, nil)
	defer ep.Close()
	fixture := filepath.Join(t.TempDir(), "model_churn.jsonl")
	lines := []string{
		`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"shim_hello","harness_version":"1.0.6","shim_version":"0.1.0","mode":"cli"}`,
		`{"v":1,"ts":"2026-12-27T09:00:01Z","ev":"session_start","session":"a1b2c3d4e5f60718"}`,
		`{"v":1,"ts":"2026-12-27T09:00:01Z","ev":"turn_start","session":"a1b2c3d4e5f60718"}`,
	}
	for i := 0; i < 100; i++ {
		lines = append(lines, fmt.Sprintf(
			`{"v":1,"ts":"2026-12-27T09:00:01Z","ev":"llm_start","session":"a1b2c3d4e5f60718","model":"model-%03d"}`, i))
	}
	lines = append(lines, `{"v":1,"ts":"2026-12-27T09:00:02Z","ev":"llm_end","session":"a1b2c3d4e5f60718","model":"model-099"}`)
	if err := os.WriteFile(fixture, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setSimSpec(t, hermessim.HelperSpec{
		Connect:     true,
		Fixture:     fixture,
		LineDelayMS: 8,
		HoldMS:      250,
	})
	cfg := testSidecarConfig(ep.path)
	cfg.HeartbeatInterval = 80 * time.Millisecond
	cfg.ProgressMinInterval = 20 * time.Millisecond
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("result = %+v", res)
	}
	var heartbeats []time.Time
	for _, rec := range ep.snapshot() {
		if msgType(rec.msg) == "heartbeat" {
			heartbeats = append(heartbeats, rec.at)
		}
	}
	if len(heartbeats) < 8 {
		t.Fatalf("heartbeats = %d under sustained model changes, want at least 8", len(heartbeats))
	}
	interval := cfg.HeartbeatInterval
	tolerance := interval / 2
	for i := 1; i < len(heartbeats); i++ {
		gap := heartbeats[i].Sub(heartbeats[i-1])
		if gap < interval-tolerance || gap > interval+tolerance {
			t.Fatalf("heartbeat gap %s at %d outside configured cadence %s +/- %s",
				gap, i, interval, tolerance)
		}
	}
	avg := heartbeats[len(heartbeats)-1].Sub(heartbeats[0]) / time.Duration(len(heartbeats)-1)
	if avg < interval-interval/20 || avg > interval+tolerance {
		t.Fatalf("average heartbeat gap %s, want configured cadence %s", avg, interval)
	}
}

func TestSidecarSecondToolAfterRejectedPhase(t *testing.T) {
	ep := newFakeEndpoint(t, func(connID int, msg map[string]any) (bool, []string, string) {
		if msgType(msg) == "progress" {
			if phase, _ := msg["phase"].(string); phase == "tool:canarysecretzeta" {
				return false, []string{"progress.phase"}, "redaction"
			}
		}
		return true, nil, ""
	})
	defer ep.Close()
	fixture := filepath.Join(t.TempDir(), "second_tool.jsonl")
	lines := []string{
		`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"shim_hello","harness_version":"1.0.6","shim_version":"0.1.0","mode":"cli"}`,
		`{"v":1,"ts":"2026-12-27T09:00:01Z","ev":"session_start","session":"a1b2c3d4e5f60718"}`,
		`{"v":1,"ts":"2026-12-27T09:00:01Z","ev":"turn_start","session":"a1b2c3d4e5f60718"}`,
		`{"v":1,"ts":"2026-12-27T09:00:01Z","ev":"llm_start","session":"a1b2c3d4e5f60718","model":"example-model"}`,
		`{"v":1,"ts":"2026-12-27T09:00:02Z","ev":"llm_end","session":"a1b2c3d4e5f60718","model":"example-model"}`,
		`{"v":1,"ts":"2026-12-27T09:00:02Z","ev":"tool_start","session":"a1b2c3d4e5f60718","tool":"canarysecretzeta"}`,
		`{"v":1,"ts":"2026-12-27T09:00:03Z","ev":"tool_end","session":"a1b2c3d4e5f60718","tool":"canarysecretzeta","ok":true}`,
		`{"v":1,"ts":"2026-12-27T09:00:03Z","ev":"tool_start","session":"a1b2c3d4e5f60718","tool":"second_tool"}`,
		`{"v":1,"ts":"2026-12-27T09:00:04Z","ev":"tool_end","session":"a1b2c3d4e5f60718","tool":"second_tool","ok":true}`,
		`{"v":1,"ts":"2026-12-27T09:00:04Z","ev":"turn_end","session":"a1b2c3d4e5f60718"}`,
	}
	if err := os.WriteFile(fixture, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setSimSpec(t, hermessim.HelperSpec{
		Connect:     true,
		Fixture:     fixture,
		LineDelayMS: 220,
		HoldMS:      500,
	})
	cfg := testSidecarConfig(ep.path)
	cfg.ProgressMinInterval = 120 * time.Millisecond
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("result = %+v", res)
	}
	sawSecond := false
	rejectedCount := 0
	for _, rec := range ep.snapshot() {
		if msgType(rec.msg) != "progress" {
			continue
		}
		phase, _ := rec.msg["phase"].(string)
		if phase == "tool:canarysecretzeta" {
			rejectedCount++
		}
		if phase == "tool:second_tool" {
			sawSecond = true
		}
	}
	if rejectedCount != 1 {
		t.Fatalf("rejected phase sent %d times, want 1", rejectedCount)
	}
	if !sawSecond {
		t.Fatal("second tool invocation after a rejected phase was not reported")
	}
}

func TestSidecarReconnectsAfterEndpointDropWithFreshHello(t *testing.T) {
	ep := newFakeEndpoint(t, nil)
	ep.dropOnce = 1 // drop the first connection after its hello reply
	defer ep.Close()
	setSimSpec(t, hermessim.HelperSpec{Connect: true, HoldMS: 500})
	cfg := testSidecarConfig(ep.path)
	cfg.ReconnectBase = 100 * time.Millisecond
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("result = %+v", res)
	}
	records := ep.snapshot()
	firstOnConn := map[int]string{}
	hellos := 0
	for _, rec := range records {
		if _, seen := firstOnConn[rec.connID]; !seen {
			firstOnConn[rec.connID] = msgType(rec.msg)
		}
		if msgType(rec.msg) == "hello" {
			hellos++
		}
	}
	if hellos < 2 {
		t.Fatalf("hellos = %d, want at least 2 fresh hellos: %v", hellos, firstOnConn)
	}
	for connID, first := range firstOnConn {
		if first != "hello" {
			t.Errorf("connection %d first message = %q, want hello", connID, first)
		}
	}
}
