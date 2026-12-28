package adapter

import (
	"bufio"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/redact"
)

func TestDecodeMessageRejectsDuplicateMembers(t *testing.T) {
	declared := allFuzzSignals()
	cases := []struct {
		name     string
		line     string
		hello    bool
		wantPath string
	}{
		{"hello duplicate", `{"type":"hello","adapter":"a","signals":["heartbeat"],"adapter":"b"}`, true, "adapter"},
		{"hello escaped duplicate", `{"type":"hello","adapter":"a","signals":["heartbeat"],"\u0061dapter":"b"}`, true, "adapter"},
		{"hello escaped type", `{"type":"hello","\u0074ype":"hello","adapter":"a","signals":["heartbeat"]}`, true, "type"},
		{"heartbeat duplicate", `{"type":"heartbeat","state":"busy","state":"idle"}`, false, "state"},
		{"heartbeat escaped duplicate", `{"type":"heartbeat","state":"busy","st\u0061te":"idle"}`, false, "state"},
		{"progress duplicate", `{"type":"progress","phase":"a","phase":"b"}`, false, "phase"},
		{"progress escaped duplicate", `{"type":"progress","ph\u0061se":"a","phase":"b"}`, false, "phase"},
		{"runtime duplicate", `{"type":"runtime","model":"a","model":"b"}`, false, "model"},
		{"runtime escaped duplicate", `{"type":"runtime","model":"a","m\u006fdel":"b"}`, false, "model"},
		{"summary duplicate", `{"type":"summary","text":"a","text":"b"}`, false, "text"},
		{"summary escaped duplicate", `{"type":"summary","text":"a","t\u0065xt":"b"}`, false, "text"},
		{"work_items duplicate", `{"type":"work_items","items":["a"],"items":["b"]}`, false, "items"},
		{"work_items escaped duplicate", `{"type":"work_items","items":["a"],"\u0069tems":["b"]}`, false, "items"},
		{"work_items alias duplicate", `{"type":"work_items","work_items":["a"],"work_\u0069tems":["b"]}`, false, "work_items"},
		{"operator duplicate", `{"type":"operator","operator":"a","operator":"b"}`, false, "operator"},
		{"operator escaped duplicate", `{"type":"operator","operator":"a","oper\u0061tor":"b"}`, false, "operator"},
		{"operator alias duplicate", `{"type":"operator","name":"a","n\u0061me":"b"}`, false, "name"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg, rej := DecodeMessage([]byte(tc.line), !tc.hello, declared)
			if msg != nil || rej == nil {
				t.Fatalf("DecodeMessage(%s) = %#v, %#v; want rejection", tc.line, msg, rej)
			}
			if rej.Reason != "duplicate field" {
				t.Fatalf("reason = %q, want %q", rej.Reason, "duplicate field")
			}
			if len(rej.Rejected) != 1 || rej.Rejected[0] != tc.wantPath {
				t.Fatalf("rejected = %v, want [%s]", rej.Rejected, tc.wantPath)
			}
		})
	}
}

func TestAdapterServerRejectsDuplicateMemberWithSchemaReply(t *testing.T) {
	sink := newTestSink()
	_, sock := startTestServer(t, sink)
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r := bufioNewReader(conn)
	reply := rawSendRead(t, conn, r, `{"type":"hello","adapter":"a","signals":["heartbeat"],"ad\u0061pter":"b"}`)
	if reply["ok"] != false {
		t.Fatalf("duplicate member reply = %v, want rejection", reply)
	}
	if reply["reason"] != "duplicate field" {
		t.Fatalf("duplicate member reason = %v, want duplicate field", reply["reason"])
	}
	rejected, ok := reply["rejected"].([]any)
	if !ok || len(rejected) != 1 || rejected[0] != "adapter" {
		t.Fatalf("duplicate member rejected = %v, want [adapter]", reply["rejected"])
	}
	sink.mu.Lock()
	hellos := len(sink.hellos)
	sink.mu.Unlock()
	if hellos != 0 {
		t.Fatalf("duplicate hello was dispatched to sink: %d hellos", hellos)
	}
}

// bufioNewReader keeps the test file imports small while using bufio.Reader.
func bufioNewReader(conn net.Conn) *bufio.Reader {
	return bufio.NewReader(conn)
}

func TestIngestHelloIdentityRedactionRecordsWithheld(t *testing.T) {
	fixed := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	peer := Peer{PID: 4242, Generation: 1}

	t.Run("agent_start", func(t *testing.T) {
		const secret = "sk-SYNTHETIC0000000000000000"
		store := endpoint.NewStore(endpoint.Config{
			AgentID:         "m6-hello-start",
			AdapterTracking: true,
			Now:             func() time.Time { return fixed },
		})
		ing := NewIngest(IngestConfig{Store: store})
		err := ing.OnAdapterHello(peer, &Hello{
			Adapter:    "review",
			Signals:    []string{SignalHeartbeat},
			AgentStart: secret,
		}, fixed)
		var rej *RejectError
		if !errors.As(err, &rej) {
			t.Fatalf("hello error = %v, want RejectError", err)
		}
		if rej.Reason != "redaction" || len(rej.Rejected) != 1 || rej.Rejected[0] != "hello.agent_start" {
			t.Fatalf("hello rejection = %+v, want hello.agent_start redaction", rej)
		}
		snap := store.Snapshot()
		if !containsStringValue(snap.Withheld, "hello.agent_start") {
			t.Fatalf("withheld = %v, want hello.agent_start", snap.Withheld)
		}
		if pid, start := store.ProcessIdentity(); pid != 0 || start != "" {
			t.Fatalf("rejected hello retained identity = %d/%q", pid, start)
		}
		assertNoSecret(t, store, secret)

		if err := ing.OnAdapterHello(peer, &Hello{
			Adapter:    "review",
			Signals:    []string{SignalHeartbeat},
			AgentStart: "clean-start-token",
		}, fixed); err != nil {
			t.Fatalf("clean hello: %v", err)
		}
		if containsStringValue(store.Snapshot().Withheld, "hello.agent_start") {
			t.Fatalf("withheld hello.agent_start not cleared after clean hello: %v", store.Snapshot().Withheld)
		}
	})

	t.Run("agent_started_at", func(t *testing.T) {
		const timestamp = "2026-01-01T00:00:00Z"
		red, err := redact.New(redact.Config{OperatorPatterns: []string{`^2026-01-01T00:00:00Z$`}})
		if err != nil {
			t.Fatal(err)
		}
		store := endpoint.NewStore(endpoint.Config{
			AgentID:         "m6-hello-started-at",
			AdapterTracking: true,
			Redactor:        red,
			Now:             func() time.Time { return fixed },
		})
		ing := NewIngest(IngestConfig{Store: store})
		err = ing.OnAdapterHello(peer, &Hello{
			Adapter:        "review",
			Signals:        []string{SignalHeartbeat},
			AgentStartedAt: timestamp,
		}, fixed)
		var rej *RejectError
		if !errors.As(err, &rej) {
			t.Fatalf("hello error = %v, want RejectError", err)
		}
		if rej.Reason != "redaction" || len(rej.Rejected) != 1 || rej.Rejected[0] != "hello.agent_started_at" {
			t.Fatalf("hello rejection = %+v, want hello.agent_started_at redaction", rej)
		}
		snap := store.Snapshot()
		if !containsStringValue(snap.Withheld, "hello.agent_started_at") {
			t.Fatalf("withheld = %v, want hello.agent_started_at", snap.Withheld)
		}
		if !store.ProcessStartedAt().IsZero() {
			t.Fatalf("rejected hello retained process start time %v", store.ProcessStartedAt())
		}
		assertNoSecret(t, store, timestamp)
	})
}

func TestIngestRedactsEveryIncomingStringField(t *testing.T) {
	const secret = "sk-SYNTHETIC0000000000000000"
	const timestamp = "2026-01-01T00:00:00Z"
	allSignals := []string{
		SignalHeartbeat, SignalProcess, SignalProgress, SignalRuntime,
		SignalSummary, SignalWorkItems, SignalOperator, SignalActivity,
	}
	allDeclared := allFuzzSignals()
	fixed := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	peer := Peer{PID: 4242, Generation: 1}

	cases := []struct {
		name    string
		line    string
		hello   bool
		pattern string
		path    string
		value   string
	}{
		{
			name:  "hello.adapter",
			line:  `{"type":"hello","adapter":"` + secret + `","signals":["heartbeat"]}`,
			hello: true, path: "adapter", value: secret,
		},
		{
			name:  "hello.version",
			line:  `{"type":"hello","adapter":"review","version":"` + secret + `","signals":["heartbeat"]}`,
			hello: true, path: "hello.version", value: secret,
		},
		{
			name:    "hello.signals",
			line:    `{"type":"hello","adapter":"review","signals":["heartbeat"]}`,
			hello:   true,
			pattern: `^heartbeat$`,
			path:    "signals",
			value:   "heartbeat",
		},
		{
			name:  "hello.agent_start",
			line:  `{"type":"hello","adapter":"review","signals":["heartbeat"],"agent_start":"` + secret + `"}`,
			hello: true, path: "hello.agent_start", value: secret,
		},
		{
			name:    "hello.agent_started_at",
			line:    `{"type":"hello","adapter":"review","signals":["heartbeat"],"agent_started_at":"` + timestamp + `"}`,
			hello:   true,
			pattern: `^2026-01-01T00:00:00Z$`,
			path:    "hello.agent_started_at",
			value:   timestamp,
		},
		{
			name:    "heartbeat.state",
			line:    `{"type":"heartbeat","state":"busy"}`,
			pattern: `^busy$`,
			path:    "state",
			value:   "busy",
		},
		{
			name:    "heartbeat.last_output_at",
			line:    `{"type":"heartbeat","state":"busy","last_output_at":"` + timestamp + `"}`,
			pattern: `^2026-01-01T00:00:00Z$`,
			path:    "heartbeat.last_output_at",
			value:   timestamp,
		},
		{
			name:    "heartbeat.last_cpu_change_at",
			line:    `{"type":"heartbeat","state":"busy","last_cpu_change_at":"` + timestamp + `"}`,
			pattern: `^2026-01-01T00:00:00Z$`,
			path:    "heartbeat.last_cpu_change_at",
			value:   timestamp,
		},
		{
			name: "progress.phase",
			line: `{"type":"progress","phase":"` + secret + `","step":1}`,
			path: "progress.phase", value: secret,
		},
		{
			name: "runtime.harness",
			line: `{"type":"runtime","harness":"` + secret + `"}`,
			path: "runtime.harness", value: secret,
		},
		{
			name: "runtime.harness_version",
			line: `{"type":"runtime","harness_version":"` + secret + `"}`,
			path: "runtime.harness_version", value: secret,
		},
		{
			name: "runtime.model",
			line: `{"type":"runtime","model":"` + secret + `"}`,
			path: "runtime.model", value: secret,
		},
		{
			name: "runtime.host",
			line: `{"type":"runtime","host":"` + secret + `"}`,
			path: "runtime.host", value: secret,
		},
		{
			name:    "runtime.started_at",
			line:    `{"type":"runtime","started_at":"` + timestamp + `"}`,
			pattern: `^2026-01-01T00:00:00Z$`,
			path:    "runtime.started_at",
			value:   timestamp,
		},
		{
			name: "summary.text",
			line: `{"type":"summary","text":"` + secret + `"}`,
			path: "sensitive.conversation_summary", value: secret,
		},
		{
			name: "work_items.items",
			line: `{"type":"work_items","items":["` + secret + `"]}`,
			path: "sensitive.work_items", value: secret,
		},
		{
			name: "work_items alias",
			line: `{"type":"work_items","work_items":["` + secret + `"]}`,
			path: "sensitive.work_items", value: secret,
		},
		{
			name: "operator.operator",
			line: `{"type":"operator","operator":"` + secret + `"}`,
			path: "sensitive.operator", value: secret,
		},
		{
			name: "operator alias",
			line: `{"type":"operator","name":"` + secret + `"}`,
			path: "sensitive.operator", value: secret,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var red *redact.Redactor
			if tc.pattern == "" {
				red = redact.Default()
			} else {
				var err error
				red, err = redact.New(redact.Config{OperatorPatterns: []string{tc.pattern}})
				if err != nil {
					t.Fatal(err)
				}
			}
			store := endpoint.NewStore(endpoint.Config{
				AgentID:         "m6-string-audit",
				AdapterTracking: true,
				Redactor:        red,
				Now:             func() time.Time { return fixed },
			})
			ing := NewIngest(IngestConfig{Store: store})
			msg, reject := DecodeMessage([]byte(tc.line), !tc.hello, allDeclared)
			if reject != nil || msg == nil {
				t.Fatalf("DecodeMessage(%s) = %#v, %#v; want valid message", tc.line, msg, reject)
			}
			if !tc.hello {
				base := &Hello{Adapter: "review", Signals: allSignals}
				if err := ing.OnAdapterHello(peer, base, fixed); err != nil {
					t.Fatalf("base hello: %v", err)
				}
			}
			err := dispatchReviewMessage(ing, peer, msg, fixed)
			var rej *RejectError
			if !errors.As(err, &rej) {
				t.Fatalf("ingest %s error = %v, want RejectError", tc.name, err)
			}
			if rej.Reason != "redaction" {
				t.Fatalf("ingest %s reason = %q, want redaction", tc.name, rej.Reason)
			}
			if !containsStringValue(rej.Rejected, tc.path) {
				t.Fatalf("ingest %s rejected = %v, want %s", tc.name, rej.Rejected, tc.path)
			}
			snap := store.Snapshot()
			if !containsStringValue(snap.Withheld, tc.path) {
				t.Fatalf("ingest %s withheld = %v, want %s", tc.name, snap.Withheld, tc.path)
			}
			if tc.value == secret || tc.value == timestamp {
				assertNoSecret(t, store, tc.value)
			}
		})
	}
}

func dispatchReviewMessage(ing *Ingest, peer Peer, msg Message, at time.Time) error {
	switch m := msg.(type) {
	case *Hello:
		return ing.OnAdapterHello(peer, m, at)
	case *Heartbeat:
		return ing.OnAdapterHeartbeat(peer, m, at)
	case *Progress:
		return ing.OnAdapterProgress(peer, m, at)
	case *Runtime:
		return ing.OnAdapterRuntime(peer, m, at)
	case *Summary:
		return ing.OnAdapterSummary(peer, m, at)
	case *WorkItems:
		return ing.OnAdapterWorkItems(peer, m, at)
	case *Operator:
		return ing.OnAdapterOperator(peer, m, at)
	default:
		return errors.New("unknown message type")
	}
}

func containsStringValue(list []string, want string) bool {
	for _, value := range list {
		if value == want {
			return true
		}
	}
	return false
}

func assertNoSecret(t *testing.T, store *endpoint.Store, secret string) {
	t.Helper()
	if secret == "" {
		return
	}
	snap := store.Snapshot()
	data, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), secret) {
		t.Fatalf("snapshot retained rejected value %q: %s", secret, data)
	}
	persisted, err := json.Marshal(store.ExportPersisted())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(persisted), secret) {
		t.Fatalf("persisted state retained rejected value %q: %s", secret, persisted)
	}
}

func TestAdapterServerRejectsMismatchedPeerUID(t *testing.T) {
	base := ""
	if runtime.GOOS == "darwin" {
		base = "/tmp"
	}
	dir, err := os.MkdirTemp(base, "aduid-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "adapter.sock")

	var logBuf safeBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	sink := newTestSink()
	srv := NewServer(sock, sink, logger)
	srv.peerCredentials = func(net.Conn) (Peer, error) {
		return Peer{PID: os.Getpid(), UID: os.Getuid() + 1, GID: os.Getgid()}, nil
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("server start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn.Write([]byte(`{"type":"hello","adapter":"wrong-uid","signals":["heartbeat"]}` + "\n"))
	buf := make([]byte, 256)
	n, readErr := conn.Read(buf)
	if readErr == nil && n > 0 {
		t.Fatalf("mismatched peer UID received reply %q, want connection closure", buf[:n])
	}
	if !strings.Contains(logBuf.String(), "uid mismatch") {
		t.Fatalf("mismatched peer UID was not logged: %q", logBuf.String())
	}
	sink.mu.Lock()
	hellos := len(sink.hellos)
	sink.mu.Unlock()
	if hellos != 0 {
		t.Fatalf("mismatched peer UID hello reached sink: %d", hellos)
	}
}
