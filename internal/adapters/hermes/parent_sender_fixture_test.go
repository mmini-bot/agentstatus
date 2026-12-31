package hermes

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
)

// TestParentSenderOutputMatchesBaselineFixture replays a deterministic parent
// mode sender sequence (including a late harness_version update after an
// initial runtime without a version) and compares every emitted wire line with
// the baseline fixture captured from the pre-M8 sender.
func TestParentSenderOutputMatchesBaselineFixture(t *testing.T) {
	ep := newFakeEndpoint(t, nil)
	defer ep.Close()

	started := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := &Sidecar{
		cfg: Config{
			AgentID:             "agent-hermes-fixture",
			SocketPath:          ep.path,
			AdapterVersion:      AdapterVersion,
			Hostname:            "fixture-host",
			HeartbeatInterval:   5 * time.Second,
			IdleAfter:           100 * time.Millisecond,
			ShimIdleAfter:       100 * time.Millisecond,
			ProgressMinInterval: time.Second,
			ReconnectBase:       100 * time.Millisecond,
			ReconnectMax:        400 * time.Millisecond,
			DialTimeout:         500 * time.Millisecond,
			Logger:              logger,
		},
		log:               logger,
		activity:          newActivityTracker(started),
		pid:               123,
		startToken:        "tok-parent",
		startedAt:         started,
		shimConnected:     true,
		shimEverConnected: true,
		sessions:          make(map[string]*sessionState),
		rejLog:            make(map[string]time.Time),
		wakeCh:            make(chan struct{}, 1),
		senderStop:        make(chan struct{}),
	}

	hello := s.buildHello(true)
	ec, reply, err := dialEndpoint(ep.path, &hello, 500*time.Millisecond)
	if err != nil {
		t.Fatalf("dialEndpoint: %v", err)
	}
	if reply == nil || !reply.OK {
		t.Fatalf("hello reply = %+v", reply)
	}
	ec.full = true
	ss := newSender(s)
	ss.conn = ec
	ss.forceProgress = true
	mustAct := func(what string, acted bool, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if !acted {
			t.Fatalf("%s: expected a message", what)
		}
	}

	now := started
	acted, err := ss.maybeSendRuntime(now)
	mustAct("base runtime", acted, err)
	acted, err = ss.maybeSendHeartbeat(now)
	mustAct("heartbeat 1", acted, err)
	acted, err = ss.maybeSendProgress(now)
	mustAct("progress", acted, err)

	// The initial runtime had no harness version; the later version update
	// must not re-send the harness member.
	s.mu.Lock()
	s.harnessVersion = "1.0.6"
	s.mu.Unlock()
	acted, err = ss.maybeSendRuntime(now.Add(2 * time.Second))
	mustAct("version update runtime", acted, err)

	s.mu.Lock()
	s.model = "model-a"
	s.mu.Unlock()
	acted, err = ss.maybeSendRuntime(now.Add(3 * time.Second))
	mustAct("model update runtime", acted, err)

	acted, err = ss.maybeSendHeartbeat(now.Add(6 * time.Second))
	mustAct("heartbeat 2", acted, err)

	ss.finishExit(now.Add(7*time.Second), &adapter.Result{ExitCode: 0})

	var lines []string
	for _, rec := range ep.snapshot() {
		lines = append(lines, rec.raw)
	}
	got := strings.Join(lines, "\n") + "\n"
	want, err := os.ReadFile(filepath.Join("testdata", "parent_sender_output.jsonl"))
	if err != nil {
		t.Fatalf("reading baseline fixture: %v", err)
	}
	if got != string(want) {
		t.Fatalf("parent sender output changed from baseline fixture\n--- got ---\n%s--- want ---\n%s", got, want)
	}
}
