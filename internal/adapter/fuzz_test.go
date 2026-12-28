package adapter

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
)

func adapterFuzzSeeds(t testing.TB) [][]byte {
	t.Helper()
	path := filepath.Join("..", "..", "testdata", "adapter", "protocol_messages.jsonl")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	text := strings.TrimSuffix(string(data), "\n")
	var seeds [][]byte
	for _, line := range strings.Split(text, "\n") {
		if line == "" {
			continue
		}
		seeds = append(seeds, []byte(line))
	}
	if len(seeds) == 0 {
		t.Fatal("adapter protocol seed corpus is empty")
	}
	return seeds
}

func allFuzzSignals() map[string]bool {
	return map[string]bool{
		SignalHeartbeat: true,
		SignalProcess:   true,
		SignalProgress:  true,
		SignalRuntime:   true,
		SignalSummary:   true,
		SignalWorkItems: true,
		SignalOperator:  true,
		SignalActivity:  true,
	}
}

func applyFuzzMessage(t *testing.T, msg Message) {
	t.Helper()
	fixed := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	store := endpoint.NewStore(endpoint.Config{
		AgentID:         "agent-adapter-fuzz",
		AdapterTracking: true,
		Now:             func() time.Time { return fixed },
	})
	ing := NewIngest(IngestConfig{Store: store})
	peer := Peer{PID: 4242, Generation: 1}
	if h, ok := msg.(*Hello); ok {
		// A non-zero agent PID triggers an operating-system process probe,
		// which depends on the host. Decode still validates those hellos.
		if h.AgentPID != 0 {
			return
		}
		if err := ing.OnAdapterHello(peer, h, fixed); err != nil {
			if rej, ok := err.(*RejectError); ok && (rej.Reason == "" || rej.Rejected == nil) {
				t.Fatalf("malformed RejectError: %+v", rej)
			}
		}
		return
	}
	base := &Hello{
		Adapter: "fuzz-seed",
		Signals: []string{
			SignalHeartbeat, SignalProcess, SignalProgress, SignalRuntime,
			SignalSummary, SignalWorkItems, SignalOperator, SignalActivity,
		},
	}
	if err := ing.OnAdapterHello(peer, base, fixed); err != nil {
		t.Fatalf("base hello rejected: %v", err)
	}
	var err error
	switch m := msg.(type) {
	case *Heartbeat:
		err = ing.OnAdapterHeartbeat(peer, m, fixed)
	case *Progress:
		err = ing.OnAdapterProgress(peer, m, fixed)
	case *Runtime:
		err = ing.OnAdapterRuntime(peer, m, fixed)
	case *Summary:
		err = ing.OnAdapterSummary(peer, m, fixed)
	case *WorkItems:
		err = ing.OnAdapterWorkItems(peer, m, fixed)
	case *Operator:
		err = ing.OnAdapterOperator(peer, m, fixed)
	default:
		t.Fatalf("unexpected decoded message type %T", msg)
	}
	if err != nil {
		if rej, ok := err.(*RejectError); ok && (rej.Reason == "" || rej.Rejected == nil) {
			t.Fatalf("malformed RejectError: %+v", rej)
		}
	}
}

// FuzzAdapterMessageDecodeAndIngest exercises the strict adapter socket
// message decoder and the shared ingestion validator used by the real
// endpoint and adapter-check. It is deterministic: ingestion uses a fixed
// clock and never probes host processes.
func FuzzAdapterMessageDecodeAndIngest(f *testing.F) {
	for _, seed := range adapterFuzzSeeds(f) {
		f.Add(seed)
	}
	declared := allFuzzSignals()
	states := []struct {
		helloDone bool
		declared  map[string]bool
	}{
		{false, nil},
		{true, nil},
		{true, declared},
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var accepted Message
		for _, state := range states {
			msg, rej := DecodeMessage(data, state.helloDone, state.declared)
			if rej != nil {
				if msg != nil {
					t.Fatalf("DecodeMessage returned message %T and rejection %+v", msg, rej)
				}
				if rej.Reason == "" {
					t.Fatalf("rejection missing reason: %+v", rej)
				}
				encoded, err := json.Marshal(*rej)
				if err != nil {
					t.Fatalf("marshaling rejection: %v", err)
				}
				var obj map[string]any
				if err := json.Unmarshal(encoded, &obj); err != nil {
					t.Fatalf("rejection reply is not valid JSON: %q: %v", encoded, err)
				}
				if obj["ok"] != false {
					t.Fatalf("rejection reply ok = %v, want false", obj["ok"])
				}
				if _, ok := obj["rejected"].([]any); !ok {
					t.Fatalf("rejection reply rejected is not an array: %s", encoded)
				}
				if obj["reason"] != rej.Reason {
					t.Fatalf("rejection reply reason = %v, want %q", obj["reason"], rej.Reason)
				}
				continue
			}
			if msg == nil {
				t.Fatal("DecodeMessage returned nil message and nil rejection")
			}
			if msg.MessageType() == "" {
				t.Fatalf("decoded message %T has empty type", msg)
			}
			if accepted == nil {
				accepted = msg
			}
		}
		if accepted != nil {
			applyFuzzMessage(t, accepted)
		}
	})
}
