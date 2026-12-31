package hermes

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	prevdecoder "github.com/mmini-bot/agentstatus/internal/adapter/prevdecoder"
)

var (
	testShimTokenA = strings.Repeat("a", 64)
	testShimTokenB = strings.Repeat("b", 64)
	testShimTokenC = strings.Repeat("c", 64)
)

func TestAttachCompatibilityGoldenPreviousDecoderRejectsCurrentAccepts(t *testing.T) {
	now := time.Unix(6000, 0)
	r := newFakeReader()
	r.set(55, "tok-55", true)
	core, _ := newTestCore(t, r, &now)
	id := AttachIdentity{PID: 55, StartToken: "tok-55", StartedAt: now}
	if core.admitShimIdentity(id, "peer_cred") != bindNew {
		t.Fatal("bind failed")
	}
	s := &Sidecar{cfg: Config{AdapterVersion: AdapterVersion}, attach: core}
	hello := s.buildAttachHello(core.snapshot(), true)
	helloLine, err := json.Marshal(&hello)
	if err != nil {
		t.Fatal(err)
	}

	shimConnected := true
	eventsStale := false
	conflict := false
	shimSeq := int64(3)
	dropped := int64(0)
	hb := adapter.Heartbeat{
		Seq:             2,
		State:           "busy",
		ShimConnected:   &shimConnected,
		EventsStale:     &eventsStale,
		Conflict:        &conflict,
		ShimSeq:         &shimSeq,
		DroppedEvents:   &dropped,
		LastShimEventAt: now.UTC().Format(time.RFC3339),
		ShimSession:     "0123456789abcdef0123456789abcdef",
	}
	heartbeatLine, err := json.Marshal(&hb)
	if err != nil {
		t.Fatal(err)
	}
	rt := adapter.Runtime{
		Observation:    "liveness_only",
		IdentitySource: "peer_cred",
		ExitObserved:   &adapter.ExitObserved{At: now.UTC().Format(time.RFC3339), Via: "poll"},
	}
	runtimeLine, err := json.Marshal(&rt)
	if err != nil {
		t.Fatal(err)
	}
	declared := map[string]bool{
		adapter.SignalHeartbeat: true,
		adapter.SignalRuntime:   true,
	}

	cases := []struct {
		name       string
		line       []byte
		helloDone  bool
		wantReason string
	}{
		{"attach hello rejected by previous decoder", helloLine, false, "unknown field"},
		{"attach heartbeat rejected by previous decoder", heartbeatLine, true, "unknown field"},
		{"attach runtime rejected by previous decoder", runtimeLine, true, "unknown field"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, oldRej := prevdecoder.DecodeMessage(tc.line, tc.helloDone, declared); oldRej == nil {
				t.Fatalf("unmodified previous decoder accepted %s; line=%s", tc.name, tc.line)
			} else if oldRej.Reason != tc.wantReason {
				t.Fatalf("previous decoder rejection = %+v, want reason %q", oldRej, tc.wantReason)
			}
			msg, curRej := adapter.DecodeMessage(tc.line, tc.helloDone, declared)
			if curRej != nil || msg == nil {
				t.Fatalf("current decoder rejected %s: %+v; line=%s", tc.name, curRej, tc.line)
			}
		})
	}
	msg, rej := adapter.DecodeMessage(helloLine, false, nil)
	if rej != nil || msg == nil {
		t.Fatalf("current decoder rejected attach hello: %+v\n%s", rej, helloLine)
	}
	if h, ok := msg.(*adapter.Hello); !ok || h.Supervision != "external" || h.ObserverPID == 0 || h.Generation != 1 {
		t.Fatalf("decoded attach hello = %#v", msg)
	}

	// A frozen v1 parent hello remains acceptable to both decoders.
	parentHello := []byte(`{"type":"hello","adapter":"hermes-agent","signals":["heartbeat","process","runtime"]}`)
	if _, oldRej := prevdecoder.DecodeMessage(parentHello, false, nil); oldRej != nil {
		t.Fatalf("previous decoder rejected frozen v1 hello: %+v", oldRej)
	}
	if _, curRej := adapter.DecodeMessage(parentHello, false, nil); curRej != nil {
		t.Fatalf("current decoder rejected frozen v1 hello: %+v", curRej)
	}
}

func TestStrictPreM8DecoderRejectedUnknownHelloMembers(t *testing.T) {
	// Record the verified Q1 fact: the baseline decoder did not tolerate
	// unknown members. A non-documented field is still rejected by the current
	// decoder as well.
	line := []byte(`{"type":"hello","adapter":"a","signals":["heartbeat"],"bogus_member":1}`)
	if _, rej := prevdecoder.DecodeMessage(line, false, nil); rej == nil || rej.Reason != "unknown field" {
		t.Fatalf("previous decoder did not reject unknown field: %+v", rej)
	}
	if _, rej := adapter.DecodeMessage(line, false, nil); rej == nil || rej.Reason != "unknown field" {
		t.Fatalf("current decoder did not reject unknown field: %+v", rej)
	}
}
