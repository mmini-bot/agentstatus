package hermes

import (
	"strings"
	"testing"
)

func TestDecodeEventLineValidation(t *testing.T) {
	valid := `{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"shim_hello","harness_version":"1.0.6","shim_version":"0.1.0","mode":"cli"}`
	ev, res := DecodeEventLine([]byte(valid))
	if res != EventOK || ev.Ev != EvShimHello || ev.HarnessVersion != "1.0.6" || ev.Mode != "cli" {
		t.Fatalf("valid event = %+v (%v)", ev, res)
	}
	cases := []struct {
		line string
		want EventDecodeResult
	}{
		{`not json`, EventMalformed},
		{`[]`, EventMalformed},
		{`{"v":2,"ts":"2026-12-27T09:00:00Z","ev":"session_start","session":"a1b2c3d4e5f60718"}`, EventMalformed},
		{`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"bogus"}`, EventUnknown},
		{`{"v":1,"ts":"2026-12-27T09:00:00+02:00","ev":"session_start","session":"a1b2c3d4e5f60718"}`, EventMalformed},
		{`{"v":1,"ts":"2026-12-27T09:00:00+00:00","ev":"session_start","session":"a1b2c3d4e5f60718"}`, EventMalformed},
		{`{"v":1,"ts":"2026-12-27T09:00:00-00:00","ev":"session_start","session":"a1b2c3d4e5f60718"}`, EventMalformed},
		{`{"v":1,"ev":"session_start","session":"a1b2c3d4e5f60718"}`, EventMalformed},
		{`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"session_start"}`, EventMalformed},
		{`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"session_start","session":"unhashed-session"}`, EventMalformed},
		{`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"session_start","session":"A1B2C3D4E5F60718"}`, EventMalformed},
		{`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"session_start","session":"a1b2c3d4e5f6071"}`, EventMalformed},
		{`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"shim_hello","mode":"other"}`, EventMalformed},
		{`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"shim_hello","harness_version":"1.0.6","shim_version":"0.1.0","mode":"cli","extra":"CANARY"}`, EventOK},
		{`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"llm_start","session":"a1b2c3d4e5f60718"}`, EventMalformed},
		{`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"tool_start","session":"a1b2c3d4e5f60718"}`, EventMalformed},
		{`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"tool_end","session":"a1b2c3d4e5f60718","tool":"terminal"}`, EventMalformed},
		{`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"tool_end","session":"a1b2c3d4e5f60718","ok":true}`, EventMalformed},
		{`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"tool_end","session":"a1b2c3d4e5f60718","tool":"terminal","ok":true}`, EventOK},
		{`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"tool_end","session":"a1b2c3d4e5f60718","tool":"terminal","ok":false,"blocked":true}`, EventOK},
		{`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"tool_end","session":"a1b2c3d4e5f60718","tool":"terminal","ok":false,"blocked":false}`, EventOK},
		{`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"tool_end","session":"a1b2c3d4e5f60718","tool":"terminal","ok":false,"blocked":null}`, EventMalformed},
		{`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"tool_end","session":"a1b2c3d4e5f60718","tool":"terminal","ok":false,"blocked":"yes"}`, EventMalformed},
		{`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"llm_start","session":"a1b2c3d4e5f60718","model":"/home/CANARY_PATH"}`, EventMalformed},
		{`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"llm_start","session":"a1b2c3d4e5f60718","model":"prompt CANARY_PROMPT"}`, EventMalformed},
		{`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"shim_hello","harness_version":"1.0.6 /path/CANARY","shim_version":"0.1.0","mode":"cli"}`, EventMalformed},
		{`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"shim_hello","harness_version":"1.0.6","shim_version":"0.1.0","mode":"cli","session":"not-hashed"}`, EventMalformed},
	}
	for _, tc := range cases {
		if _, got := DecodeEventLine([]byte(tc.line)); got != tc.want {
			t.Errorf("DecodeEventLine(%s) = %v, want %v", tc.line, got, tc.want)
		}
	}
	blocked := `{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"tool_end","session":"a1b2c3d4e5f60718","tool":"terminal","ok":false,"blocked":true}`
	ev, res = DecodeEventLine([]byte(blocked))
	if res != EventOK || !ev.Blocked || ev.OK == nil || *ev.OK {
		t.Fatalf("blocked tool_end = %+v (%v)", ev, res)
	}
	notBlocked := `{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"tool_end","session":"a1b2c3d4e5f60718","tool":"terminal","ok":true,"blocked":false}`
	ev, res = DecodeEventLine([]byte(notBlocked))
	if res != EventOK || ev.Blocked || ev.OK == nil || !*ev.OK {
		t.Fatalf("unblocked tool_end = %+v (%v)", ev, res)
	}
}

func TestDecodeEventLineCapsStringsAndDropsUnknownFields(t *testing.T) {
	long := strings.Repeat("x", 200)
	session := "a1b2c3d4e5f60718"
	line := `{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"tool_start","session":"` + session +
		`","tool":"` + long + `","model":"` + long + `","prompt":"CANARY_PROMPT","args":["CANARY_ARG"],"result":"CANARY_RESULT"}`
	ev, res := DecodeEventLine([]byte(line))
	if res != EventOK {
		t.Fatalf("res = %v", res)
	}
	if len(ev.Tool) != MaxStringLength || len(ev.Model) != MaxStringLength {
		t.Fatalf("strings not capped: tool=%d model=%d", len(ev.Tool), len(ev.Model))
	}
	if ev.Session != session {
		t.Fatalf("session = %q, want %q", ev.Session, session)
	}
	for _, forbidden := range []string{"CANARY_PROMPT", "CANARY_ARG", "CANARY_RESULT"} {
		if strings.Contains(ev.Session+ev.Tool+ev.Model, forbidden) {
			t.Errorf("unknown field content %q survived decoding", forbidden)
		}
	}
}

func TestToolNameSanitizingAndPhaseFallback(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"terminal", "tool:terminal"},
		{"Read_File.v2-a", "tool:read_file.v2-a"},
		{"with space", "tool"},
		{"../etc/passwd", "tool"},
		{"", "tool"},
		{strings.Repeat("a", 60), "tool:" + strings.Repeat("a", 48)},
	}
	for _, tc := range cases {
		if got := toolPhase(tc.in); got != tc.want {
			t.Errorf("toolPhase(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
