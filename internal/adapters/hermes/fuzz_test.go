package hermes

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func eventFuzzSeeds(t testing.TB) [][]byte {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join("..", "..", "..", "testdata", "hermes", "*.jsonl"))
	if err != nil {
		t.Fatalf("globbing hermes fixtures: %v", err)
	}
	if len(paths) == 0 {
		t.Fatal("no hermes fixtures found")
	}
	var seeds [][]byte
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("reading %s: %v", path, err)
		}
		text := strings.TrimSuffix(string(data), "\n")
		if text == "" {
			continue
		}
		for _, line := range strings.Split(text, "\n") {
			seeds = append(seeds, []byte(line))
		}
	}
	return seeds
}

// FuzzDecodeEventLine exercises the version-1 shim event parser with the
// recorded event fixtures plus blocked and over-limit members. The parser must
// be deterministic, never panic, cap every retained known string at
// MaxStringLength bytes, and classify every input as OK, Unknown or Malformed.
func FuzzDecodeEventLine(f *testing.F) {
	for _, seed := range eventFuzzSeeds(f) {
		f.Add(seed)
	}
	long := strings.Repeat("a", MaxStringLength+16)
	extra := []string{
		`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"tool_end","session":"a1b2c3d4e5f60718","tool":"terminal","ok":false,"blocked":true}`,
		`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"tool_end","session":"a1b2c3d4e5f60718","tool":"terminal","ok":false,"blocked":"yes"}`,
		`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"tool_start","session":"a1b2c3d4e5f60718","tool":"` + long + `"}`,
		`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"llm_start","session":"a1b2c3d4e5f60718","model":"` + long + `"}`,
		`{"v":1,"ts":"2026-12-27T09:00:00Z","ev":"shim_hello","harness_version":"` + long + `","shim_version":"` + long + `","mode":"cli"}`,
	}
	for _, line := range extra {
		f.Add([]byte(line))
	}

	f.Fuzz(func(t *testing.T, line []byte) {
		ev, res := DecodeEventLine(line)
		ev2, res2 := DecodeEventLine(line)
		if res != res2 || !reflect.DeepEqual(ev, ev2) {
			t.Fatalf("DecodeEventLine not deterministic for %q", line)
		}
		switch res {
		case EventOK:
			if !knownEvent(ev.Ev) {
				t.Fatalf("accepted unknown event %q for %q", ev.Ev, line)
			}
			for name, value := range map[string]string{
				"session":         ev.Session,
				"tool":            ev.Tool,
				"model":           ev.Model,
				"harness_version": ev.HarnessVersion,
				"shim_version":    ev.ShimVersion,
				"mode":            ev.Mode,
			} {
				if len(value) > MaxStringLength {
					t.Fatalf("accepted %s longer than %d bytes: %d", name, MaxStringLength, len(value))
				}
			}
			if ev.Session != "" && !validSessionID(ev.Session) {
				t.Fatalf("accepted invalid session %q", ev.Session)
			}
			if ev.Tool != "" && !validToolIdentifier(ev.Tool) {
				t.Fatalf("accepted invalid tool %q", ev.Tool)
			}
			if ev.Model != "" && !validModelIdentifier(ev.Model) {
				t.Fatalf("accepted invalid model %q", ev.Model)
			}
			if ev.Ev == EvToolEnd && (ev.OK == nil || ev.Tool == "") {
				t.Fatalf("accepted tool_end without ok or tool: %+v", ev)
			}
			if ev.Ev == EvShimHello && (ev.Mode != "cli" && ev.Mode != "gateway") {
				t.Fatalf("accepted shim_hello with mode %q", ev.Mode)
			}
		case EventUnknown, EventMalformed:
			if ev.Ev != "" || ev.Session != "" || ev.Tool != "" || ev.Model != "" ||
				ev.HarnessVersion != "" || ev.ShimVersion != "" || ev.Mode != "" || ev.OK != nil || ev.Blocked {
				t.Fatalf("rejected line returned populated event %+v", ev)
			}
		default:
			t.Fatalf("unexpected decode result %v", res)
		}
	})
}
