package endpoint

import (
	"encoding/json"
	"testing"

	"github.com/mmini-bot/agentstatus/internal/policy"
)

func fullSnapshot() Snapshot {
	step := int64(14)
	total := int64(20)
	age := int64(9200)
	return Snapshot{
		Schema:  SchemaVersion,
		AgentID: "agent-7f3a",
		Availability: Availability{
			Effective:      StateBusy,
			Since:          "2026-12-27T10:14:03Z",
			HeartbeatAgeMS: 1840,
			Process:        ProcessRunning,
			HangSuspected:  false,
		},
		Progress: Progress{
			Phase:             "testing",
			Step:              &step,
			StepsTotal:        &total,
			LastProgressAgeMS: &age,
		},
		Runtime: Runtime{
			Harness:        "generic-wrapper",
			HarnessVersion: "0.1.0",
			Model:          "example-model",
			Host:           "build-node-2",
			PID:            41822,
			StartedAt:      "2026-12-27T09:02:11Z",
			RSSBytes:       512000000,
		},
		Sensitive: &Sensitive{
			ConversationSummary: "Refactoring the parser module.",
			WorkItems:           []string{"issue#123"},
			Operator:            "on-call operator",
		},
		Withheld: []string{},
	}
}

func filteredJSON(t *testing.T, s Snapshot, level policy.Level) map[string]any {
	t.Helper()
	data, err := s.MarshalFiltered(level)
	if err != nil {
		t.Fatalf("MarshalFiltered: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("unmarshal filtered: %v", err)
	}
	return m
}

func requireKey(t *testing.T, m map[string]any, path string, want bool) {
	t.Helper()
	parts := stringsSplit(path)
	var cur any = m
	for _, p := range parts {
		cm, ok := cur.(map[string]any)
		if !ok {
			if want {
				t.Errorf("missing path %q", path)
			}
			return
		}
		cur, ok = cm[p]
		if !ok {
			if want {
				t.Errorf("missing path %q", path)
			}
			return
		}
	}
	if !want {
		t.Errorf("path %q should be hidden", path)
	}
}

func stringsSplit(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}

func TestFilterPerLevel(t *testing.T) {
	s := fullSnapshot()

	// Level 0 has no status snapshot fields; handlers refuse status resources
	// and tools at level 0.
	l0 := filteredJSON(t, s, policy.LevelNone)
	if len(l0) != 0 {
		t.Errorf("level 0 snapshot must be empty, got %v", l0)
	}

	// Level 1: snapshot metadata, agent_id, and availability.effective/since.
	l1 := filteredJSON(t, s, policy.LevelPresence)
	if l1["level"] != "presence" || l1["agent_id"] != "agent-7f3a" {
		t.Errorf("level 1 metadata mismatch: %v", l1)
	}
	requireKey(t, l1, "schema", true)
	requireKey(t, l1, "withheld", true)
	requireKey(t, l1, "availability.effective", true)
	requireKey(t, l1, "availability.since", true)
	for _, p := range []string{"availability.heartbeat_age_ms", "availability.process", "availability.hang_suspected", "progress", "runtime", "sensitive"} {
		requireKey(t, l1, p, false)
	}

	// Level 2: full availability and progress blocks.
	l2 := filteredJSON(t, s, policy.LevelProgress)
	if l2["level"] != "progress" {
		t.Errorf("level 2 level field = %v", l2["level"])
	}
	for _, p := range []string{
		"availability.effective", "availability.since", "availability.heartbeat_age_ms",
		"availability.process", "availability.hang_suspected",
		"progress.phase", "progress.step", "progress.steps_total", "progress.last_progress_age_ms",
	} {
		requireKey(t, l2, p, true)
	}
	requireKey(t, l2, "runtime", false)
	requireKey(t, l2, "sensitive", false)

	// Level 3: runtime block added, sensitive still hidden.
	l3 := filteredJSON(t, s, policy.LevelRuntime)
	if l3["level"] != "runtime" {
		t.Errorf("level 3 level field = %v", l3["level"])
	}
	for _, p := range []string{
		"runtime.harness", "runtime.harness_version", "runtime.model", "runtime.host",
		"runtime.pid", "runtime.started_at", "runtime.rss_bytes",
	} {
		requireKey(t, l3, p, true)
	}
	requireKey(t, l3, "sensitive", false)

	// Level 4: sensitive block added (table reachable; M1 snapshots leave it nil).
	l4 := filteredJSON(t, s, policy.LevelHolder)
	if l4["level"] != "holder" {
		t.Errorf("level 4 level field = %v", l4["level"])
	}
	requireKey(t, l4, "sensitive.conversation_summary", true)
	requireKey(t, l4, "sensitive.work_items", true)
	requireKey(t, l4, "sensitive.operator", true)
}

func TestFilterM1SensitiveAbsentAndWithheldArray(t *testing.T) {
	step := int64(2)
	s := Snapshot{
		Schema:  1,
		AgentID: "agent-x",
		Availability: Availability{
			Effective: StateBusy,
			Since:     "2026-12-27T10:00:00Z",
			Process:   ProcessRunning,
		},
		Progress: Progress{Step: &step},
		Runtime: Runtime{
			Harness: "generic-wrapper",
			PID:     123,
		},
		Withheld: []string{},
	}
	data, err := s.MarshalFiltered(policy.LevelProgress)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := raw["sensitive"]; ok {
		t.Errorf("M1 snapshot must not contain sensitive: %s", data)
	}
	withheld, ok := raw["withheld"].([]any)
	if !ok || len(withheld) != 0 {
		t.Errorf("withheld must be an empty array, got %#v", raw["withheld"])
	}
}

func TestGetStatusFieldsCanOnlyNarrow(t *testing.T) {
	s := fullSnapshot()
	data, err := s.MarshalFilteredFields(policy.LevelProgress, []string{"agent_id", "availability.effective", "runtime.pid"})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	requireKey(t, m, "agent_id", true)
	requireKey(t, m, "availability.effective", true)
	// runtime is level 3 and cannot be added by requesting it at level 2.
	requireKey(t, m, "runtime.pid", false)
	requireKey(t, m, "runtime", false)
	requireKey(t, m, "progress", false)
	requireKey(t, m, "availability.heartbeat_age_ms", false)
	if m["schema"] == nil || m["level"] != "progress" {
		t.Errorf("schema/level metadata missing: %v", m)
	}
}
