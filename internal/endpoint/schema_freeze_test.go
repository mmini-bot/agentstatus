package endpoint

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/policy"
)

// goldenSnapshotDir holds the frozen version-1 snapshot examples. Any change
// to the served JSON shape (members, types, level visibility, withheld shape)
// makes TestSchemaV1GoldenSnapshots fail.
var goldenSnapshotDir = filepath.Join("..", "..", "testdata", "schema-v1")

func goldenFullSnapshot() Snapshot {
	step := int64(14)
	total := int64(20)
	progressAge := int64(9200)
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
			LastProgressAgeMS: &progressAge,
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
			ConversationSummary: "Refactoring the parser module; tests 14 of 20 pass.",
			WorkItems:           []string{"issue#123"},
			Operator:            "on-call operator name",
		},
		Withheld: []string{},
	}
}

func goldenGoneSnapshot() Snapshot {
	s := goldenFullSnapshot()
	s.Availability.Effective = StateGone
	s.Availability.Process = ProcessGone
	s.Sensitive = nil
	s.Withheld = []string{"sensitive"}
	s.WithheldReason = "agent_gone"
	return s
}

func goldenRedactedSnapshot() Snapshot {
	s := goldenFullSnapshot()
	s.Progress.Phase = ""
	s.Runtime.Model = ""
	s.Sensitive.ConversationSummary = ""
	s.Withheld = []string{
		"progress.phase",
		"runtime.model",
		"sensitive.conversation_summary",
	}
	return s
}

func goldenExitMetadataSnapshot(exitCode, signal *int) Snapshot {
	s := goldenFullSnapshot()
	s.Runtime.ExitCode = exitCode
	s.Runtime.Signal = signal
	return s
}

type schemaGoldenCase struct {
	name    string
	snap    Snapshot
	level   policy.Level
	levelID string
}

func schemaGoldenCases() []schemaGoldenCase {
	full := goldenFullSnapshot()
	gone := goldenGoneSnapshot()
	redacted := goldenRedactedSnapshot()
	exitCode := 7
	signal := 15
	exitMetadata := goldenExitMetadataSnapshot(&exitCode, &signal)
	zeroExit := 0
	zeroExitMetadata := goldenExitMetadataSnapshot(&zeroExit, nil)
	levels := []struct {
		level policy.Level
		id    string
	}{
		{policy.LevelNone, "0"},
		{policy.LevelPresence, "1"},
		{policy.LevelProgress, "2"},
		{policy.LevelRuntime, "3"},
		{policy.LevelHolder, "4"},
	}
	var cases []schemaGoldenCase
	for _, l := range levels {
		cases = append(cases, schemaGoldenCase{
			name: "snapshot-level-" + l.id + ".json", snap: full, level: l.level, levelID: l.id,
		})
	}
	cases = append(cases,
		schemaGoldenCase{name: "snapshot-gone-level-2.json", snap: gone, level: policy.LevelProgress, levelID: "2"},
		schemaGoldenCase{name: "snapshot-gone-level-4.json", snap: gone, level: policy.LevelHolder, levelID: "4"},
		schemaGoldenCase{name: "snapshot-redacted-level-2.json", snap: redacted, level: policy.LevelProgress, levelID: "2"},
		schemaGoldenCase{name: "snapshot-redacted-level-4.json", snap: redacted, level: policy.LevelHolder, levelID: "4"},
	)
	for _, l := range []struct {
		level policy.Level
		id    string
	}{
		{policy.LevelProgress, "2"},
		{policy.LevelRuntime, "3"},
		{policy.LevelHolder, "4"},
	} {
		cases = append(cases,
			schemaGoldenCase{name: "snapshot-exit-metadata-level-" + l.id + ".json", snap: exitMetadata, level: l.level, levelID: l.id},
			schemaGoldenCase{name: "snapshot-exit-zero-level-" + l.id + ".json", snap: zeroExitMetadata, level: l.level, levelID: l.id},
		)
	}
	return cases
}

func TestSchemaV1GoldenSnapshots(t *testing.T) {
	if SchemaVersion != 1 {
		t.Fatalf("SchemaVersion = %d, want 1", SchemaVersion)
	}
	for _, tc := range schemaGoldenCases() {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.snap.MarshalFiltered(tc.level)
			if err != nil {
				t.Fatalf("MarshalFiltered(%s): %v", tc.levelID, err)
			}
			got = append(got, '\n')
			want, err := os.ReadFile(filepath.Join(goldenSnapshotDir, tc.name))
			if err != nil {
				t.Fatalf("reading golden %s: %v", tc.name, err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("snapshot shape changed for %s\n got: %s\nwant: %s", tc.name, got, want)
			}
		})
	}
}

func TestSchemaV1SnapshotUsesConstantVersion(t *testing.T) {
	if SchemaVersion != 1 {
		t.Fatalf("SchemaVersion = %d, want 1", SchemaVersion)
	}
	start := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	store := NewStore(Config{
		AgentID: "agent-schema-v1",
		Now:     func() time.Time { return start },
	})
	store.SetProcess(4242, "start-1", start)
	store.ObserveProcess(ProcessObservationAlive, "start-1", start)
	store.Heartbeat(Heartbeat{At: start, State: ReportedBusy, LastOutputAt: start, LastCPUChangeAt: start})
	snap := store.Snapshot()
	if snap.Schema != SchemaVersion {
		t.Fatalf("store snapshot schema = %d, want SchemaVersion %d", snap.Schema, SchemaVersion)
	}
	data, err := snap.MarshalFiltered(policy.LevelPresence)
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil {
		t.Fatal(err)
	}
	if obj["schema"] != float64(SchemaVersion) {
		t.Fatalf("filtered snapshot schema = %v, want %d", obj["schema"], SchemaVersion)
	}
	if obj["level"] != "presence" {
		t.Fatalf("filtered snapshot level = %v, want presence", obj["level"])
	}
}

func TestSchemaV1LevelZeroIsEmpty(t *testing.T) {
	data, err := goldenFullSnapshot().MarshalFiltered(policy.LevelNone)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "{}" {
		t.Fatalf("level 0 projection = %s, want {}", data)
	}
}

func TestSchemaV1ExitMetadataVisibility(t *testing.T) {
	exitCode := 7
	signal := 15
	zeroExit := 0
	cases := []struct {
		name       string
		snap       Snapshot
		wantCode   int
		wantSignal *int
	}{
		{name: "nonzero-exit-and-signal", snap: goldenExitMetadataSnapshot(&exitCode, &signal), wantCode: exitCode, wantSignal: &signal},
		{name: "zero-exit", snap: goldenExitMetadataSnapshot(&zeroExit, nil), wantCode: zeroExit},
	}
	levels := []struct {
		level policy.Level
		id    string
	}{
		{policy.LevelProgress, "2"},
		{policy.LevelRuntime, "3"},
		{policy.LevelHolder, "4"},
	}
	for _, tc := range cases {
		for _, l := range levels {
			t.Run(tc.name+"-level-"+l.id, func(t *testing.T) {
				data, err := tc.snap.MarshalFiltered(l.level)
				if err != nil {
					t.Fatalf("MarshalFiltered(%s): %v", l.id, err)
				}
				var obj map[string]any
				if err := json.Unmarshal(data, &obj); err != nil {
					t.Fatalf("unmarshal filtered snapshot: %v", err)
				}
				runtimeValue, hasRuntime := obj["runtime"]
				if l.level == policy.LevelProgress {
					if hasRuntime {
						t.Fatalf("level 2 snapshot exposes runtime exit metadata: %s", data)
					}
					return
				}
				runtime, ok := runtimeValue.(map[string]any)
				if !ok {
					t.Fatalf("level %s snapshot missing runtime object: %s", l.id, data)
				}
				if runtime["exit_code"] != float64(tc.wantCode) {
					t.Fatalf("level %s runtime.exit_code = %v, want %d", l.id, runtime["exit_code"], tc.wantCode)
				}
				if tc.wantSignal == nil {
					if _, present := runtime["signal"]; present {
						t.Fatalf("level %s runtime.signal should be absent: %s", l.id, data)
					}
					return
				}
				if runtime["signal"] != float64(*tc.wantSignal) {
					t.Fatalf("level %s runtime.signal = %v, want %d", l.id, runtime["signal"], *tc.wantSignal)
				}
			})
		}
	}
}
