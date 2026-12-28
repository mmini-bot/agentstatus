package adapter

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestCommittedAdapterReferenceTablesMatchGeneratedOutput(t *testing.T) {
	path := filepath.Join("..", "..", "docs", "adapters.md")
	doc, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	want, err := UpdateAdapterTables(doc)
	if err != nil {
		t.Fatalf("generating adapter tables: %v", err)
	}
	if !bytes.Equal(doc, want) {
		t.Fatalf("docs/adapters.md generated tables are out of date; run `go generate ./internal/adapter`")
	}
}

func TestAdapterTablesCoverEveryMessageField(t *testing.T) {
	tables, err := RenderAdapterTables()
	if err != nil {
		t.Fatalf("RenderAdapterTables: %v", err)
	}
	for _, typ := range adapterMessageTypes {
		if !bytes.Contains([]byte(tables), []byte("### `"+typ+"`")) {
			t.Errorf("generated tables missing message section %s", typ)
		}
	}
	for _, doc := range adapterMessageFieldDocs {
		if !bytes.Contains([]byte(tables), []byte("`"+doc.Name+"`")) {
			t.Errorf("generated tables missing member %s.%s", doc.Message, doc.Name)
		}
	}
	summaryLimit := fieldLimitText(limitSummary, protocolDocLimits())
	if !bytes.Contains([]byte(tables), []byte(summaryLimit)) {
		t.Errorf("generated tables missing the derived summary cap %q", summaryLimit)
	}
}

func TestAdapterDocRequirednessMatchesDecoder(t *testing.T) {
	declared := map[string]bool{
		SignalHeartbeat: true,
		SignalProcess:   true,
		SignalProgress:  true,
		SignalRuntime:   true,
		SignalSummary:   true,
		SignalWorkItems: true,
		SignalOperator:  true,
		SignalActivity:  true,
	}
	baseMessages := map[string]map[string]any{
		"hello": {
			"type":             "hello",
			"adapter":          "a",
			"version":          "1",
			"signals":          []string{"heartbeat", "progress", "runtime", "summary", "work_items", "operator"},
			"agent_pid":        1,
			"agent_start":      "start-token",
			"agent_started_at": "2026-01-01T00:00:00Z",
		},
		"heartbeat": {
			"type":               "heartbeat",
			"seq":                1,
			"state":              "busy",
			"last_output_at":     "2026-01-01T00:00:00Z",
			"last_cpu_change_at": "2026-01-01T00:00:00Z",
		},
		"progress": {
			"type":        "progress",
			"phase":       "testing",
			"step":        1,
			"steps_total": 2,
		},
		"runtime": {
			"type":            "runtime",
			"harness":         "h",
			"harness_version": "1",
			"model":           "m",
			"host":            "host",
			"pid":             1,
			"started_at":      "2026-01-01T00:00:00Z",
			"rss_bytes":       1,
			"exit_code":       0,
			"signal":          0,
		},
		"summary":    {"type": "summary", "text": "hello"},
		"work_items": {"type": "work_items", "items": []string{"item"}},
		"operator":   {"type": "operator", "operator": "op"},
	}
	for _, typ := range adapterMessageTypes {
		base, ok := baseMessages[typ]
		if !ok {
			t.Fatalf("missing base message for %s", typ)
		}
		data, err := json.Marshal(base)
		if err != nil {
			t.Fatalf("marshal base %s: %v", typ, err)
		}
		helloDone := typ != "hello"
		if _, rej := DecodeMessage(data, helloDone, declared); rej != nil {
			t.Fatalf("base %s rejected: %+v", typ, rej)
		}
		for _, doc := range adapterMessageFieldDocs {
			if doc.Message != typ {
				continue
			}
			raw := make(map[string]any, len(base))
			for k, v := range base {
				raw[k] = v
			}
			delete(raw, doc.Name)
			data, err := json.Marshal(raw)
			if err != nil {
				t.Fatalf("marshal %s without %s: %v", typ, doc.Name, err)
			}
			_, rej := DecodeMessage(data, helloDone, declared)
			gotRequired := rej != nil
			if gotRequired != doc.Required {
				reason := ""
				if rej != nil {
					reason = rej.Reason
				}
				t.Errorf("%s.%s Required=%v but decoder required=%v (reason %q)",
					typ, doc.Name, doc.Required, gotRequired, reason)
			}
		}
	}
}

func TestSchemaConstraintChangeInvalidatesStaleDocumentation(t *testing.T) {
	path := filepath.Join("..", "..", "docs", "adapters.md")
	doc, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	changed := protocolDocLimits()
	changed.SummaryBytes = MaxSummaryBytes + 1024
	tables, err := renderAdapterTables(changed)
	if err != nil {
		t.Fatalf("renderAdapterTables with changed limit: %v", err)
	}
	oldCell := "| `text` | string | yes | " + fieldLimitText(limitSummary, protocolDocLimits()) + " |"
	newCell := "| `text` | string | yes | " + fieldLimitText(limitSummary, changed) + " |"
	if oldCell == newCell {
		t.Fatalf("changing the summary constraint did not change the rendered limit")
	}
	if !bytes.Contains(doc, []byte(oldCell)) {
		t.Fatalf("committed documentation does not contain current summary row %q", oldCell)
	}
	if !bytes.Contains([]byte(tables), []byte(newCell)) {
		t.Fatalf("regenerated tables do not contain changed summary row %q", newCell)
	}
	if bytes.Contains([]byte(tables), []byte(oldCell)) {
		t.Fatalf("regenerated tables retained stale summary row %q", oldCell)
	}
	updated, err := applyAdapterTables(doc, tables)
	if err != nil {
		t.Fatalf("applyAdapterTables: %v", err)
	}
	if bytes.Equal(doc, updated) {
		t.Fatalf("stale documentation was not invalidated by the schema constraint change")
	}
	if !bytes.Contains(updated, []byte(newCell)) || bytes.Contains(updated, []byte(oldCell)) {
		t.Fatalf("updated documentation did not replace the stale summary row")
	}
}
