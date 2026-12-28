package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestConsumerAcceptsFrozenSchemaV1GoldenSnapshots checks that the example
// consumer validates and preserves the frozen schema version 1 snapshots at
// every served level.
func TestConsumerAcceptsFrozenSchemaV1GoldenSnapshots(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "schema-v1")
	for _, name := range []string{
		"snapshot-level-1.json",
		"snapshot-level-2.json",
		"snapshot-level-3.json",
		"snapshot-level-4.json",
	} {
		raw, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatalf("reading %s: %v", name, err)
		}
		status, view, err := prepareStatus(raw, false)
		if err != nil {
			t.Fatalf("prepareStatus(%s): %v", name, err)
		}
		if view.state() == "" {
			t.Errorf("%s: consumer saw empty state", name)
		}
		var obj map[string]any
		if err := json.Unmarshal(status, &obj); err != nil {
			t.Fatalf("unmarshal %s: %v", name, err)
		}
		if obj["schema"] != float64(1) {
			t.Errorf("%s: consumer schema = %v, want 1", name, obj["schema"])
		}
	}
}
