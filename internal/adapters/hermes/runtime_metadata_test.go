package hermes

import "testing"

// runtimeMetadata accumulates runtime identity fields across messages because
// later runtime updates may omit fields sent by earlier messages.
type runtimeMetadata struct {
	harnessSeen    bool
	otherHarness   string
	harnessVersion string
	model          string
}

func (m *runtimeMetadata) observe(msg map[string]any) {
	if msgType(msg) != "runtime" {
		return
	}
	if h, ok := msg["harness"].(string); ok && h != "" {
		if h == AdapterName {
			m.harnessSeen = true
		} else if m.otherHarness == "" {
			m.otherHarness = h
		}
	}
	if v, ok := msg["harness_version"].(string); ok && v != "" {
		m.harnessVersion = v
	}
	if model, ok := msg["model"].(string); ok && model != "" {
		m.model = model
	}
}

func (m runtimeMetadata) hasHarnessIdentity() bool {
	return m.harnessSeen && m.otherHarness == ""
}

func (m runtimeMetadata) complete() bool {
	return m.hasHarnessIdentity() && m.harnessVersion != "" && m.model != ""
}

func TestRuntimeMetadataAccumulatesSplitDelivery(t *testing.T) {
	var meta runtimeMetadata
	// The initial runtime message can precede the first model request.
	meta.observe(map[string]any{
		"type":            "runtime",
		"harness":         AdapterName,
		"harness_version": "1.0.6",
	})
	if !meta.hasHarnessIdentity() {
		t.Fatal("initial runtime message did not establish harness identity")
	}
	if meta.model != "" || meta.complete() {
		t.Fatalf("runtime metadata complete before model update: %+v", meta)
	}
	// A subsequent model update omits harness and version fields.
	meta.observe(map[string]any{"type": "runtime", "model": "model-abc"})
	if !meta.complete() {
		t.Fatalf("split runtime metadata not accumulated: %+v", meta)
	}
	if meta.harnessVersion != "1.0.6" || meta.model != "model-abc" {
		t.Fatalf("accumulated runtime metadata = %+v", meta)
	}
}

func TestRuntimeMetadataValidatesHarnessSeparately(t *testing.T) {
	var meta runtimeMetadata
	meta.observe(map[string]any{
		"type":            "runtime",
		"harness_version": "1.0.6",
		"model":           "model-abc",
	})
	if meta.hasHarnessIdentity() || meta.complete() {
		t.Fatalf("runtime metadata accepted without harness identity: %+v", meta)
	}
	meta.observe(map[string]any{"type": "runtime", "harness": AdapterName})
	if !meta.complete() {
		t.Fatalf("runtime metadata lost accumulated fields: %+v", meta)
	}
}

func TestRuntimeMetadataRejectsOtherHarness(t *testing.T) {
	var meta runtimeMetadata
	meta.observe(map[string]any{
		"type":            "runtime",
		"harness":         "other-agent",
		"harness_version": "1.0.6",
		"model":           "model-abc",
	})
	if meta.hasHarnessIdentity() || meta.complete() {
		t.Fatalf("runtime metadata accepted wrong harness: %+v", meta)
	}
}
