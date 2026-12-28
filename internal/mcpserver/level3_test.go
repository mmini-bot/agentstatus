package mcpserver

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/policy"
)

func TestLevel3RuntimeBlockVisibleOnlyAtLevel3AndMaxLevelCapsHolder(t *testing.T) {
	store := testStore("agent-7f3a")
	store.SetRuntimeInfo(endpoint.Runtime{Model: "example-model"})
	now := time.Now().UTC().Add(-time.Hour)
	entries := []policy.Entry{
		policy.NewEntry("l2", policy.LevelProgress, "tok_l2", []string{"agent-7f3a"}, nil, now, now.Add(2*time.Hour)),
		policy.NewEntry("l3", policy.LevelRuntime, "tok_l3", []string{"agent-7f3a"}, nil, now, now.Add(2*time.Hour)),
		policy.NewEntry("holder", policy.LevelHolder, "tok_l4", []string{"agent-7f3a"}, []string{"agent-7f3a"}, now, now.Add(2*time.Hour)),
	}
	policyPath := writePolicyFile(t, entries)
	provider, err := policy.NewStaticTokens(policyPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := New(Config{
		AgentID:    "agent-7f3a",
		Store:      store,
		Policy:     provider,
		StdioLevel: policy.LevelRuntime,
		MaxLevel:   policy.LevelRuntime,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	ts := httptest.NewServer(svc.Handler())
	defer ts.Close()

	s2 := connectHTTP(t, ts.URL, "tok_l2", nil)
	snap2 := readSnapshot(t, s2, StatusURI)
	if snap2["level"] != "progress" {
		t.Errorf("level2 snapshot level = %v", snap2["level"])
	}
	if _, ok := snap2["runtime"]; ok {
		t.Errorf("level2 leaked runtime: %v", snap2)
	}

	s3 := connectHTTP(t, ts.URL, "tok_l3", nil)
	snap3 := readSnapshot(t, s3, StatusURI)
	if snap3["level"] != "runtime" {
		t.Errorf("level3 snapshot level = %v, want runtime", snap3["level"])
	}
	rt, ok := snap3["runtime"].(map[string]any)
	if !ok {
		t.Fatalf("level3 missing runtime block: %v", snap3)
	}
	if rt["harness"] != "generic-wrapper" || rt["model"] != "example-model" {
		t.Errorf("level3 runtime = %v", rt)
	}
	if _, ok := snap3["sensitive"]; ok {
		t.Errorf("level3 leaked sensitive: %v", snap3)
	}

	// A holder token is capped at level 3 in M2: no sensitive block.
	s4 := connectHTTP(t, ts.URL, "tok_l4", nil)
	snap4 := readSnapshot(t, s4, StatusURI)
	if snap4["level"] != "runtime" {
		t.Errorf("holder token capped level = %v, want runtime", snap4["level"])
	}
	if _, ok := snap4["sensitive"]; ok {
		t.Errorf("M2 must not grant sensitive block: %v", snap4)
	}
}
