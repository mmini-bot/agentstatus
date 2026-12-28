package mcpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/policy"
	"github.com/mmini-bot/agentstatus/internal/roster"
)

func TestM5RosterSubscriptionClosesOnNodeKeyRotation(t *testing.T) {
	f := newRosterHTTPFixtureFull(t)
	store := testStore("agent-build")
	svc, err := New(Config{
		AgentID:    "agent-build",
		Store:      store,
		Policy:     f.provider,
		StdioLevel: policy.LevelRuntime,
		MaxLevel:   policy.LevelHolder,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	ts := httptest.NewServer(svc.Handler())
	t.Cleanup(ts.Close)

	var counter atomic.Uint64
	rt := &rosterSigningRoundTripper{
		id: f.ids["level2"], audience: f.aud, now: f.now, counter: &counter,
	}
	updates, opts := m5Updates()
	client := mcp.NewClient(&mcp.Implementation{Name: "roster-rotation-client", Version: "1"}, opts)
	transport := &mcp.StreamableClientTransport{
		Endpoint:   ts.URL + MCPPath,
		HTTPClient: &http.Client{Transport: rt},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	if err := session.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	// The unchanged-key subscription reauthorizes and delivers normally.
	store.SetProgress(endpoint.Progress{Phase: "before-rotation"})
	first := waitUpdate(t, updates, 2*time.Second)
	if marker, _ := first.Params.Meta["agentstatus/subscription"].(string); marker == "closed" {
		t.Fatal("subscription closed before key rotation")
	}

	// Rotate node-c to a new public key and revoke the old key.
	oldSnap, err := f.provider.CurrentSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	oldNode, ok := oldSnap.NodeByID("node-c")
	if !ok {
		t.Fatal("node-c missing from roster")
	}
	oldKey := oldNode.Key
	_, newPub := syntheticKey(t, "node-c-rotated")
	newKey := roster.PublicKeyText(newPub)
	data, err := os.ReadFile(f.rosterPath)
	if err != nil {
		t.Fatal(err)
	}
	r, err := roster.ParseRoster(data)
	if err != nil {
		t.Fatal(err)
	}
	r.Seq = 2
	r.IssuedAt = r.IssuedAt.Add(time.Hour)
	for i := range r.Nodes {
		if r.Nodes[i].ID == "node-c" {
			r.Nodes[i].Key = newKey
		}
	}
	r.RevokedKeys = append(r.RevokedKeys, roster.RevokedKey{Key: oldKey, Seq: 2})
	r.Signatures = nil
	roster.CanonicalizeRoster(r)
	if err := roster.SignRoster(r, f.coordPriv); err != nil {
		t.Fatalf("SignRoster: %v", err)
	}
	rotated, err := roster.CanonicalRosterBytes(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.rosterPath, rotated, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.provider.Reload(); err != nil {
		t.Fatalf("Reload rotated roster: %v", err)
	}

	// The policy change reauthorizes the live subscription with its recorded
	// old key, which is revoked, and closes the subscription at level 0.
	deadline := time.After(3 * time.Second)
	closed := false
	for !closed {
		select {
		case req := <-updates:
			if marker, _ := req.Params.Meta["agentstatus/subscription"].(string); marker == "closed" {
				closed = true
			}
		case <-deadline:
			t.Fatal("subscription was not closed after node key rotation")
		}
	}
	store.SetProgress(endpoint.Progress{Phase: "after-rotation"})
	expectNoUpdate(t, updates, 300*time.Millisecond)
}
