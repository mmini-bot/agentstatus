package mcpserver

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/policy"
)

func m3SensitiveStore(agentID string) *endpoint.Store {
	store := testStore(agentID)
	store.SetConversationSummary("Refactoring the parser module; tests 14 of 20 pass.")
	store.SetWorkItems([]string{"issue#123"})
	store.SetOperator("Avery Synthetic Operator")
	return store
}

func TestHolderLevel4VisibleOnlyToNamedHolder(t *testing.T) {
	agentID := "agent-m3-http"
	store := m3SensitiveStore(agentID)
	now := time.Now().UTC().Add(-time.Hour)
	entries := []policy.Entry{
		policy.NewEntry("holder", policy.LevelHolder, "tok_holder", []string{agentID}, []string{agentID}, now, now.Add(2*time.Hour)),
		policy.NewEntry("runtime-only", policy.LevelRuntime, "tok_runtime", []string{agentID}, nil, now, now.Add(2*time.Hour)),
		policy.NewEntry("holder-other", policy.LevelHolder, "tok_holder_other", []string{"*"}, []string{"agent-other"}, now, now.Add(2*time.Hour)),
		policy.NewEntry("holder-case", policy.LevelHolder, "tok_holder_case", []string{"*"}, []string{"AGENT-M3-HTTP"}, now, now.Add(2*time.Hour)),
		policy.NewEntry("holder-host", policy.LevelHolder, "tok_holder_host", []string{"*"}, []string{agentID + "@node-a"}, now, now.Add(2*time.Hour)),
	}
	policyPath := writePolicyFile(t, entries)
	var logBuf lockedBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	provider, err := policy.NewStaticTokens(policyPath, logger)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := New(Config{
		AgentID:    agentID,
		Store:      store,
		Policy:     provider,
		Logger:     logger,
		StdioLevel: policy.LevelRuntime,
		MaxLevel:   policy.LevelHolder,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	ts := httptest.NewServer(svc.Handler())
	defer ts.Close()

	holder := connectHTTP(t, ts.URL, "tok_holder", nil)
	snap := readSnapshot(t, holder, StatusURI)
	if snap["level"] != "holder" {
		t.Fatalf("holder level = %v, want holder", snap["level"])
	}
	sens, ok := snap["sensitive"].(map[string]any)
	if !ok {
		t.Fatalf("holder snapshot missing sensitive block: %v", snap)
	}
	if sens["conversation_summary"] != "Refactoring the parser module; tests 14 of 20 pass." ||
		sens["operator"] != "Avery Synthetic Operator" {
		t.Errorf("holder sensitive = %v", sens)
	}
	if items, _ := sens["work_items"].([]any); len(items) != 1 || items[0] != "issue#123" {
		t.Errorf("holder work_items = %v", sens["work_items"])
	}
	who := callToolJSON(t, holder, "whoami", map[string]any{})
	if who["level"] != "holder" || who["holder"] != true || who["principal"] != "holder" {
		t.Errorf("holder whoami = %v", who)
	}

	// Non-holder and mis-scoped holder entries are capped at level 3 and see
	// no sensitive block or content.
	for _, tok := range []string{"tok_runtime", "tok_holder_other", "tok_holder_case", "tok_holder_host"} {
		session := connectHTTP(t, ts.URL, tok, nil)
		s := readSnapshot(t, session, StatusURI)
		if s["level"] != "runtime" {
			t.Errorf("token %s level = %v, want runtime (3)", tok, s["level"])
		}
		if _, ok := s["sensitive"]; ok {
			t.Errorf("token %s saw sensitive block: %v", tok, s)
		}
		data, _ := json.Marshal(s)
		for _, needle := range []string{"Refactoring the parser", "issue#123", "Avery Synthetic"} {
			if strings.Contains(string(data), needle) {
				t.Errorf("token %s leaked %q: %s", tok, needle, data)
			}
		}
	}
	if !strings.Contains(strings.ToLower(logBuf.String()), "capped at level 3") {
		t.Errorf("expected cap warning in logs, got %q", logBuf.String())
	}
	for _, raw := range []string{"tok_holder_other", "tok_holder_case", "tok_holder_host"} {
		if strings.Contains(logBuf.String(), raw) {
			t.Errorf("logs contain raw token %q", raw)
		}
	}

	// Gone drops the sensitive block and reports the withheld marker only to
	// the holder.
	code := 0
	store.MarkGone(time.Now().UTC(), &code, nil)
	gone := readSnapshot(t, holder, StatusURI)
	if gone["level"] != "holder" {
		t.Errorf("gone holder level = %v", gone["level"])
	}
	if _, ok := gone["sensitive"]; ok {
		t.Errorf("gone holder snapshot still has sensitive: %v", gone)
	}
	if gone["withheld_reason"] != "agent_gone" {
		t.Errorf("gone holder withheld_reason = %v", gone["withheld_reason"])
	}
	if w, _ := gone["withheld"].([]any); len(w) != 1 || w[0] != "sensitive" {
		t.Errorf("gone holder withheld = %v", gone["withheld"])
	}
	goneData, _ := json.Marshal(gone)
	if strings.Contains(string(goneData), "Refactoring the parser") || strings.Contains(string(goneData), "issue#123") {
		t.Errorf("gone holder snapshot leaked sensitive content: %s", goneData)
	}

	lower := connectHTTP(t, ts.URL, "tok_runtime", nil)
	goneLower := readSnapshot(t, lower, StatusURI)
	if _, ok := goneLower["sensitive"]; ok {
		t.Errorf("gone lower level saw sensitive: %v", goneLower)
	}
	if _, ok := goneLower["withheld_reason"]; ok {
		t.Errorf("gone lower level saw withheld_reason: %v", goneLower)
	}
	if w, _ := goneLower["withheld"].([]any); len(w) != 0 {
		t.Errorf("gone lower level saw sensitive withheld path: %v", goneLower)
	}
}

type fixedPolicyProvider struct {
	principal policy.Principal
	decision  policy.Decision
}

func (p *fixedPolicyProvider) Authenticate(ctx context.Context, r *policy.Request) (policy.Principal, error) {
	return p.principal, nil
}

func (p *fixedPolicyProvider) Authorize(ctx context.Context, principal policy.Principal, agentID string) (policy.Decision, error) {
	return p.decision, nil
}

func TestBackendLevel4WithoutHolderFlagCappedWithWarning(t *testing.T) {
	agentID := "agent-m3-cap"
	store := m3SensitiveStore(agentID)
	var logBuf lockedBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	provider := &fixedPolicyProvider{
		principal: policy.Principal{ID: "backend-principal", Holder: false},
		decision:  policy.Decision{Level: policy.LevelHolder, Reason: "backend claimed holder"},
	}
	svc, err := New(Config{
		AgentID:  agentID,
		Store:    store,
		Policy:   provider,
		Logger:   logger,
		MaxLevel: policy.LevelHolder,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	ts := httptest.NewServer(svc.Handler())
	defer ts.Close()

	session := connectHTTP(t, ts.URL, "ignored-token", nil)
	snap := readSnapshot(t, session, StatusURI)
	if snap["level"] != "runtime" {
		t.Fatalf("level 4 without holder flag = %v, want runtime (3)", snap["level"])
	}
	if _, ok := snap["sensitive"]; ok {
		t.Errorf("capped decision still exposed sensitive: %v", snap)
	}
	if !strings.Contains(strings.ToLower(logBuf.String()), "capped at level 3") {
		t.Errorf("missing cap warning in logs: %q", logBuf.String())
	}

	// With Holder true the same level-4 decision is granted.
	holderProvider := &fixedPolicyProvider{
		principal: policy.Principal{ID: "backend-principal", Holder: true},
		decision:  policy.Decision{Level: policy.LevelHolder, Reason: "backend named holder"},
	}
	svc2, err := New(Config{
		AgentID:  agentID,
		Store:    store,
		Policy:   holderProvider,
		Logger:   logger,
		MaxLevel: policy.LevelHolder,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc2.Close()
	ts2 := httptest.NewServer(svc2.Handler())
	defer ts2.Close()
	session2 := connectHTTP(t, ts2.URL, "ignored-token", nil)
	snap2 := readSnapshot(t, session2, StatusURI)
	if snap2["level"] != "holder" {
		t.Fatalf("holder decision level = %v, want holder", snap2["level"])
	}
	if _, ok := snap2["sensitive"].(map[string]any); !ok {
		t.Errorf("holder decision missing sensitive block: %v", snap2)
	}
}

func TestStdioHolderLevelRequiresHolderPrincipal(t *testing.T) {
	agentID := "agent-m3-stdio"
	store := m3SensitiveStore(agentID)
	var logBuf lockedBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	svc, err := New(Config{
		AgentID:    agentID,
		Store:      store,
		Policy:     nil,
		Logger:     logger,
		StdioLevel: policy.LevelHolder,
		MaxLevel:   policy.LevelHolder,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	clientInR, clientInW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	serverOutR, serverOutW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldIn, oldOut := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = clientInR, serverOutW
	restored := false
	restore := func() {
		if restored {
			return
		}
		restored = true
		os.Stdin, os.Stdout = oldIn, oldOut
		_ = clientInR.Close()
		_ = clientInW.Close()
		_ = serverOutR.Close()
		_ = serverOutW.Close()
	}
	t.Cleanup(restore)

	serveCtx, cancelServe := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- svc.ServeStdio(serveCtx)
	}()
	client := mcp.NewClient(&mcp.Implementation{Name: "stdio-m3-client", Version: "1"}, nil)
	transport := &mcp.IOTransport{Reader: serverOutR, Writer: clientInW}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("stdio Connect: %v", err)
	}
	defer session.Close()
	snap := readSnapshot(t, session, StatusURI)
	if snap["level"] != "runtime" {
		t.Fatalf("stdio level 4 without holder flag = %v, want runtime (3)", snap["level"])
	}
	if _, ok := snap["sensitive"]; ok {
		t.Errorf("stdio capped level exposed sensitive: %v", snap)
	}
	if !strings.Contains(strings.ToLower(logBuf.String()), "capped at level 3") {
		t.Errorf("stdio cap warning missing from logs: %q", logBuf.String())
	}
	_ = session.Close()
	_ = clientInW.Close()
	_ = serverOutR.Close()
	cancelServe()
	select {
	case <-serveErr:
	case <-time.After(2 * time.Second):
		t.Fatal("ServeStdio did not stop after cancellation")
	}
	restore()
}
