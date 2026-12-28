package mcpserver

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/notifier"
	"github.com/mmini-bot/agentstatus/internal/policy"
)

func m5Policy(t testing.TB, entries []policy.Entry) (*policy.StaticTokens, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tokens.json")
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := policy.NewStaticTokens(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	return p, path
}

func m5Entry(name, token string, level policy.Level, agent string, holderFor []string) policy.Entry {
	now := time.Now().UTC().Truncate(time.Second)
	return policy.NewEntry(name, level, token, []string{agent}, holderFor, now.Add(-time.Hour), now.Add(2*time.Hour))
}

func m5Server(t *testing.T, svc *Service) *httptest.Server {
	t.Helper()
	ts := httptest.NewTLSServer(svc.Handler())
	t.Cleanup(ts.Close)
	return ts
}

func m5Client(t *testing.T, ts *httptest.Server, token string, opts *mcp.ClientOptions, disableSSE bool) *mcp.ClientSession {
	t.Helper()
	if opts == nil {
		opts = &mcp.ClientOptions{}
	}
	base := ts.Client().Transport
	if base == nil {
		base = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "m5-test-client", Version: "1"}, opts)
	transport := &mcp.StreamableClientTransport{
		Endpoint:             ts.URL + MCPPath,
		HTTPClient:           &http.Client{Transport: authRoundTripper{base: base, token: token}},
		DisableStandaloneSSE: disableSSE,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func m5Updates() (chan *mcp.ResourceUpdatedNotificationRequest, *mcp.ClientOptions) {
	ch := make(chan *mcp.ResourceUpdatedNotificationRequest, 16)
	opts := &mcp.ClientOptions{
		ResourceUpdatedHandler: func(ctx context.Context, req *mcp.ResourceUpdatedNotificationRequest) {
			select {
			case ch <- req:
			default:
			}
		},
	}
	return ch, opts
}

func waitUpdate(t *testing.T, ch <-chan *mcp.ResourceUpdatedNotificationRequest, timeout time.Duration) *mcp.ResourceUpdatedNotificationRequest {
	t.Helper()
	select {
	case req := <-ch:
		return req
	case <-time.After(timeout):
		t.Fatal("timed out waiting for resource updated notification")
		return nil
	}
}

func expectNoUpdate(t *testing.T, ch <-chan *mcp.ResourceUpdatedNotificationRequest, wait time.Duration) {
	t.Helper()
	select {
	case req := <-ch:
		t.Fatalf("unexpected resource updated notification: %+v", req)
	case <-time.After(wait):
	}
}

func TestM5SubscribeNotifyUnsubscribeAndVolatile(t *testing.T) {
	store := testStore("agent-m5-sub")
	provider, _ := m5Policy(t, []policy.Entry{
		m5Entry("reader", "tok_m5_reader", policy.LevelRuntime, "agent-m5-sub", nil),
	})
	svc, err := New(Config{
		AgentID: "agent-m5-sub", Store: store, Policy: provider,
		StdioLevel: policy.LevelRuntime, MaxLevel: policy.LevelHolder,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	ts := m5Server(t, svc)
	upd, opts := m5Updates()
	session := m5Client(t, ts, "tok_m5_reader", opts, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	init := session.InitializeResult()
	if init.Capabilities == nil || init.Capabilities.Resources == nil || !init.Capabilities.Resources.Subscribe || init.Capabilities.Resources.ListChanged {
		t.Fatalf("capabilities = %+v, want subscribe true listChanged false", init.Capabilities)
	}
	// No notification at subscribe time.
	if err := session.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	expectNoUpdate(t, upd, 200*time.Millisecond)

	// A visible runtime change produces a notification with no _meta marker.
	store.SetRuntimeInfo(endpoint.Runtime{Model: "model-v2"})
	req := waitUpdate(t, upd, 2*time.Second)
	if req.Params.URI != StatusURI {
		t.Fatalf("notification URI = %q", req.Params.URI)
	}
	if len(req.Params.Meta) != 0 {
		t.Fatalf("normal update carried _meta: %#v", req.Params.Meta)
	}
	snap := readSnapshot(t, session, StatusURI)
	if rt, _ := snap["runtime"].(map[string]any); rt["model"] != "model-v2" {
		t.Fatalf("read after notification runtime = %v", snap["runtime"])
	}

	// Volatile-only changes do not notify.
	now := time.Now().UTC()
	store.SetRuntimeInfo(endpoint.Runtime{RSSBytes: 123456789})
	store.Heartbeat(endpoint.Heartbeat{At: now, State: endpoint.ReportedBusy, RSSBytes: 987654321})
	expectNoUpdate(t, upd, 300*time.Millisecond)

	// Unsubscribe stops notifications.
	if err := session.Unsubscribe(ctx, &mcp.UnsubscribeParams{URI: StatusURI}); err != nil {
		t.Fatalf("Unsubscribe: %v", err)
	}
	store.SetRuntimeInfo(endpoint.Runtime{Model: "model-v3"})
	expectNoUpdate(t, upd, 300*time.Millisecond)
}

func TestM5F23SubscribeOtherURINotFound(t *testing.T) {
	store := testStore("agent-m5-uri")
	provider, _ := m5Policy(t, []policy.Entry{
		m5Entry("reader", "tok_m5_uri", policy.LevelProgress, "agent-m5-uri", nil),
	})
	svc, err := New(Config{AgentID: "agent-m5-uri", Store: store, Policy: provider})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	ts := m5Server(t, svc)
	session := m5Client(t, ts, "tok_m5_uri", nil, true)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = session.Subscribe(ctx, &mcp.SubscribeParams{URI: "status://other"})
	if err == nil {
		t.Fatal("subscribe to another URI succeeded")
	}
	if !strings.Contains(err.Error(), "-32002") && !strings.Contains(strings.ToLower(err.Error()), "not found") {
		t.Fatalf("subscribe other URI error = %v, want resource not found -32002", err)
	}
	// A valid URI still works and no stale state blocks it.
	if err := session.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		t.Fatalf("valid subscribe after refused URI: %v", err)
	}
}

func TestM5F15LevelZeroRefusalMatchesRead(t *testing.T) {
	store := testStore("agent-m5-l0")
	provider, _ := m5Policy(t, []policy.Entry{
		m5Entry("zero", "tok_m5_l0", policy.LevelNone, "agent-m5-l0", nil),
	})
	svc, err := New(Config{AgentID: "agent-m5-l0", Store: store, Policy: provider})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	ts := m5Server(t, svc)
	session := m5Client(t, ts, "tok_m5_l0", nil, true)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, readErr := session.ReadResource(ctx, &mcp.ReadResourceParams{URI: StatusURI})
	subErr := session.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI})
	if readErr == nil || subErr == nil {
		t.Fatalf("level 0 readErr=%v subErr=%v, want both refused", readErr, subErr)
	}
	readMsg := strings.TrimPrefix(readErr.Error(), `calling "resources/read": `)
	subMsg := strings.TrimPrefix(subErr.Error(), `calling "resources/subscribe": `)
	if readMsg != subMsg {
		t.Fatalf("level 0 subscribe error %q differs from read error %q", readMsg, readMsg)
	}
	if strings.Contains(subErr.Error(), "agent-m5-l0") {
		t.Fatalf("level 0 refusal leaked agent id: %v", subErr)
	}
	// Raw protocol comparison: subscribe and read refusals are byte-for-byte
	// identical, so subscribe cannot act as an existence oracle.
	readReq := `{"jsonrpc":"2.0","id":77,"method":"resources/read","params":{"uri":"status://self"}}`
	subReq := `{"jsonrpc":"2.0","id":77,"method":"resources/subscribe","params":{"uri":"status://self"}}`
	_, readBody := rawMCPPost(t, ts, "tok_m5_l0", session.ID(), readReq)
	_, subBody := rawMCPPost(t, ts, "tok_m5_l0", session.ID(), subReq)
	if !bytes.Equal(readBody, subBody) {
		t.Fatalf("level 0 subscribe refusal %q differs from read refusal %q", subBody, readBody)
	}
}

func TestM5F16LimitsPerPrincipalAndEndpoint(t *testing.T) {
	store := testStore("agent-m5-limits")
	provider, _ := m5Policy(t, []policy.Entry{
		m5Entry("alice", "tok_m5_alice", policy.LevelProgress, "agent-m5-limits", nil),
		m5Entry("bob", "tok_m5_bob", policy.LevelProgress, "agent-m5-limits", nil),
		m5Entry("carol", "tok_m5_carol", policy.LevelProgress, "agent-m5-limits", nil),
	})
	svc, err := New(Config{
		AgentID: "agent-m5-limits", Store: store, Policy: provider,
		MaxSubscriptionsPerPrincipal: 1, MaxSubscriptionsPerEndpoint: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	ts := m5Server(t, svc)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	a1 := m5Client(t, ts, "tok_m5_alice", nil, true)
	if err := a1.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		t.Fatalf("alice first subscribe: %v", err)
	}
	a2 := m5Client(t, ts, "tok_m5_alice", nil, true)
	subReq := `{"jsonrpc":"2.0","id":51,"method":"resources/subscribe","params":{"uri":"status://self"}}`
	resp, body := rawMCPPost(t, ts, "tok_m5_alice", a2.ID(), subReq)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("alice second subscribe status = %d, want 200 for JSON-RPC error", resp.StatusCode)
	}
	if code, msg := decodeRPCError(t, body); code != -32000 || msg != "subscription limit reached" {
		t.Fatalf("alice second subscribe error = (%d,%q), want (-32000, subscription limit reached)", code, msg)
	}
	b := m5Client(t, ts, "tok_m5_bob", nil, true)
	if err := b.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		t.Fatalf("bob subscribe: %v", err)
	}
	c := m5Client(t, ts, "tok_m5_carol", nil, true)
	resp, body = rawMCPPost(t, ts, "tok_m5_carol", c.ID(), subReq)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("endpoint cap subscribe status = %d, want 200 for JSON-RPC error", resp.StatusCode)
	}
	if code, msg := decodeRPCError(t, body); code != -32000 || msg != "subscription limit reached" {
		t.Fatalf("endpoint cap error = (%d,%q), want (-32000, subscription limit reached)", code, msg)
	}
	// Removing one subscription frees the endpoint slot and does not leave
	// state for the refused session.
	if err := b.Unsubscribe(ctx, &mcp.UnsubscribeParams{URI: StatusURI}); err != nil {
		t.Fatal(err)
	}
	if err := c.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		t.Fatalf("carol subscribe after endpoint slot freed: %v", err)
	}
	// Removing alice's first subscription frees her per-principal slot; the
	// earlier refused second session can now subscribe, proving the refusal
	// created no subscription or accounting state.
	if err := a1.Unsubscribe(ctx, &mcp.UnsubscribeParams{URI: StatusURI}); err != nil {
		t.Fatal(err)
	}
	if err := a2.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		t.Fatalf("alice second session subscribe after slot freed: %v", err)
	}
}

func TestM5F14SessionBindingRejectsOtherPrincipalGET(t *testing.T) {
	store := testStore("agent-m5-bind")
	provider, _ := m5Policy(t, []policy.Entry{
		m5Entry("alice", "tok_m5_bind_a", policy.LevelProgress, "agent-m5-bind", nil),
		m5Entry("bob", "tok_m5_bind_b", policy.LevelProgress, "agent-m5-bind", nil),
	})
	svc, err := New(Config{AgentID: "agent-m5-bind", Store: store, Policy: provider})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	ts := m5Server(t, svc)
	alice := m5Client(t, ts, "tok_m5_bind_a", nil, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := alice.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		t.Fatal(err)
	}
	sid := alice.ID()
	if sid == "" {
		t.Fatal("no session ID")
	}
	// Bob's GET for Alice's session is 404.
	req, err := http.NewRequest(http.MethodGet, ts.URL+MCPPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Mcp-Session-Id", sid)
	req.Header.Set("Authorization", "Bearer tok_m5_bind_b")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-principal GET status = %d body=%q, want 404", resp.StatusCode, body)
	}
	// Bob's POST on Alice's session is also 404.
	bodyReq, _ := http.NewRequest(http.MethodPost, ts.URL+MCPPath, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"status://self"}}`))
	bodyReq.Header.Set("Content-Type", "application/json")
	bodyReq.Header.Set("Accept", "application/json, text/event-stream")
	bodyReq.Header.Set("Mcp-Session-Id", sid)
	bodyReq.Header.Set("Authorization", "Bearer tok_m5_bind_b")
	resp2, err := ts.Client().Do(bodyReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-principal POST status = %d, want 404", resp2.StatusCode)
	}
	// Alice remains usable.
	_ = readSnapshot(t, alice, StatusURI)
}

func TestM5F18NoStreamSkipsNotificationsAndReconnectResumes(t *testing.T) {
	start := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	clock := notifier.NewFakeClock(start)
	store := endpoint.NewStore(endpoint.Config{
		AgentID: "agent-m5-stream",
		Now:     func() time.Time { return clock.Now().UTC() },
	})
	store.SetProcess(4242, "start-1", start)
	store.ObserveProcess(endpoint.ProcessObservationAlive, "start-1", start)
	store.SetRuntimeInfo(endpoint.Runtime{
		Harness:        "generic-wrapper",
		HarnessVersion: "0.1.0",
		Host:           "test-host",
	})
	store.Heartbeat(endpoint.Heartbeat{
		At:              start,
		State:           endpoint.ReportedBusy,
		LastOutputAt:    start,
		LastCPUChangeAt: start,
		RSSBytes:        4096,
	})
	entry := policy.NewEntry("reader", policy.LevelRuntime, "tok_m5_stream",
		[]string{"agent-m5-stream"}, nil, start.Add(-30*24*time.Hour), start.Add(30*24*time.Hour))
	provider, _ := m5Policy(t, []policy.Entry{entry})
	svc, err := New(Config{
		AgentID: "agent-m5-stream", Store: store, Policy: provider,
		Clock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	ts := m5Server(t, svc)
	session := m5Client(t, ts, "tok_m5_stream", nil, true)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := session.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		t.Fatal(err)
	}
	// Simulate a 5-minute reconnect gap through the notifier's own clock.
	// Each change is spaced past the coalescing interval so it is a real
	// delivery opportunity; no stream is open, so every opportunity must be
	// skipped without retaining a slot or buffered event.
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	enqueuedBefore := svc.delivery.enqueued.Load()
	skippedBefore := svc.delivery.skipped.Load()
	const iterations = 60
	for i := 0; i < iterations; i++ {
		beforeEnqueue := svc.delivery.enqueued.Load()
		clock.Advance(5 * time.Second)
		store.SetProgress(endpoint.Progress{Phase: fmt.Sprintf("gap-%d", i)})
		deadline := time.Now().Add(2 * time.Second)
		for {
			if err := svc.notifier.Sync(ctx); err != nil {
				t.Fatal(err)
			}
			svc.delivery.mu.Lock()
			drained := len(svc.delivery.slots) == 0
			svc.delivery.mu.Unlock()
			if svc.delivery.enqueued.Load() > beforeEnqueue && drained {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("iteration %d: no delivery opportunity processed", i)
			}
			time.Sleep(time.Millisecond)
		}
	}
	if got := svc.delivery.enqueued.Load() - enqueuedBefore; got < iterations {
		t.Fatalf("notifier delivery opportunities = %d, want at least %d", got, iterations)
	}
	if got := svc.delivery.skipped.Load() - skippedBefore; got < iterations {
		t.Fatalf("skipped no-stream deliveries = %d, want at least %d", got, iterations)
	}
	svc.delivery.mu.Lock()
	pendingSlots := len(svc.delivery.slots)
	svc.delivery.mu.Unlock()
	if pendingSlots != 0 {
		t.Fatalf("delivery slots retained while stream closed: %d", pendingSlots)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	if growth := int64(after.HeapAlloc) - int64(before.HeapAlloc); growth > 256*1024 {
		t.Fatalf("heap grew by %d bytes during 5-minute no-stream gap", growth)
	}

	// Open the standalone GET stream: no stale event arrives.
	getCtx, cancelGet := context.WithCancel(context.Background())
	defer cancelGet()
	req, _ := http.NewRequestWithContext(getCtx, http.MethodGet, ts.URL+MCPPath, nil)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Mcp-Session-Id", session.ID())
	req.Header.Set("Authorization", "Bearer tok_m5_stream")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("GET stream: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET status = %d", resp.StatusCode)
	}
	reader := bufio.NewReader(resp.Body)
	if line, err := reader.ReadString('\n'); err != nil || !strings.HasPrefix(line, ":") {
		t.Fatalf("first SSE line = %q err=%v", line, err)
	}
	events := make(chan string, 4)
	go func() {
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasPrefix(line, "data:") {
				events <- line
			}
		}
	}()
	select {
	case ev := <-events:
		t.Fatalf("buffered notification arrived after reconnect: %q", ev)
	case <-time.After(150 * time.Millisecond):
	}
	// A new change after reconnect is delivered.
	clock.Advance(5 * time.Second)
	store.SetRuntimeInfo(endpoint.Runtime{Model: "post-reconnect-model"})
	select {
	case ev := <-events:
		if !strings.Contains(ev, "notifications/resources/updated") {
			t.Fatalf("post-reconnect event = %q", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no notification after reconnect")
	}
	snap := readSnapshot(t, session, StatusURI)
	if rt, _ := snap["runtime"].(map[string]any); rt["model"] != "post-reconnect-model" {
		t.Fatalf("snapshot after reconnect runtime = %v", snap["runtime"])
	}
}

func TestM5F19IdleTimeoutAndOpenStreamActivity(t *testing.T) {
	store := testStore("agent-m5-idle")
	provider, _ := m5Policy(t, []policy.Entry{
		m5Entry("reader", "tok_m5_idle", policy.LevelProgress, "agent-m5-idle", nil),
	})
	svc, err := New(Config{
		AgentID: "agent-m5-idle", Store: store, Policy: provider,
		IdleSessionTimeout:           150 * time.Millisecond,
		MaxSubscriptionsPerPrincipal: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	ts := m5Server(t, svc)

	// No open stream, no requests: session reclaimed at idle timeout, and its
	// subscription accounting is cleaned up.
	idle := m5Client(t, ts, "tok_m5_idle", nil, true)
	idleID := idle.ID()
	idleCtx, cancelIdle := context.WithTimeout(context.Background(), 2*time.Second)
	if err := idle.Subscribe(idleCtx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		cancelIdle()
		t.Fatalf("idle subscribe: %v", err)
	}
	cancelIdle()
	time.Sleep(350 * time.Millisecond)
	req, _ := http.NewRequest(http.MethodGet, ts.URL+MCPPath, nil)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Mcp-Session-Id", idleID)
	req.Header.Set("Authorization", "Bearer tok_m5_idle")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("idle session GET status = %d, want 404", resp.StatusCode)
	}
	// With a per-principal cap of 1, a new session can subscribe only if the
	// expired session's subscription accounting was released.
	active := m5Client(t, ts, "tok_m5_idle", nil, false)
	activeCtx, cancelActive := context.WithTimeout(context.Background(), 2*time.Second)
	if err := active.Subscribe(activeCtx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		cancelActive()
		t.Fatalf("subscribe after idle cleanup: %v", err)
	}
	cancelActive()
	// An open SSE stream counts as activity and keeps the session alive.
	time.Sleep(300 * time.Millisecond)
	_ = readSnapshot(t, active, StatusURI)
}

func TestM5F20RestartOldSessionGets404AndResubscribeWorks(t *testing.T) {
	store := testStore("agent-m5-restart")
	provider, _ := m5Policy(t, []policy.Entry{
		m5Entry("reader", "tok_m5_restart", policy.LevelRuntime, "agent-m5-restart", nil),
	})
	svc1, err := New(Config{AgentID: "agent-m5-restart", Store: store, Policy: provider})
	if err != nil {
		t.Fatal(err)
	}
	ts1 := httptest.NewTLSServer(svc1.Handler())
	sessionCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "restart-client", Version: "1"}, nil)
	transport := &mcp.StreamableClientTransport{
		Endpoint:   ts1.URL + MCPPath,
		HTTPClient: &http.Client{Transport: authRoundTripper{base: ts1.Client().Transport, token: "tok_m5_restart"}},
	}
	s1, err := client.Connect(sessionCtx, transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s1.Subscribe(sessionCtx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		t.Fatal(err)
	}
	oldID := s1.ID()
	_ = s1.Close()
	svc1.Close()
	ts1.Close()

	svc2, err := New(Config{AgentID: "agent-m5-restart", Store: store, Policy: provider})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc2.Close)
	ts2 := m5Server(t, svc2)
	req, _ := http.NewRequest(http.MethodGet, ts2.URL+MCPPath, nil)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Mcp-Session-Id", oldID)
	req.Header.Set("Authorization", "Bearer tok_m5_restart")
	resp, err := ts2.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("old session on restarted endpoint status = %d, want 404", resp.StatusCode)
	}
	upd, opts := m5Updates()
	s2 := m5Client(t, ts2, "tok_m5_restart", opts, false)
	if err := s2.Subscribe(sessionCtx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		t.Fatalf("resubscribe after restart: %v", err)
	}
	store.SetRuntimeInfo(endpoint.Runtime{Model: "after-restart"})
	waitUpdate(t, upd, 2*time.Second)
}

func TestM5F21HolderNotifiedWhenAgentGone(t *testing.T) {
	store := testStore("agent-m5-holder")
	if res := store.SetConversationSummary("safe summary text"); res != endpoint.IngestAccepted {
		t.Fatalf("summary ingest = %v", res)
	}
	provider, _ := m5Policy(t, []policy.Entry{
		m5Entry("holder", "tok_m5_holder", policy.LevelHolder, "agent-m5-holder", []string{"agent-m5-holder"}),
	})
	svc, err := New(Config{AgentID: "agent-m5-holder", Store: store, Policy: provider})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	ts := m5Server(t, svc)
	upd, opts := m5Updates()
	session := m5Client(t, ts, "tok_m5_holder", opts, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := session.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		t.Fatal(err)
	}
	before := readSnapshot(t, session, StatusURI)
	if _, ok := before["sensitive"]; !ok {
		t.Fatalf("holder initial snapshot missing sensitive: %v", before)
	}
	store.MarkGone(time.Now().UTC(), nil, nil)
	waitUpdate(t, upd, 2*time.Second)
	after := readSnapshot(t, session, StatusURI)
	if _, ok := after["sensitive"]; ok {
		t.Fatalf("gone snapshot still has sensitive: %v", after)
	}
	withheld, _ := after["withheld"].([]any)
	found := false
	for _, v := range withheld {
		if v == "sensitive" {
			found = true
		}
	}
	if !found || after["withheld_reason"] != "agent_gone" {
		t.Fatalf("gone snapshot withheld=%v reason=%v", after["withheld"], after["withheld_reason"])
	}
}

func TestM5StaticDeletionClosesWithMarkerAndGrace(t *testing.T) {
	store := testStore("agent-m5-close")
	entry := m5Entry("reader", "tok_m5_close", policy.LevelProgress, "agent-m5-close", nil)
	provider, path := m5Policy(t, []policy.Entry{entry})
	svc, err := New(Config{
		AgentID:    "agent-m5-close",
		Store:      store,
		Policy:     provider,
		CloseGrace: 150 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	ts := m5Server(t, svc)
	upd, opts := m5Updates()
	session := m5Client(t, ts, "tok_m5_close", opts, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := session.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		t.Fatal(err)
	}
	// Delete the token entry and reload: policy generation increments and the
	// notifier re-authorizes to level 0.
	other := m5Entry("other", "tok_m5_other", policy.LevelProgress, "agent-m5-close", nil)
	writePolicyFileAt(t, path, []policy.Entry{other})
	if err := provider.Reload(); err != nil {
		t.Fatal(err)
	}
	req := waitUpdate(t, upd, 2*time.Second)
	marker, _ := req.Params.Meta["agentstatus/subscription"].(string)
	if marker != "closed" {
		t.Fatalf("closing marker = %#v, want agentstatus/subscription=closed", req.Params.Meta)
	}
	if len(req.Params.Meta) != 1 {
		t.Fatalf("closing _meta contains extra fields (reason must not be sent): %#v", req.Params.Meta)
	}
	// After grace the session is closed: old session id gets 404.
	deadline := time.Now().Add(2 * time.Second)
	for {
		req2, _ := http.NewRequest(http.MethodGet, ts.URL+MCPPath, nil)
		req2.Header.Set("Accept", "text/event-stream")
		req2.Header.Set("Mcp-Session-Id", session.ID())
		req2.Header.Set("Authorization", "Bearer tok_m5_close")
		resp, err := ts.Client().Do(req2)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusNotFound {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("session was not closed after grace period")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestM5SlowConsumerClosedAndHealthyUnaffected(t *testing.T) {
	store := testStore("agent-m5-slow")
	provider, _ := m5Policy(t, []policy.Entry{
		m5Entry("slow", "tok_m5_slow", policy.LevelRuntime, "agent-m5-slow", nil),
		m5Entry("healthy", "tok_m5_healthy", policy.LevelRuntime, "agent-m5-slow", nil),
	})
	svc, err := New(Config{
		AgentID:                      "agent-m5-slow",
		Store:                        store,
		Policy:                       provider,
		MaxSendBlock:                 150 * time.Millisecond,
		SubscriptionMinInterval:      time.Second,
		MaxSubscriptionsPerPrincipal: 64,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	var slowID atomic.Value
	slowID.Store("")
	slowWriterCh := make(chan *m5ControlledWriter, 1)
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && slowID.Load().(string) != "" && r.Header.Get("Mcp-Session-Id") == slowID.Load().(string) {
			cw := newControlledWriter(w, 1, nil)
			select {
			case slowWriterCh <- cw:
			default:
			}
			w = cw
		}
		svc.Handler().ServeHTTP(w, r)
	})
	ts := httptest.NewTLSServer(wrapped)
	t.Cleanup(func() { ts.Close() })
	slowHTTP := &http.Client{Transport: authRoundTripper{base: ts.Client().Transport, token: "tok_m5_slow"}}

	// 50 healthy subscribers must all be notified within 1s while the stalled
	// subscriber blocks its transport write.
	const healthyCount = 50
	healthyUpdates := make([]chan *mcp.ResourceUpdatedNotificationRequest, healthyCount)
	for i := 0; i < healthyCount; i++ {
		ch, opts := m5Updates()
		healthyUpdates[i] = ch
		s := m5Client(t, ts, "tok_m5_healthy", opts, false)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := s.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
			cancel()
			t.Fatalf("healthy %d subscribe: %v", i, err)
		}
		cancel()
	}
	slow := m5Client(t, ts, "tok_m5_slow", nil, true)
	slowID.Store(slow.ID())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := slow.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		t.Fatal(err)
	}
	getCtx, cancelGet := context.WithCancel(context.Background())
	defer cancelGet()
	req, _ := http.NewRequestWithContext(getCtx, http.MethodGet, ts.URL+MCPPath, nil)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Mcp-Session-Id", slow.ID())
	req.Header.Set("Authorization", "Bearer tok_m5_slow")
	resp, err := slowHTTP.Do(req)
	if err != nil {
		t.Fatalf("slow GET: %v", err)
	}
	defer resp.Body.Close()
	if _, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil {
		t.Fatalf("slow initial comment: %v", err)
	}
	var slowWriter *m5ControlledWriter
	select {
	case slowWriter = <-slowWriterCh:
	case <-time.After(time.Second):
		t.Fatal("slow writer was not installed")
	}
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	store.SetRuntimeInfo(endpoint.Runtime{Model: "slow-change"})
	deadline := time.After(time.Second)
	for i, ch := range healthyUpdates {
		select {
		case <-ch:
		case <-deadline:
			t.Fatalf("healthy subscriber %d was not notified within 1s while slow client blocked", i)
		}
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("healthy subscribers latency %v > 1s", elapsed)
	}
	select {
	case <-slowWriter.started:
	case <-time.After(2 * time.Second):
		t.Fatal("slow stream writer never blocked")
	}
	// The timeout interrupts the transport write without any manual release.
	select {
	case <-slowWriter.done:
	case <-time.After(2 * time.Second):
		t.Fatal("slow transport write was not interrupted by max send block")
	}
	// After max send block the slow session is closed.
	closedDeadline := time.Now().Add(2 * time.Second)
	closed := false
	for time.Now().Before(closedDeadline) {
		checkCtx, cancelCheck := context.WithTimeout(context.Background(), 300*time.Millisecond)
		r2, _ := http.NewRequestWithContext(checkCtx, http.MethodGet, ts.URL+MCPPath, nil)
		r2.Header.Set("Accept", "text/event-stream")
		r2.Header.Set("Mcp-Session-Id", slow.ID())
		r2.Header.Set("Authorization", "Bearer tok_m5_slow")
		resp2, err := slowHTTP.Do(r2)
		cancelCheck()
		if err == nil {
			_ = resp2.Body.Close()
			if resp2.StatusCode == http.StatusNotFound {
				closed = true
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !closed {
		t.Fatal("slow consumer session was not closed after max send block")
	}
	_ = getCtx
}

func TestM5F16SessionCapRefusesInitializeWith503(t *testing.T) {
	store := testStore("agent-m5-cap")
	provider, _ := m5Policy(t, []policy.Entry{
		m5Entry("reader", "tok_m5_cap", policy.LevelProgress, "agent-m5-cap", nil),
	})
	svc, err := New(Config{
		AgentID: "agent-m5-cap", Store: store, Policy: provider,
		MaxSessions: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	ts := m5Server(t, svc)
	first := m5Client(t, ts, "tok_m5_cap", nil, true)
	_ = first

	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"raw","version":"1"}}}`
	postInit := func() *http.Response {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+MCPPath, strings.NewReader(initBody))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer tok_m5_cap")
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	resp := postInit()
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("initialize at session cap status = %d, want 503", resp.StatusCode)
	}
	if got := resp.Header.Get("Retry-After"); got != "5" {
		t.Fatalf("Retry-After = %q, want 5", got)
	}
	// Closing the first session frees the slot.
	_ = first.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		resp = postInit()
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("session cap slot was not released after disconnect")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestM5StdioSubscribeNotify(t *testing.T) {
	store := testStore("agent-m5-stdio")
	svc, err := New(Config{
		AgentID: "agent-m5-stdio", Store: store,
		StdioLevel: policy.LevelRuntime, MaxLevel: policy.LevelRuntime,
	})
	if err != nil {
		t.Fatal(err)
	}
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
	go func() { serveErr <- svc.ServeStdio(serveCtx) }()

	updates, opts := m5Updates()
	client := mcp.NewClient(&mcp.Implementation{Name: "m5-stdio-client", Version: "1"}, opts)
	transport := &mcp.IOTransport{Reader: serverOutR, Writer: clientInW}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("stdio Connect: %v", err)
	}
	if err := session.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		t.Fatalf("stdio Subscribe: %v", err)
	}
	expectNoUpdate(t, updates, 100*time.Millisecond)
	store.SetProgress(endpoint.Progress{Phase: "stdio-change"})
	req := waitUpdate(t, updates, 2*time.Second)
	if req.Params.URI != StatusURI {
		t.Fatalf("stdio notification URI = %q", req.Params.URI)
	}
	_ = session.Close()
	_ = clientInW.Close()
	cancelServe()
	select {
	case <-serveErr:
	case <-time.After(2 * time.Second):
		t.Fatal("ServeStdio did not stop")
	}
	svc.Close()
	restore()
}

func TestM5RosterTLSSubscribeAndSessionBinding(t *testing.T) {
	provider, ids, aud, fixedNow := newRosterHTTPFixture(t)
	store := testStore("agent-build")
	svc, err := New(Config{
		AgentID: "agent-build", Store: store, Policy: provider,
		StdioLevel: policy.LevelRuntime, MaxLevel: policy.LevelHolder,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	ts := m5Server(t, svc)
	var counter atomic.Uint64
	rt := &rosterSigningRoundTripper{base: ts.Client().Transport, id: ids["level2"], audience: aud, now: fixedNow, counter: &counter}
	updates, opts := m5Updates()
	client := mcp.NewClient(&mcp.Implementation{Name: "m5-roster-client", Version: "1"}, opts)
	transport := &mcp.StreamableClientTransport{
		Endpoint:   ts.URL + MCPPath,
		HTTPClient: &http.Client{Transport: rt},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("roster TLS Connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	if err := session.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		t.Fatalf("roster Subscribe: %v", err)
	}
	store.SetProgress(endpoint.Progress{Phase: "roster-change"})
	waitUpdate(t, updates, 2*time.Second)

	// A different signed principal (node-b) replaying node-c's session id on
	// GET gets 404.
	rtB := &rosterSigningRoundTripper{base: ts.Client().Transport, id: ids["level3"], audience: aud, now: fixedNow, counter: &counter}
	req, _ := http.NewRequest(http.MethodGet, ts.URL+MCPPath, nil)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Mcp-Session-Id", session.ID())
	resp, err := (&http.Client{Transport: rtB}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-principal roster GET status = %d, want 404", resp.StatusCode)
	}
	// Cross-principal DELETE is also hidden as 404.
	reqDel, _ := http.NewRequest(http.MethodDelete, ts.URL+MCPPath, nil)
	reqDel.Header.Set("Mcp-Session-Id", session.ID())
	respDel, err := (&http.Client{Transport: rtB}).Do(reqDel)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, respDel.Body)
	_ = respDel.Body.Close()
	if respDel.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-principal roster DELETE status = %d, want 404", respDel.StatusCode)
	}
	// Same principal using a different roster credential is allowed.
	rtSame := &rosterSigningRoundTripper{base: ts.Client().Transport, id: ids["level2-alt"], audience: aud, now: fixedNow, counter: &counter}
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+MCPPath, strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"resources/read","params":{"uri":"status://self"}}`))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("Accept", "application/json, text/event-stream")
	req2.Header.Set("Mcp-Session-Id", session.ID())
	resp2, err := (&http.Client{Transport: rtSame}).Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("same principal different credential POST status = %d, want 200", resp2.StatusCode)
	}
	// The existing subscription keeps working with the new credential.
	store.SetProgress(endpoint.Progress{Phase: "roster-change-after-alt-cred"})
	waitUpdate(t, updates, 2*time.Second)
}
