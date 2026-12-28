package mcpserver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/policy"
)

func testStore(agentID string) *endpoint.Store {
	now := time.Now().UTC().Truncate(time.Second)
	store := endpoint.NewStore(endpoint.Config{AgentID: agentID})
	store.SetProcess(4242, "start-1", now)
	store.ObserveProcess(endpoint.ProcessObservationAlive, "start-1", now)
	store.SetRuntimeInfo(endpoint.Runtime{
		Harness:        "generic-wrapper",
		HarnessVersion: "0.1.0",
		Host:           "test-host",
	})
	store.Heartbeat(endpoint.Heartbeat{
		At:              now,
		State:           endpoint.ReportedBusy,
		LastOutputAt:    now,
		LastCPUChangeAt: now,
		RSSBytes:        4096,
	})
	return store
}

func writePolicyFile(t *testing.T, entries []policy.Entry) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tokens.json")
	writePolicyFileAt(t, path, entries)
	return path
}

func writePolicyFileAt(t *testing.T, path string, entries []policy.Entry) {
	t.Helper()
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func testService(t *testing.T, store *endpoint.Store, provider policy.PolicyProvider, level policy.Level) *Service {
	t.Helper()
	svc, err := New(Config{
		AgentID:    store.AgentID(),
		Store:      store,
		Policy:     provider,
		StdioLevel: level,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	return svc
}

type authRoundTripper struct {
	base  http.RoundTripper
	token string
}

func (a authRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	if a.token != "" {
		clone.Header.Set("Authorization", "Bearer "+a.token)
	}
	base := a.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(clone)
}

type switchableAuthRoundTripper struct {
	base http.RoundTripper
	mu   sync.Mutex
	tok  string
}

func (a *switchableAuthRoundTripper) SetToken(token string) {
	a.mu.Lock()
	a.tok = token
	a.mu.Unlock()
}

func (a *switchableAuthRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	a.mu.Lock()
	token := a.tok
	a.mu.Unlock()
	clone := r.Clone(r.Context())
	if token != "" {
		clone.Header.Set("Authorization", "Bearer "+token)
	}
	base := a.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(clone)
}

func connectHTTP(t *testing.T, url string, token string, opts *mcp.ClientOptions) *mcp.ClientSession {
	t.Helper()
	if opts == nil {
		opts = &mcp.ClientOptions{}
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1"}, opts)
	transport := &mcp.StreamableClientTransport{
		Endpoint:             url + "/mcp",
		HTTPClient:           &http.Client{Transport: authRoundTripper{token: token}},
		DisableStandaloneSSE: true,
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

func readSnapshot(t *testing.T, session *mcp.ClientSession, uri string) map[string]any {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := session.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri})
	if err != nil {
		t.Fatalf("ReadResource: %v", err)
	}
	if len(res.Contents) != 1 {
		t.Fatalf("expected 1 content, got %d", len(res.Contents))
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(res.Contents[0].Text), &m); err != nil {
		t.Fatalf("snapshot JSON: %v; text=%q", err, res.Contents[0].Text)
	}
	return m
}

func callToolJSON(t *testing.T, session *mcp.ClientSession, name string, args any) map[string]any {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("CallTool %s: %v", name, err)
	}
	if len(res.Content) == 0 {
		t.Fatalf("CallTool %s returned no content", name)
	}
	text, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("CallTool %s content type %T", name, res.Content[0])
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(text.Text), &m); err != nil {
		t.Fatalf("CallTool %s JSON: %v; text=%q", name, err, text.Text)
	}
	return m
}

func TestValidateLoopbackListenAddr(t *testing.T) {
	for input, want := range map[string]string{
		"127.0.0.1:0":    "127.0.0.1:0",
		"127.0.0.1:8080": "127.0.0.1:8080",
		"localhost:0":    "127.0.0.1:0",
		"LOCALHOST:80":   "127.0.0.1:80",
		"[::1]:0":        "[::1]:0",
	} {
		got, err := ValidateLoopbackListenAddr(input)
		if err != nil {
			t.Errorf("%q should be allowed: %v", input, err)
			continue
		}
		if got != want {
			t.Errorf("ValidateLoopbackListenAddr(%q) = %q, want %q", input, got, want)
		}
	}
	for _, bad := range []string{"0.0.0.0:0", ":0", "192.168.1.10:8080", "example.com:80", "127.0.0.1", "localhost:abc", "127.0.0.1:-1"} {
		if _, err := ValidateLoopbackListenAddr(bad); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := VerifyLoopbackListenerAddr(ln.Addr()); err != nil {
		t.Errorf("actual loopback listener rejected: %v", err)
	}
	if err := VerifyLoopbackListenerAddr(&net.TCPAddr{IP: net.ParseIP("0.0.0.0"), Port: 80}); err == nil {
		t.Error("unspecified listener address should be rejected")
	}
}

func TestHTTPHardeningAndBearerAuth(t *testing.T) {
	store := testStore("agent-1")
	now := time.Now().UTC().Truncate(time.Second)
	token := "ast_very_secret_token"
	entry := policy.NewEntry("alice", policy.LevelProgress, token, []string{"agent-1"}, nil, now.Add(-time.Hour), now.Add(time.Hour))
	path := writePolicyFile(t, []policy.Entry{entry})
	provider, err := policy.NewStaticTokens(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc := testService(t, store, provider, policy.LevelProgress)
	ts := httptest.NewServer(svc.Handler())
	t.Cleanup(ts.Close)

	initBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`)
	do := func(method, target, host, origin, auth string, body []byte) *http.Response {
		req, err := http.NewRequest(method, ts.URL+target, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	// Missing bearer token is rejected when a token file is configured.
	resp := do(http.MethodPost, "/mcp", "127.0.0.1:1234", "", "", initBody)
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("missing bearer token status = %d, want 401", resp.StatusCode)
	}
	if got := resp.Header.Get("WWW-Authenticate"); got != "Bearer" {
		t.Errorf("WWW-Authenticate = %q", got)
	}
	// Wrong bearer token is rejected.
	resp = do(http.MethodPost, "/mcp", "127.0.0.1:1234", "", "Bearer wrong", initBody)
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("wrong bearer token status = %d, want 401", resp.StatusCode)
	}
	// Invalid Host header is rejected.
	resp = do(http.MethodPost, "/mcp", "evil.example", "", "Bearer "+token, initBody)
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("invalid Host status = %d, want 403", resp.StatusCode)
	}
	// Invalid Origin header is rejected.
	resp = do(http.MethodPost, "/mcp", "127.0.0.1:1234", "http://evil.example", "Bearer "+token, initBody)
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("invalid Origin status = %d, want 403", resp.StatusCode)
	}
	// Valid Origin (even a different loopback port) is not rejected by Origin
	// validation; it still needs credentials.
	resp = do(http.MethodPost, "/mcp", "127.0.0.1:1234", "http://127.0.0.1:9999", "", initBody)
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		t.Errorf("loopback Origin should not be forbidden")
	}
	// Unknown path is 404.
	resp = do(http.MethodPost, "/other", "127.0.0.1:1234", "", "Bearer "+token, initBody)
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown path status = %d, want 404", resp.StatusCode)
	}
}

func TestHTTPRequestBodyReadTimeout(t *testing.T) {
	store := testStore("agent-body-timeout")
	svc, err := New(Config{
		AgentID:                store.AgentID(),
		Store:                  store,
		RequestBodyReadTimeout: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	ts := httptest.NewServer(svc.Handler())
	t.Cleanup(ts.Close)

	addr := strings.TrimPrefix(ts.URL, "http://")
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	reqHead := "POST /mcp HTTP/1.1\r\nHost: " + addr +
		"\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{"
	if _, err := io.WriteString(conn, reqHead); err != nil {
		t.Fatalf("write partial request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("read response after slow request body: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestTimeout {
		t.Fatalf("slow request body status = %d, want %d", resp.StatusCode, http.StatusRequestTimeout)
	}
	if elapsed := time.Since(start); elapsed >= 2*time.Second {
		t.Fatalf("slow request body held connection for %v", elapsed)
	}
}

func TestHTTPNoTokenFileIsLevelZero(t *testing.T) {
	store := testStore("agent-secret-id")
	svc := testService(t, store, nil, policy.LevelProgress)
	ts := httptest.NewServer(svc.Handler())
	t.Cleanup(ts.Close)
	session := connectHTTP(t, ts.URL, "", nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := session.ReadResource(ctx, &mcp.ReadResourceParams{URI: StatusURI}); err == nil {
		t.Fatal("level 0 must refuse the status resource")
	} else if strings.Contains(err.Error(), "agent-secret-id") {
		t.Errorf("level 0 refusal leaked agent id: %v", err)
	}
	for _, call := range []*mcp.CallToolParams{
		{Name: "whoami", Arguments: map[string]any{}},
		{Name: "get_status", Arguments: map[string]any{"fields": []string{"agent_id", "runtime.pid", "availability"}}},
	} {
		res, err := session.CallTool(ctx, call)
		if err == nil {
			t.Errorf("level 0 %s must be refused, got %+v", call.Name, res)
		} else if strings.Contains(err.Error(), "agent-secret-id") {
			t.Errorf("level 0 %s refusal leaked agent id: %v", call.Name, err)
		}
	}
	_ = store
}

func TestHTTPBearerLevelTwoFilteredSnapshotAndTools(t *testing.T) {
	store := testStore("agent-7f3a")
	now := time.Now().UTC().Truncate(time.Second)
	token := "ast_level2_token"
	entry := policy.NewEntry("alice", policy.LevelProgress, token, []string{"agent-7f3a"}, nil, now.Add(-time.Hour), now.Add(time.Hour))
	path := writePolicyFile(t, []policy.Entry{entry})
	provider, err := policy.NewStaticTokens(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc := testService(t, store, provider, policy.LevelProgress)
	ts := httptest.NewServer(svc.Handler())
	t.Cleanup(ts.Close)
	session := connectHTTP(t, ts.URL, token, nil)

	snap := readSnapshot(t, session, StatusURI)
	if snap["agent_id"] != "agent-7f3a" || snap["level"] != "progress" {
		t.Errorf("snapshot metadata = %v", snap)
	}
	avail, ok := snap["availability"].(map[string]any)
	if !ok {
		t.Fatalf("availability missing: %v", snap)
	}
	if avail["effective"] != endpoint.StateBusy {
		t.Errorf("effective = %v, want busy", avail["effective"])
	}
	if _, ok := avail["heartbeat_age_ms"]; !ok {
		t.Errorf("level 2 missing heartbeat_age_ms: %v", avail)
	}
	if _, ok := avail["hang_suspected"]; !ok {
		t.Errorf("level 2 missing hang_suspected: %v", avail)
	}
	if _, ok := snap["progress"]; !ok {
		t.Errorf("level 2 missing progress block: %v", snap)
	}
	if _, ok := snap["runtime"]; ok {
		t.Errorf("level 2 must not expose runtime: %v", snap)
	}
	// Server-side filtering ignores a level 3 token in M1 only up to max; here
	// the token is level 2 already.
	status := callToolJSON(t, session, "get_status", map[string]any{"fields": []string{"agent_id", "availability.effective", "runtime.pid"}})
	if status["agent_id"] != "agent-7f3a" {
		t.Errorf("get_status agent_id = %v", status["agent_id"])
	}
	if availMap, ok := status["availability"].(map[string]any); !ok || availMap["effective"] != endpoint.StateBusy {
		t.Errorf("get_status availability = %v", status["availability"])
	} else if _, ok := availMap["heartbeat_age_ms"]; ok {
		t.Errorf("fields narrowing failed to drop heartbeat_age_ms: %v", availMap)
	}
	if _, ok := status["runtime"]; ok {
		t.Errorf("get_status widened to runtime at level 2: %v", status)
	}
	who := callToolJSON(t, session, "whoami", map[string]any{})
	if who["principal"] != "alice" || who["level"] != "progress" {
		t.Errorf("whoami = %v", who)
	}
	if _, ok := who["expires_at"]; !ok {
		t.Errorf("whoami missing expires_at: %v", who)
	}
}

func TestSubscriptionsDisabledByConfig(t *testing.T) {
	store := testStore("agent-sub")
	svc, err := New(Config{
		AgentID:              store.AgentID(),
		Store:                store,
		StdioLevel:           policy.LevelProgress,
		DisableSubscriptions: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	ts := httptest.NewServer(svc.Handler())
	t.Cleanup(ts.Close)

	notifications := make(chan struct{}, 4)
	opts := &mcp.ClientOptions{
		ResourceUpdatedHandler: func(ctx context.Context, req *mcp.ResourceUpdatedNotificationRequest) {
			if req.Params.URI == StatusURI {
				select {
				case notifications <- struct{}{}:
				default:
				}
			}
		},
	}
	session := connectHTTP(t, ts.URL, "", opts)
	if init := session.InitializeResult(); init != nil {
		if init.Capabilities.Resources != nil && init.Capabilities.Resources.Subscribe {
			t.Fatal("disabled subscriptions must not advertise resource subscription capability")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := session.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err == nil {
		t.Fatal("disabled subscriptions accepted a subscribe request")
	} else if !strings.Contains(strings.ToLower(err.Error()), "method not found") {
		t.Errorf("disabled subscribe error = %v, want method not found", err)
	}
	now := time.Now().UTC()
	store.Heartbeat(endpoint.Heartbeat{
		At:              now,
		State:           endpoint.ReportedIdle,
		LastOutputAt:    now,
		LastCPUChangeAt: now,
	})
	select {
	case <-notifications:
		t.Fatal("disabled subscriptions sent a resource update notification")
	case <-time.After(150 * time.Millisecond):
	}
}

func TestHTTPSameSessionPolicyFailureRefused(t *testing.T) {
	store := testStore("agent-session-policy-failure")
	now := time.Now().UTC().Truncate(time.Second)
	token := "ast_session_policy_failure"
	entry := policy.NewEntry("alice", policy.LevelProgress, token, []string{"agent-session-policy-failure"}, nil, now.Add(-time.Hour), now.Add(time.Hour))
	path := writePolicyFile(t, []policy.Entry{entry})
	provider, err := policy.NewStaticTokens(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc := testService(t, store, provider, policy.LevelProgress)
	ts := httptest.NewServer(svc.Handler())
	t.Cleanup(ts.Close)
	session := connectHTTP(t, ts.URL, token, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	snap := readSnapshot(t, session, StatusURI)
	if snap["level"] != "progress" || snap["agent_id"] != "agent-session-policy-failure" {
		t.Fatalf("initial snapshot = %v", snap)
	}
	if err := os.WriteFile(path, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res, err := session.ReadResource(ctx, &mcp.ReadResourceParams{URI: StatusURI}); err == nil {
		t.Fatalf("status resource served after policy failure in same session: %+v", res)
	}
	if res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "whoami"}); err == nil {
		t.Fatalf("whoami served after policy failure in same session: %+v", res)
	}
	writePolicyFileAt(t, path, []policy.Entry{entry})
	snap = readSnapshot(t, session, StatusURI)
	if snap["level"] != "progress" || snap["agent_id"] != "agent-session-policy-failure" {
		t.Fatalf("snapshot after policy recovery = %v", snap)
	}
}

func TestHTTPSameSessionDowngradeTakesEffect(t *testing.T) {
	store := testStore("agent-session-downgrade")
	now := time.Now().UTC().Truncate(time.Second)
	token := "ast_session_downgrade"
	entry := policy.NewEntry("alice", policy.LevelProgress, token, []string{"agent-session-downgrade"}, nil, now.Add(-time.Hour), now.Add(time.Hour))
	path := writePolicyFile(t, []policy.Entry{entry})
	provider, err := policy.NewStaticTokens(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc := testService(t, store, provider, policy.LevelProgress)
	ts := httptest.NewServer(svc.Handler())
	t.Cleanup(ts.Close)
	session := connectHTTP(t, ts.URL, token, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	snap := readSnapshot(t, session, StatusURI)
	if snap["level"] != "progress" {
		t.Fatalf("initial level = %v", snap["level"])
	}
	if _, ok := snap["progress"]; !ok {
		t.Fatalf("initial snapshot missing progress: %v", snap)
	}

	presenceOnly := entry
	presenceOnly.Level = policy.LevelPresence
	writePolicyFileAt(t, path, []policy.Entry{presenceOnly})
	snap = readSnapshot(t, session, StatusURI)
	if snap["level"] != "presence" || snap["agent_id"] != "agent-session-downgrade" {
		t.Fatalf("downgraded snapshot = %v", snap)
	}
	if _, ok := snap["progress"]; ok {
		t.Errorf("downgraded snapshot leaked progress: %v", snap)
	}
	avail, ok := snap["availability"].(map[string]any)
	if !ok {
		t.Fatalf("presence snapshot missing availability: %v", snap)
	}
	if _, ok := avail["heartbeat_age_ms"]; ok {
		t.Errorf("downgraded snapshot leaked heartbeat_age_ms: %v", avail)
	}
	if _, ok := avail["hang_suspected"]; ok {
		t.Errorf("downgraded snapshot leaked hang_suspected: %v", avail)
	}
	who := callToolJSON(t, session, "whoami", map[string]any{})
	if who["level"] != "presence" || who["principal"] != "alice" {
		t.Errorf("downgraded whoami = %v", who)
	}

	noneEntry := entry
	noneEntry.Level = policy.LevelNone
	writePolicyFileAt(t, path, []policy.Entry{noneEntry})
	if res, err := session.ReadResource(ctx, &mcp.ReadResourceParams{URI: StatusURI}); err == nil {
		t.Fatalf("level 0 downgrade still served status: %+v", res)
	}
	if res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "whoami"}); err == nil {
		t.Fatalf("level 0 downgrade still served whoami: %+v", res)
	}
}

func TestHTTPSameSessionCredentialReplacementTakesEffect(t *testing.T) {
	store := testStore("agent-session-replace")
	now := time.Now().UTC().Truncate(time.Second)
	oldToken := "ast_session_old_credential"
	newToken := "ast_session_new_credential"
	oldEntry := policy.NewEntry("alice", policy.LevelProgress, oldToken, []string{"agent-session-replace"}, nil, now.Add(-time.Hour), now.Add(time.Hour))
	path := writePolicyFile(t, []policy.Entry{oldEntry})
	provider, err := policy.NewStaticTokens(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc := testService(t, store, provider, policy.LevelProgress)
	ts := httptest.NewServer(svc.Handler())
	t.Cleanup(ts.Close)
	auth := &switchableAuthRoundTripper{tok: oldToken}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1"}, nil)
	transport := &mcp.StreamableClientTransport{
		Endpoint:   ts.URL + "/mcp",
		HTTPClient: &http.Client{Transport: auth},
	}
	connectCtx, cancelConnect := context.WithTimeout(context.Background(), 5*time.Second)
	session, err := client.Connect(connectCtx, transport, nil)
	cancelConnect()
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	snap := readSnapshot(t, session, StatusURI)
	if snap["level"] != "progress" || snap["agent_id"] != "agent-session-replace" {
		t.Fatalf("initial snapshot = %v", snap)
	}
	initialWho := callToolJSON(t, session, "whoami", map[string]any{})
	if initialWho["principal"] != "alice" || initialWho["level"] != "progress" {
		t.Fatalf("initial whoami = %v, want alice at progress", initialWho)
	}
	replacement := policy.NewEntry("alice", policy.LevelPresence, newToken, []string{"agent-session-replace"}, nil, now.Add(-time.Hour), now.Add(time.Hour))
	writePolicyFileAt(t, path, []policy.Entry{replacement})
	if res, err := session.ReadResource(ctx, &mcp.ReadResourceParams{URI: StatusURI}); err == nil {
		t.Fatalf("old credential still served status after replacement: %+v", res)
	}
	if res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "whoami"}); err == nil {
		t.Fatalf("old credential still served whoami after replacement: %+v", res)
	}
	auth.SetToken(newToken)
	snap = readSnapshot(t, session, StatusURI)
	if snap["level"] != "presence" || snap["agent_id"] != "agent-session-replace" {
		t.Fatalf("replacement snapshot = %v, want presence for agent-session-replace", snap)
	}
	avail, ok := snap["availability"].(map[string]any)
	if !ok {
		t.Fatalf("replacement snapshot missing availability: %v", snap)
	}
	if _, ok := avail["heartbeat_age_ms"]; ok {
		t.Errorf("replacement presence credential leaked heartbeat_age_ms: %v", avail)
	}
	if _, ok := avail["hang_suspected"]; ok {
		t.Errorf("replacement presence credential leaked hang_suspected: %v", avail)
	}
	if _, ok := snap["runtime"]; ok {
		t.Errorf("replacement presence credential leaked runtime: %v", snap)
	}
	who := callToolJSON(t, session, "whoami", map[string]any{})
	if who["principal"] != "alice" || who["level"] != "presence" || who["holder"] != false {
		t.Errorf("replacement whoami = %v, want alice at presence", who)
	}
}

func TestStdioLevelZeroRoundTrip(t *testing.T) {
	store := testStore("agent-stdio")
	svc := testService(t, store, nil, policy.LevelNone)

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

	client := mcp.NewClient(&mcp.Implementation{Name: "stdio-test-client", Version: "1"}, nil)
	transport := &mcp.IOTransport{Reader: serverOutR, Writer: clientInW}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("stdio Connect: %v", err)
	}
	defer session.Close()
	if init := session.InitializeResult(); init == nil || init.ServerInfo == nil || init.ServerInfo.Name != "agentstatus" {
		t.Errorf("unexpected stdio initialize result: %+v", init)
	}
	if _, err := session.ReadResource(ctx, &mcp.ReadResourceParams{URI: StatusURI}); err == nil {
		t.Fatal("stdio level 0 must refuse the status resource")
	}
	if res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "whoami"}); err == nil {
		t.Fatalf("stdio level 0 must refuse whoami, got %+v", res)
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
