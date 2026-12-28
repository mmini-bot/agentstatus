package mcpserver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/policy"
)

func rawMCPPost(t testing.TB, ts *httptest.Server, token, sessionID, body string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.URL+MCPPath, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, data
}

func rawMCPDo(t testing.TB, ts *httptest.Server, method, token, sessionID string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+MCPPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	if method == http.MethodGet {
		req.Header.Set("Accept", "text/event-stream")
	}
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, data
}

func decodeRPCError(t testing.TB, body []byte) (int, string) {
	t.Helper()
	try := func(raw []byte) (int, string, bool) {
		var resp struct {
			Error *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(raw, &resp) != nil || resp.Error == nil {
			return 0, "", false
		}
		return resp.Error.Code, resp.Error.Message, true
	}
	if code, msg, ok := try(body); ok {
		return code, msg
	}
	for _, line := range bytes.Split(body, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if bytes.HasPrefix(line, []byte("data:")) {
			payload := bytes.TrimSpace(line[len("data:"):])
			if code, msg, ok := try(payload); ok {
				return code, msg
			}
		}
	}
	t.Fatalf("no JSON-RPC error in response body: %s", body)
	return 0, ""
}

func TestM5HeartbeatBandStoreToNotifierDelivery(t *testing.T) {
	start := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	newStore := func() (*endpoint.Store, *time.Time) {
		now := start
		store := endpoint.NewStore(endpoint.Config{
			AgentID:    "agent-band-delivery",
			StaleAfter: 2 * time.Second,
			LostAfter:  4 * time.Second,
			HangAfter:  time.Hour,
			Now:        func() time.Time { return now },
		})
		store.SetProcess(4242, "start-1", start)
		store.ObserveProcess(endpoint.ProcessObservationAlive, "start-1", start)
		store.Heartbeat(endpoint.Heartbeat{
			At:              start,
			State:           endpoint.ReportedBusy,
			LastOutputAt:    start,
			LastCPUChangeAt: start,
		})
		return store, &now
	}
	newService := func(t *testing.T, store *endpoint.Store) (*Service, *httptest.Server) {
		provider, _ := m5Policy(t, []policy.Entry{
			m5Entry("l1", "tok_band_l1", policy.LevelPresence, "agent-band-delivery", nil),
			m5Entry("l2", "tok_band_l2", policy.LevelProgress, "agent-band-delivery", nil),
		})
		svc, err := New(Config{
			AgentID: "agent-band-delivery", Store: store, Policy: provider,
			StdioLevel: policy.LevelRuntime, MaxLevel: policy.LevelHolder,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(svc.Close)
		return svc, m5Server(t, svc)
	}

	t.Run("fresh-to-stale-notifies-both-levels", func(t *testing.T) {
		store, nowPtr := newStore()
		_, ts := newService(t, store)
		u1, o1 := m5Updates()
		u2, o2 := m5Updates()
		s1 := m5Client(t, ts, "tok_band_l1", o1, false)
		s2 := m5Client(t, ts, "tok_band_l2", o2, false)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, s := range []*mcp.ClientSession{s1, s2} {
			if err := s.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
				t.Fatal(err)
			}
		}
		expectNoUpdate(t, u1, 100*time.Millisecond)
		expectNoUpdate(t, u2, 100*time.Millisecond)
		*nowPtr = start.Add(3 * time.Second)
		store.Refresh(*nowPtr)
		waitUpdate(t, u1, 2*time.Second)
		waitUpdate(t, u2, 2*time.Second)
	})

	t.Run("stale-to-lost-notifies-only-level2", func(t *testing.T) {
		store, nowPtr := newStore()
		// Establish the stale baseline before subscribing.
		*nowPtr = start.Add(3 * time.Second)
		store.Refresh(*nowPtr)
		_, ts := newService(t, store)
		u1, o1 := m5Updates()
		u2, o2 := m5Updates()
		s1 := m5Client(t, ts, "tok_band_l1", o1, false)
		s2 := m5Client(t, ts, "tok_band_l2", o2, false)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, s := range []*mcp.ClientSession{s1, s2} {
			if err := s.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
				t.Fatal(err)
			}
		}
		expectNoUpdate(t, u1, 100*time.Millisecond)
		expectNoUpdate(t, u2, 100*time.Millisecond)
		before := store.Version()
		*nowPtr = start.Add(5 * time.Second)
		store.Refresh(*nowPtr)
		if after := store.Version(); after <= before {
			t.Fatalf("store version did not advance on band transition: %d -> %d", before, after)
		}
		waitUpdate(t, u2, 2*time.Second)
		expectNoUpdate(t, u1, 300*time.Millisecond)
	})
}

func TestM5GracePeriodResubscribeHasNoOrphanAccounting(t *testing.T) {
	store := testStore("agent-m5-grace")
	entry := m5Entry("reader", "tok_m5_grace_old", policy.LevelProgress, "agent-m5-grace", nil)
	provider, path := m5Policy(t, []policy.Entry{entry})
	svc, err := New(Config{
		AgentID:                      "agent-m5-grace",
		Store:                        store,
		Policy:                       provider,
		CloseGrace:                   300 * time.Millisecond,
		MaxSubscriptionsPerPrincipal: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	ts := m5Server(t, svc)
	upd, opts := m5Updates()
	session := m5Client(t, ts, "tok_m5_grace_old", opts, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := session.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		t.Fatal(err)
	}
	replacement := m5Entry("reader", "tok_m5_grace_new", policy.LevelProgress, "agent-m5-grace", nil)
	writePolicyFileAt(t, path, []policy.Entry{replacement})
	if err := provider.Reload(); err != nil {
		t.Fatal(err)
	}
	req := waitUpdate(t, upd, 2*time.Second)
	if marker, _ := req.Params.Meta["agentstatus/subscription"].(string); marker != "closed" {
		t.Fatalf("closing marker = %#v", req.Params.Meta)
	}
	// A fresh credential for the same principal cannot re-subscribe during
	// the grace period of the closing session.
	resp, body := rawMCPPost(t, ts, "tok_m5_grace_new", session.ID(),
		`{"jsonrpc":"2.0","id":91,"method":"resources/subscribe","params":{"uri":"status://self"}}`)
	if resp.StatusCode != http.StatusOK || !bytes.Contains(body, []byte(`"error"`)) {
		t.Fatalf("grace-period subscribe status=%d body=%s, want JSON-RPC error", resp.StatusCode, body)
	}
	// Wait out the grace period; the old session is gone.
	deadline := time.Now().Add(2 * time.Second)
	for {
		resp, _ = rawMCPDo(t, ts, http.MethodGet, "tok_m5_grace_new", session.ID())
		if resp.StatusCode == http.StatusNotFound {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("closing session not removed after grace: status=%d", resp.StatusCode)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// With max 1 subscription per principal, a new session must be able to
	// subscribe; otherwise the rejected grace subscription left accounting.
	upd2, opts2 := m5Updates()
	session2 := m5Client(t, ts, "tok_m5_grace_new", opts2, false)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	if err := session2.Subscribe(ctx2, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		t.Fatalf("subsequent subscribe after grace: %v", err)
	}
	store.SetProgress(endpoint.Progress{Phase: "after-grace"})
	waitUpdate(t, upd2, 2*time.Second)
}

func TestM5StdioLongLivedSessionIsNotIdleClosed(t *testing.T) {
	store := testStore("agent-m5-stdio-idle")
	svc, err := New(Config{
		AgentID:            "agent-m5-stdio-idle",
		Store:              store,
		StdioLevel:         policy.LevelRuntime,
		MaxLevel:           policy.LevelRuntime,
		IdleSessionTimeout: 100 * time.Millisecond,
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
	client := mcp.NewClient(&mcp.Implementation{Name: "m5-stdio-idle-client", Version: "1"}, opts)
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
	// Stay idle past the configured HTTP idle timeout.
	time.Sleep(350 * time.Millisecond)
	if _, err := session.ReadResource(ctx, &mcp.ReadResourceParams{URI: StatusURI}); err != nil {
		t.Fatalf("long-lived stdio session was closed: %v", err)
	}
	store.SetProgress(endpoint.Progress{Phase: "still-subscribed"})
	waitUpdate(t, updates, 2*time.Second)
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

func TestM5AuthFailureFailsClosedAndBindingReturns404(t *testing.T) {
	store := testStore("agent-m5-authbind")
	now := time.Now().UTC().Truncate(time.Second)
	alice := policy.NewEntry("alice", policy.LevelProgress, "tok_auth_alice", []string{"agent-m5-authbind"}, nil, now.Add(-time.Hour), now.Add(2*time.Hour))
	bob := policy.NewEntry("bob", policy.LevelProgress, "tok_auth_bob", []string{"agent-m5-authbind"}, nil, now.Add(-time.Hour), now.Add(2*time.Hour))
	path := writePolicyFile(t, []policy.Entry{alice, bob})
	provider, err := policy.NewStaticTokens(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := New(Config{AgentID: "agent-m5-authbind", Store: store, Policy: provider})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	ts := m5Server(t, svc)
	session := m5Client(t, ts, "tok_auth_alice", nil, true)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := session.ReadResource(ctx, &mcp.ReadResourceParams{URI: StatusURI}); err != nil {
		t.Fatal(err)
	}
	sid := session.ID()
	readBody := `{"jsonrpc":"2.0","id":41,"method":"resources/read","params":{"uri":"status://self"}}`
	// Invalid credentials are refused before SDK dispatch on POST, GET and
	// DELETE, preserving the 401 bearer refusal semantics.
	resp, body := rawMCPPost(t, ts, "tok_wrong", sid, readBody)
	if resp.StatusCode != http.StatusUnauthorized || bytes.Contains(body, []byte("agent-m5-authbind")) || bytes.Contains(body, []byte(`"result"`)) {
		t.Fatalf("invalid-credential POST status=%d body=%s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("WWW-Authenticate"); got != "Bearer" {
		t.Fatalf("WWW-Authenticate = %q", got)
	}
	resp, _ = rawMCPDo(t, ts, http.MethodGet, "tok_wrong", sid)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("invalid-credential GET status=%d, want 401", resp.StatusCode)
	}
	resp, _ = rawMCPDo(t, ts, http.MethodDelete, "tok_wrong", sid)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("invalid-credential DELETE status=%d, want 401", resp.StatusCode)
	}
	// The session survives failed authentication for its real principal.
	resp, body = rawMCPPost(t, ts, "tok_auth_alice", sid, readBody)
	if resp.StatusCode != http.StatusOK || !bytes.Contains(body, []byte(`"result"`)) {
		t.Fatalf("valid POST after invalid credentials status=%d body=%s", resp.StatusCode, body)
	}
	// An authenticated different principal gets 404 for GET, POST and DELETE.
	resp, _ = rawMCPDo(t, ts, http.MethodGet, "tok_auth_bob", sid)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-principal GET status=%d, want 404", resp.StatusCode)
	}
	resp, _ = rawMCPPost(t, ts, "tok_auth_bob", sid, readBody)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-principal POST status=%d, want 404", resp.StatusCode)
	}
	resp, _ = rawMCPDo(t, ts, http.MethodDelete, "tok_auth_bob", sid)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-principal DELETE status=%d, want 404", resp.StatusCode)
	}
	// Generic backend authentication errors fail closed before dispatch too.
	if err := os.WriteFile(path, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	resp, body = rawMCPPost(t, ts, "tok_auth_alice", sid, readBody)
	if resp.StatusCode == http.StatusOK || bytes.Contains(body, []byte(`"result"`)) {
		t.Fatalf("backend-error POST status=%d body=%s, want fail closed", resp.StatusCode, body)
	}
	resp, _ = rawMCPDo(t, ts, http.MethodGet, "tok_auth_alice", sid)
	if resp.StatusCode == http.StatusOK {
		t.Fatalf("backend-error GET status=%d, want fail closed", resp.StatusCode)
	}
	resp, _ = rawMCPDo(t, ts, http.MethodDelete, "tok_auth_alice", sid)
	if resp.StatusCode == http.StatusOK {
		t.Fatalf("backend-error DELETE status=%d, want fail closed", resp.StatusCode)
	}
	writePolicyFileAt(t, path, []policy.Entry{alice, bob})
	if err := provider.Reload(); err != nil {
		t.Fatal(err)
	}
	resp, body = rawMCPPost(t, ts, "tok_auth_alice", sid, readBody)
	if resp.StatusCode != http.StatusOK || !bytes.Contains(body, []byte(`"result"`)) {
		t.Fatalf("POST after backend recovery status=%d body=%s", resp.StatusCode, body)
	}
}

// m5ControlledWriter blocks SSE notification writes until the server-imposed
// write deadline expires, or until release is closed when manual control is
// used. It implements Unwrap/SetWriteDeadline so the endpoint's deadline
// handling reaches it exactly as it reaches a real net/http response.
type m5ControlledWriter struct {
	http.ResponseWriter
	mu        sync.Mutex
	deadline  time.Time
	writes    atomic.Int32
	blockNext int32
	started   chan struct{}
	done      chan struct{}
	once      sync.Once
	doneOnce  sync.Once
	onWrite   func(time.Time, []byte)
	release   <-chan struct{}
}

func newControlledWriter(w http.ResponseWriter, blockNext int32, release <-chan struct{}) *m5ControlledWriter {
	return &m5ControlledWriter{
		ResponseWriter: w,
		blockNext:      blockNext,
		started:        make(chan struct{}),
		done:           make(chan struct{}),
		release:        release,
	}
}

func (w *m5ControlledWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *m5ControlledWriter) SetWriteDeadline(t time.Time) error {
	w.mu.Lock()
	w.deadline = t
	w.mu.Unlock()
	return nil
}

func (w *m5ControlledWriter) Flush() {
	if w.onWrite != nil {
		w.mu.Lock()
		deadline := w.deadline
		w.mu.Unlock()
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return
		}
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *m5ControlledWriter) Write(p []byte) (int, error) {
	if w.onWrite != nil && bytes.Contains(p, []byte("notifications/resources/updated")) {
		w.onWrite(time.Now(), append([]byte(nil), p...))
	}
	n := w.writes.Add(1)
	if n > w.blockNext {
		w.once.Do(func() { close(w.started) })
		for {
			if w.release != nil {
				select {
				case <-w.release:
					return w.ResponseWriter.Write(p)
				default:
				}
			}
			w.mu.Lock()
			deadline := w.deadline
			w.mu.Unlock()
			if deadline.IsZero() || !time.Now().Before(deadline) {
				w.doneOnce.Do(func() { close(w.done) })
				return 0, os.ErrDeadlineExceeded
			}
			time.Sleep(2 * time.Millisecond)
		}
	}
	return w.ResponseWriter.Write(p)
}

func TestM5DeliverySpacingUsesActualSendStart(t *testing.T) {
	store := testStore("agent-m5-spacing")
	provider, _ := m5Policy(t, []policy.Entry{
		m5Entry("a", "tok_spacing_a", policy.LevelRuntime, "agent-m5-spacing", nil),
		m5Entry("b", "tok_spacing_b", policy.LevelRuntime, "agent-m5-spacing", nil),
	})
	svc, err := New(Config{
		AgentID: "agent-m5-spacing", Store: store, Policy: provider,
		MaxSendBlock:            5 * time.Second,
		SubscriptionMinInterval: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	var aID, bID atomic.Value
	aID.Store("")
	bID.Store("")
	bRelease := make(chan struct{})
	var bReleaseOnce sync.Once
	releaseB := func() { bReleaseOnce.Do(func() { close(bRelease) }) }
	var bWriter *m5ControlledWriter
	var aSends chan time.Time = make(chan time.Time, 8)
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.Header.Get("Mcp-Session-Id") != "" {
			switch r.Header.Get("Mcp-Session-Id") {
			case aID.Load().(string):
				cw := newControlledWriter(w, 1<<20, nil)
				cw.blockNext = 1000
				cw.onWrite = func(at time.Time, _ []byte) {
					select {
					case aSends <- at:
					default:
					}
				}
				w = cw
			case bID.Load().(string):
				bWriter = newControlledWriter(w, 1, bRelease)
				w = bWriter
			}
		}
		svc.Handler().ServeHTTP(w, r)
	})
	ts := httptest.NewServer(wrapped)
	t.Cleanup(func() { releaseB(); ts.Close() })
	slowHTTP := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	_ = slowHTTP

	b := m5Client(t, ts, "tok_spacing_b", nil, true)
	bID.Store(b.ID())
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := b.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		t.Fatal(err)
	}
	// Open B's SSE stream so its notification blocks the broadcast round.
	bGet, _ := http.NewRequest(http.MethodGet, ts.URL+MCPPath, nil)
	bGet.Header.Set("Accept", "text/event-stream")
	bGet.Header.Set("Mcp-Session-Id", b.ID())
	bGet.Header.Set("Authorization", "Bearer tok_spacing_b")
	bResp, err := ts.Client().Do(bGet)
	if err != nil {
		t.Fatalf("B GET: %v", err)
	}
	defer bResp.Body.Close()
	if _, err := bufio.NewReader(bResp.Body).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	// Block a round with B only.
	store.SetRuntimeInfo(endpoint.Runtime{Model: "block-b"})
	select {
	case <-bWriter.started:
	case <-time.After(2 * time.Second):
		t.Fatal("B write did not block")
	}

	a := m5Client(t, ts, "tok_spacing_a", nil, true)
	aID.Store(a.ID())
	if err := a.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		t.Fatal(err)
	}
	aGet, _ := http.NewRequest(http.MethodGet, ts.URL+MCPPath, nil)
	aGet.Header.Set("Accept", "text/event-stream")
	aGet.Header.Set("Mcp-Session-Id", a.ID())
	aGet.Header.Set("Authorization", "Bearer tok_spacing_a")
	aResp, err := ts.Client().Do(aGet)
	if err != nil {
		t.Fatalf("A GET: %v", err)
	}
	defer aResp.Body.Close()
	if _, err := bufio.NewReader(aResp.Body).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	// Queue A's first delivery while B blocks the worker round. The notifier
	// records lastSentAt at queue time, but the actual send starts later.
	store.SetRuntimeInfo(endpoint.Runtime{Model: "delayed-a-1"})
	time.Sleep(100 * time.Millisecond)
	releaseB()
	var first time.Time
	select {
	case first = <-aSends:
	case <-time.After(2 * time.Second):
		t.Fatal("A first notification not sent after B released")
	}
	// Queue another A change immediately after the first actual send start.
	// Notifier time has already elapsed, so only actual-start spacing prevents
	// a too-early second send.
	store.SetRuntimeInfo(endpoint.Runtime{Model: "delayed-a-2"})
	select {
	case second := <-aSends:
		gap := second.Sub(first)
		if gap < 900*time.Millisecond {
			t.Fatalf("actual send spacing = %v, want >= ~1s", gap)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("A second notification not sent")
	}
}

func TestM5StalePendingDeliveryInvalidatedByUnsubscribe(t *testing.T) {
	store := testStore("agent-m5-stale")
	provider, _ := m5Policy(t, []policy.Entry{
		m5Entry("a", "tok_stale_a", policy.LevelRuntime, "agent-m5-stale", nil),
		m5Entry("b", "tok_stale_b", policy.LevelRuntime, "agent-m5-stale", nil),
	})
	svc, err := New(Config{
		AgentID: "agent-m5-stale", Store: store, Policy: provider,
		MaxSendBlock: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	var aID, bID atomic.Value
	aID.Store("")
	bID.Store("")
	bRelease := make(chan struct{})
	var bReleaseOnce sync.Once
	releaseB := func() { bReleaseOnce.Do(func() { close(bRelease) }) }
	var bWriter *m5ControlledWriter
	var aCount atomic.Int32
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.Header.Get("Mcp-Session-Id") != "" {
			switch r.Header.Get("Mcp-Session-Id") {
			case aID.Load().(string):
				cw := newControlledWriter(w, 1000, nil)
				cw.onWrite = func(_ time.Time, _ []byte) { aCount.Add(1) }
				w = cw
			case bID.Load().(string):
				bWriter = newControlledWriter(w, 1, bRelease)
				w = bWriter
			}
		}
		svc.Handler().ServeHTTP(w, r)
	})
	ts := httptest.NewServer(wrapped)
	t.Cleanup(func() { releaseB(); ts.Close() })
	b := m5Client(t, ts, "tok_stale_b", nil, true)
	bID.Store(b.ID())
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if err := b.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		t.Fatal(err)
	}
	bGet, _ := http.NewRequest(http.MethodGet, ts.URL+MCPPath, nil)
	bGet.Header.Set("Accept", "text/event-stream")
	bGet.Header.Set("Mcp-Session-Id", b.ID())
	bGet.Header.Set("Authorization", "Bearer tok_stale_b")
	bResp, err := ts.Client().Do(bGet)
	if err != nil {
		t.Fatal(err)
	}
	defer bResp.Body.Close()
	if _, err := bufio.NewReader(bResp.Body).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	store.SetRuntimeInfo(endpoint.Runtime{Model: "block-stale-b"})
	select {
	case <-bWriter.started:
	case <-time.After(2 * time.Second):
		t.Fatal("B write did not block")
	}
	a := m5Client(t, ts, "tok_stale_a", nil, true)
	aID.Store(a.ID())
	if err := a.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		t.Fatal(err)
	}
	aGet, _ := http.NewRequest(http.MethodGet, ts.URL+MCPPath, nil)
	aGet.Header.Set("Accept", "text/event-stream")
	aGet.Header.Set("Mcp-Session-Id", a.ID())
	aGet.Header.Set("Authorization", "Bearer tok_stale_a")
	aResp, err := ts.Client().Do(aGet)
	if err != nil {
		t.Fatal(err)
	}
	defer aResp.Body.Close()
	if _, err := bufio.NewReader(aResp.Body).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	// Queue a delivery for A, then unsubscribe it before B releases the round.
	store.SetRuntimeInfo(endpoint.Runtime{Model: "pending-stale-a"})
	time.Sleep(150 * time.Millisecond)
	if err := a.Unsubscribe(ctx, &mcp.UnsubscribeParams{URI: StatusURI}); err != nil {
		t.Fatal(err)
	}
	releaseB()
	time.Sleep(500 * time.Millisecond)
	if got := aCount.Load(); got != 0 {
		t.Fatalf("stale notification delivered after unsubscribe: %d", got)
	}
}

func TestM5MultipleStalledConsumersAndShutdownReclaim(t *testing.T) {
	store := testStore("agent-m5-multi-slow")
	entries := []policy.Entry{
		m5Entry("healthy", "tok_multi_healthy", policy.LevelRuntime, "agent-m5-multi-slow", nil),
		m5Entry("slow1", "tok_multi_slow1", policy.LevelRuntime, "agent-m5-multi-slow", nil),
		m5Entry("slow2", "tok_multi_slow2", policy.LevelRuntime, "agent-m5-multi-slow", nil),
	}
	provider, _ := m5Policy(t, entries)
	svc, err := New(Config{
		AgentID: "agent-m5-multi-slow", Store: store, Policy: provider,
		MaxSendBlock: 250 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	var slowIDs sync.Map
	var writersMu sync.Mutex
	writers := make(map[string]*m5ControlledWriter)
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if sid := r.Header.Get("Mcp-Session-Id"); sid != "" {
				if _, ok := slowIDs.Load(sid); ok {
					cw := newControlledWriter(w, 1, nil)
					writersMu.Lock()
					writers[sid] = cw
					writersMu.Unlock()
					w = cw
				}
			}
		}
		svc.Handler().ServeHTTP(w, r)
	})
	ts := httptest.NewServer(wrapped)
	t.Cleanup(func() { ts.Close() })
	upd, opts := m5Updates()
	healthy := m5Client(t, ts, "tok_multi_healthy", opts, false)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if err := healthy.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		t.Fatal(err)
	}
	type slowClient struct {
		session *mcp.ClientSession
		writer  *m5ControlledWriter
	}
	var slows []slowClient
	for i, tok := range []string{"tok_multi_slow1", "tok_multi_slow2"} {
		s := m5Client(t, ts, tok, nil, true)
		slowIDs.Store(s.ID(), true)
		if err := s.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest(http.MethodGet, ts.URL+MCPPath, nil)
		req.Header.Set("Accept", "text/event-stream")
		req.Header.Set("Mcp-Session-Id", s.ID())
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		if _, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil {
			t.Fatal(err)
		}
		writersMu.Lock()
		cw := writers[s.ID()]
		writersMu.Unlock()
		if cw == nil {
			t.Fatalf("slow %d writer not registered", i)
		}
		slows = append(slows, slowClient{session: s, writer: cw})
	}
	start := time.Now()
	store.SetRuntimeInfo(endpoint.Runtime{Model: "multi-slow-1"})
	select {
	case <-upd:
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("healthy latency with multiple stalled consumers = %v", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("healthy subscriber not notified with multiple stalled consumers")
	}
	for _, sc := range slows {
		select {
		case <-sc.writer.started:
		case <-time.After(2 * time.Second):
			t.Fatal("slow writer never blocked")
		}
	}
	for _, sc := range slows {
		select {
		case <-sc.writer.done:
		case <-time.After(2 * time.Second):
			t.Fatal("slow writer was not interrupted by max send block")
		}
	}
	// Slow sessions are closed; continued service on the healthy session.
	for _, sc := range slows {
		deadline := time.Now().Add(2 * time.Second)
		for {
			resp, _ := rawMCPDo(t, ts, http.MethodGet, "", sc.session.ID())
			if resp.StatusCode == http.StatusNotFound {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("slow session not closed: status=%d", resp.StatusCode)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	start = time.Now()
	store.SetRuntimeInfo(endpoint.Runtime{Model: "multi-slow-2"})
	select {
	case <-upd:
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("healthy latency after slow closure = %v", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("healthy subscriber not notified after slow consumers closed")
	}
	svc.Close()
}

func TestM5ShutdownInterruptsStalledWritersAndReclaimsWorkers(t *testing.T) {
	store := testStore("agent-m5-shutdown-slow")
	provider, _ := m5Policy(t, []policy.Entry{
		m5Entry("slow", "tok_shutdown_slow", policy.LevelRuntime, "agent-m5-shutdown-slow", nil),
	})
	svc, err := New(Config{
		AgentID: "agent-m5-shutdown-slow", Store: store, Policy: provider,
		MaxSendBlock: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	var sid atomic.Value
	sid.Store("")
	var writer *m5ControlledWriter
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.Header.Get("Mcp-Session-Id") != "" && r.Header.Get("Mcp-Session-Id") == sid.Load().(string) {
			writer = newControlledWriter(w, 1, nil)
			w = writer
		}
		svc.Handler().ServeHTTP(w, r)
	})
	ts := httptest.NewServer(wrapped)
	t.Cleanup(ts.Close)
	upd, _ := m5Updates()
	_ = upd
	client := m5Client(t, ts, "tok_shutdown_slow", nil, true)
	sid.Store(client.ID())
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if err := client.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, ts.URL+MCPPath, nil)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Mcp-Session-Id", client.ID())
	req.Header.Set("Authorization", "Bearer tok_shutdown_slow")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if _, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	store.SetRuntimeInfo(endpoint.Runtime{Model: "shutdown-block"})
	select {
	case <-writer.started:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown test writer never blocked")
	}
	start := time.Now()
	closed := make(chan struct{})
	go func() { svc.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("Service.Close waited for blocked transport write")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Service.Close took %v with stalled writer", elapsed)
	}
	select {
	case <-writer.done:
	case <-time.After(time.Second):
		t.Fatal("shutdown did not interrupt stalled writer")
	}
}

// Keep json imported for raw error assertions in helper tests.
var _ = json.RawMessage(nil)

func TestM5ManySubscribers256OneStalled(t *testing.T) {
	store := testStore("agent-m5-many")
	provider, _ := m5Policy(t, []policy.Entry{
		m5Entry("many", "tok_m5_many", policy.LevelRuntime, "agent-m5-many", nil),
	})
	svc, err := New(Config{
		AgentID:                      "agent-m5-many",
		Store:                        store,
		Policy:                       provider,
		MaxSendBlock:                 250 * time.Millisecond,
		MaxSubscriptionsPerPrincipal: 512,
		MaxSubscriptionsPerEndpoint:  512,
		MaxSessions:                  512,
	})
	if err != nil {
		t.Fatal(err)
	}
	var stalledID atomic.Value
	stalledID.Store("")
	stalledWriterCh := make(chan *m5ControlledWriter, 1)
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && stalledID.Load().(string) != "" && r.Header.Get("Mcp-Session-Id") == stalledID.Load().(string) {
			cw := newControlledWriter(w, 1, nil)
			select {
			case stalledWriterCh <- cw:
			default:
			}
			w = cw
		}
		svc.Handler().ServeHTTP(w, r)
	})
	ts := httptest.NewServer(wrapped)
	t.Cleanup(ts.Close)
	t.Cleanup(svc.Close)
	const token = "tok_m5_many"
	getCtx, cancelGet := context.WithCancel(context.Background())
	t.Cleanup(cancelGet)
	openStream := func(sid string) *http.Response {
		t.Helper()
		req, _ := http.NewRequestWithContext(getCtx, http.MethodGet, ts.URL+MCPPath, nil)
		req.Header.Set("Accept", "text/event-stream")
		req.Header.Set("Mcp-Session-Id", sid)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("GET stream %s: %v", sid, err)
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			t.Fatalf("GET stream %s status=%d", sid, resp.StatusCode)
		}
		br := bufio.NewReader(resp.Body)
		if line, err := br.ReadString('\n'); err != nil || !strings.HasPrefix(line, ":") {
			_ = resp.Body.Close()
			t.Fatalf("GET stream %s first line=%q err=%v", sid, line, err)
		}
		return resp
	}

	stalled := rawInitSubscribe(t, ts, token)
	stalledID.Store(stalled)
	stalledResp := openStream(stalled)
	t.Cleanup(func() { _ = stalledResp.Body.Close() })
	var stalledWriter *m5ControlledWriter
	select {
	case stalledWriter = <-stalledWriterCh:
	case <-time.After(time.Second):
		t.Fatal("stalled writer not installed")
	}

	const healthyN = 255
	received := make(chan string, healthyN*2)
	type healthyStream struct {
		resp *http.Response
		done chan struct{}
	}
	streams := make([]healthyStream, 0, healthyN)
	for i := 0; i < healthyN; i++ {
		sid := rawInitSubscribe(t, ts, token)
		resp := openStream(sid)
		done := make(chan struct{})
		go func(sid string, body io.ReadCloser) {
			defer close(done)
			br := bufio.NewReader(body)
			for {
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				if strings.Contains(line, "notifications/resources/updated") {
					select {
					case received <- sid:
					default:
					}
				}
			}
		}(sid, resp.Body)
		streams = append(streams, healthyStream{resp: resp, done: done})
	}
	t.Cleanup(func() {
		for _, s := range streams {
			_ = s.resp.Body.Close()
		}
		for _, s := range streams {
			<-s.done
		}
	})

	start := time.Now()
	store.SetProgress(endpoint.Progress{Phase: "many-change"})
	seen := make(map[string]bool, healthyN)
	deadline := time.After(time.Second)
	for len(seen) < healthyN {
		select {
		case sid := <-received:
			seen[sid] = true
		case <-deadline:
			t.Fatalf("only %d/%d healthy subscribers notified within 1s with one stalled", len(seen), healthyN)
		}
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("healthy fan-out took %v, want <= 1s", elapsed)
	}
	select {
	case <-stalledWriter.started:
	case <-time.After(2 * time.Second):
		t.Fatal("stalled writer never blocked")
	}
	select {
	case <-stalledWriter.done:
	case <-time.After(2 * time.Second):
		t.Fatal("stalled writer not interrupted after max send block")
	}
	deadlineClose := time.Now().Add(2 * time.Second)
	for {
		resp, _ := rawMCPDo(t, ts, http.MethodGet, "", stalled)
		if resp.StatusCode == http.StatusNotFound {
			break
		}
		if time.Now().After(deadlineClose) {
			t.Fatalf("stalled session not closed: status=%d", resp.StatusCode)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestM5NotificationRoundsIsolateConcurrentNormalAndClosing(t *testing.T) {
	store := testStore("agent-m5-rounds")
	provider, _ := m5Policy(t, []policy.Entry{
		m5Entry("a", "tok_round_a", policy.LevelRuntime, "agent-m5-rounds", nil),
		m5Entry("b", "tok_round_b", policy.LevelRuntime, "agent-m5-rounds", nil),
	})
	svc, err := New(Config{AgentID: "agent-m5-rounds", Store: store, Policy: provider})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	ts := m5Server(t, svc)
	updA, optsA := m5Updates()
	updB, optsB := m5Updates()
	a := m5Client(t, ts, "tok_round_a", optsA, false)
	b := m5Client(t, ts, "tok_round_b", optsB, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range []*mcp.ClientSession{a, b} {
		if err := s.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
			t.Fatal(err)
		}
	}
	expectNoUpdate(t, updA, 100*time.Millisecond)
	expectNoUpdate(t, updB, 100*time.Millisecond)

	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		errCh <- svc.NotifyUpdated(a.ID(), nil)
	}()
	go func() {
		defer wg.Done()
		errCh <- svc.NotifyUpdated(b.ID(), map[string]any{"agentstatus/subscription": "closed"})
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("NotifyUpdated: %v", err)
		}
	}
	reqA := waitUpdate(t, updA, 2*time.Second)
	if len(reqA.Params.Meta) != 0 {
		t.Fatalf("normal target received closing meta: %#v", reqA.Params.Meta)
	}
	reqB := waitUpdate(t, updB, 2*time.Second)
	if marker, _ := reqB.Params.Meta["agentstatus/subscription"].(string); marker != "closed" {
		t.Fatalf("closing target meta = %#v, want closed marker", reqB.Params.Meta)
	}
	expectNoUpdate(t, updA, 150*time.Millisecond)
	expectNoUpdate(t, updB, 150*time.Millisecond)
}
