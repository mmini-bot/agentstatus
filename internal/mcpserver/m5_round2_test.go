package mcpserver

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/policy"
)

func m5OpenRawStream(t *testing.T, ts *httptest.Server, token, sid string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, ts.URL+MCPPath, nil)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Mcp-Session-Id", sid)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("GET stream: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		t.Fatalf("GET stream status = %d", resp.StatusCode)
	}
	br := bufio.NewReader(resp.Body)
	if line, err := br.ReadString('\n'); err != nil || !strings.HasPrefix(line, ":") {
		_ = resp.Body.Close()
		t.Fatalf("GET stream first line = %q err=%v", line, err)
	}
	return resp
}

func TestM5BroadcastBatchingBoundsSDKWork(t *testing.T) {
	t.Run("single-normal-change", func(t *testing.T) {
		store := testStore("agent-m5-batch")
		provider, _ := m5Policy(t, []policy.Entry{
			m5Entry("many", "tok_m5_batch", policy.LevelRuntime, "agent-m5-batch", nil),
		})
		svc, err := New(Config{
			AgentID:                      "agent-m5-batch",
			Store:                        store,
			Policy:                       provider,
			MaxSendBlock:                 time.Second,
			MaxSubscriptionsPerPrincipal: 64,
			MaxSubscriptionsPerEndpoint:  64,
			MaxSessions:                  64,
			NotifyWorkers:                8,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(svc.Close)
		ts := httptest.NewServer(svc.Handler())
		t.Cleanup(ts.Close)
		const n = 8
		streams := make([]*http.Response, 0, n)
		for i := 0; i < n; i++ {
			sid := rawInitSubscribe(t, ts, "tok_m5_batch")
			streams = append(streams, m5OpenRawStream(t, ts, "tok_m5_batch", sid))
		}
		t.Cleanup(func() {
			for _, resp := range streams {
				_ = resp.Body.Close()
			}
		})
		// Ensure all streamOpen counts are registered before triggering.
		deadline := time.Now().Add(2 * time.Second)
		for {
			svc.sessions.mu.Lock()
			ready := len(svc.sessions.sessions) == n
			for _, rec := range svc.sessions.sessions {
				if rec.streamOpen == 0 {
					ready = false
				}
			}
			svc.sessions.mu.Unlock()
			if ready {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("streams did not open")
			}
			time.Sleep(time.Millisecond)
		}
		broadcastsBefore := svc.sdkBroadcasts.Load()
		middlewareBefore := svc.middlewareCalls.Load()
		store.SetProgress(endpoint.Progress{Phase: "batch-change"})
		deadline = time.Now().Add(2 * time.Second)
		for {
			svc.delivery.mu.Lock()
			drained := len(svc.delivery.slots) == 0
			svc.delivery.mu.Unlock()
			if drained && svc.delivery.enqueued.Load() >= n {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("batch was not delivered")
			}
			time.Sleep(time.Millisecond)
		}
		if got := svc.sdkBroadcasts.Load() - broadcastsBefore; got != 1 {
			t.Fatalf("SDK broadcasts for one change = %d, want 1", got)
		}
		if got := svc.middlewareCalls.Load() - middlewareBefore; got > n {
			t.Fatalf("middleware invocations = %d for %d subscribers, want <= %d", got, n, n)
		}
	})

	t.Run("mixed-normal-and-closing", func(t *testing.T) {
		store := testStore("agent-m5-batch-mix")
		store.SetRuntimeInfo(endpoint.Runtime{Model: "batch-mix"})
		normal := m5Entry("normal", "tok_batch_normal", policy.LevelRuntime, "agent-m5-batch-mix", nil)
		closing := m5Entry("closing", "tok_batch_closing", policy.LevelRuntime, "agent-m5-batch-mix", nil)
		provider, path := m5Policy(t, []policy.Entry{normal, closing})
		svc, err := New(Config{
			AgentID:                      "agent-m5-batch-mix",
			Store:                        store,
			Policy:                       provider,
			MaxSendBlock:                 time.Second,
			MaxSubscriptionsPerPrincipal: 64,
			MaxSubscriptionsPerEndpoint:  64,
			MaxSessions:                  64,
			NotifyWorkers:                8,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(svc.Close)
		ts := httptest.NewServer(svc.Handler())
		t.Cleanup(ts.Close)
		const perGroup = 4
		streams := make([]*http.Response, 0, perGroup*2)
		for i := 0; i < perGroup; i++ {
			for _, tok := range []string{"tok_batch_normal", "tok_batch_closing"} {
				sid := rawInitSubscribe(t, ts, tok)
				streams = append(streams, m5OpenRawStream(t, ts, tok, sid))
			}
		}
		t.Cleanup(func() {
			for _, resp := range streams {
				_ = resp.Body.Close()
			}
		})
		deadline := time.Now().Add(2 * time.Second)
		for {
			svc.sessions.mu.Lock()
			ready := len(svc.sessions.sessions) == perGroup*2
			for _, rec := range svc.sessions.sessions {
				if rec.streamOpen == 0 {
					ready = false
				}
			}
			svc.sessions.mu.Unlock()
			if ready {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("streams did not open")
			}
			time.Sleep(time.Millisecond)
		}
		broadcastsBefore := svc.sdkBroadcasts.Load()
		middlewareBefore := svc.middlewareCalls.Load()
		enqueuedBefore := svc.delivery.enqueued.Load()
		normalL2 := m5Entry("normal", "tok_batch_normal", policy.LevelProgress, "agent-m5-batch-mix", nil)
		writePolicyFileAt(t, path, []policy.Entry{normalL2})
		if err := provider.Reload(); err != nil {
			t.Fatal(err)
		}
		deadline = time.Now().Add(3 * time.Second)
		for {
			svc.delivery.mu.Lock()
			drained := len(svc.delivery.slots) == 0
			svc.delivery.mu.Unlock()
			if drained && svc.delivery.enqueued.Load()-enqueuedBefore >= perGroup*2 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("mixed batch delivered %d deliveries, want %d",
					svc.delivery.enqueued.Load()-enqueuedBefore, perGroup*2)
			}
			time.Sleep(time.Millisecond)
		}
		if got := svc.sdkBroadcasts.Load() - broadcastsBefore; got > 2 {
			t.Fatalf("SDK broadcasts for one mixed change = %d, want <= 2", got)
		}
		if got := svc.middlewareCalls.Load() - middlewareBefore; got > perGroup*2*2 {
			t.Fatalf("middleware invocations = %d for %d subscribers, want <= %d",
				got, perGroup*2, perGroup*2*2)
		}
	})
}

type m5GatePolicy struct {
	base         *policy.StaticTokens
	mu           sync.Mutex
	calls        int
	blockOn      int
	entered      chan struct{}
	release      chan struct{}
	enterOnce    sync.Once
	forceExpired bool
}

func (p *m5GatePolicy) Authenticate(ctx context.Context, r *policy.Request) (policy.Principal, error) {
	return p.base.Authenticate(ctx, r)
}

func (p *m5GatePolicy) Authorize(ctx context.Context, principal policy.Principal, agentID string) (policy.Decision, error) {
	return p.base.Authorize(ctx, principal, agentID)
}

func (p *m5GatePolicy) BindingFor(principal policy.Principal) (policy.Binding, bool) {
	return p.base.BindingFor(principal)
}

func (p *m5GatePolicy) Reauthorize(ctx context.Context, b policy.Binding, agentID string, now time.Time) (policy.Principal, policy.Decision, error) {
	p.mu.Lock()
	p.calls++
	call := p.calls
	blockOn := p.blockOn
	p.mu.Unlock()
	if blockOn > 0 && call == blockOn {
		if p.entered != nil {
			p.enterOnce.Do(func() { close(p.entered) })
		}
		<-p.release
	}
	principal, d, err := p.base.Reauthorize(ctx, b, agentID, now)
	p.mu.Lock()
	expire := p.forceExpired && call >= 2
	p.mu.Unlock()
	if expire {
		d.Until = time.Now().Add(-time.Second)
	}
	return principal, d, err
}

func TestM5SendValidationRevalidatesAfterBlockedReauth(t *testing.T) {
	t.Run("unsubscribe-while-reauth-blocked", func(t *testing.T) {
		store := testStore("agent-m5-reauth-unsub")
		base, _ := m5Policy(t, []policy.Entry{
			m5Entry("reader", "tok_m5_reauth", policy.LevelRuntime, "agent-m5-reauth-unsub", nil),
		})
		gate := &m5GatePolicy{base: base, blockOn: 2, entered: make(chan struct{}), release: make(chan struct{})}
		svc, err := New(Config{AgentID: "agent-m5-reauth-unsub", Store: store, Policy: gate, MaxSendBlock: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(svc.Close)
		ts := m5Server(t, svc)
		updates, opts := m5Updates()
		session := m5Client(t, ts, "tok_m5_reauth", opts, false)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := session.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for {
			ready := false
			svc.sessions.mu.Lock()
			for _, rec := range svc.sessions.sessions {
				ready = rec.streamOpen > 0
			}
			svc.sessions.mu.Unlock()
			if ready {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("standalone stream did not open")
			}
			time.Sleep(time.Millisecond)
		}
		store.SetProgress(endpoint.Progress{Phase: "blocked-unsub"})
		select {
		case <-gate.entered:
		case <-time.After(2 * time.Second):
			t.Fatal("send-time reauthorization did not block")
		}
		if err := session.Unsubscribe(ctx, &mcp.UnsubscribeParams{URI: StatusURI}); err != nil {
			t.Fatalf("Unsubscribe while reauth blocked: %v", err)
		}
		close(gate.release)
		expectNoUpdate(t, updates, 350*time.Millisecond)
	})

	t.Run("replacement-while-reauth-blocked", func(t *testing.T) {
		store := testStore("agent-m5-reauth-replace")
		base, _ := m5Policy(t, []policy.Entry{
			m5Entry("reader", "tok_m5_reauth", policy.LevelRuntime, "agent-m5-reauth-replace", nil),
		})
		gate := &m5GatePolicy{base: base, blockOn: 2, entered: make(chan struct{}), release: make(chan struct{})}
		svc, err := New(Config{AgentID: "agent-m5-reauth-replace", Store: store, Policy: gate, MaxSendBlock: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(svc.Close)
		ts := m5Server(t, svc)
		updates, opts := m5Updates()
		session := m5Client(t, ts, "tok_m5_reauth", opts, false)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := session.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for {
			ready := false
			svc.sessions.mu.Lock()
			for _, rec := range svc.sessions.sessions {
				ready = rec.streamOpen > 0
			}
			svc.sessions.mu.Unlock()
			if ready {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("standalone stream did not open")
			}
			time.Sleep(time.Millisecond)
		}
		store.SetProgress(endpoint.Progress{Phase: "blocked-replace"})
		select {
		case <-gate.entered:
		case <-time.After(2 * time.Second):
			t.Fatal("send-time reauthorization did not block")
		}
		if err := session.Unsubscribe(ctx, &mcp.UnsubscribeParams{URI: StatusURI}); err != nil {
			t.Fatalf("Unsubscribe: %v", err)
		}
		if err := session.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
			t.Fatalf("replacement Subscribe: %v", err)
		}
		close(gate.release)
		expectNoUpdate(t, updates, 350*time.Millisecond)
		store.SetProgress(endpoint.Progress{Phase: "replacement-live"})
		waitUpdate(t, updates, 2*time.Second)
	})

	t.Run("expired-deadline-rejected", func(t *testing.T) {
		store := testStore("agent-m5-reauth-deadline")
		base, _ := m5Policy(t, []policy.Entry{
			m5Entry("reader", "tok_m5_reauth", policy.LevelRuntime, "agent-m5-reauth-deadline", nil),
		})
		gate := &m5GatePolicy{base: base, forceExpired: true}
		svc, err := New(Config{AgentID: "agent-m5-reauth-deadline", Store: store, Policy: gate, MaxSendBlock: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(svc.Close)
		ts := m5Server(t, svc)
		updates, opts := m5Updates()
		session := m5Client(t, ts, "tok_m5_reauth", opts, false)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := session.Subscribe(ctx, &mcp.SubscribeParams{URI: StatusURI}); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for {
			ready := false
			svc.sessions.mu.Lock()
			for _, rec := range svc.sessions.sessions {
				ready = rec.streamOpen > 0
			}
			svc.sessions.mu.Unlock()
			if ready {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("standalone stream did not open")
			}
			time.Sleep(time.Millisecond)
		}
		store.SetProgress(endpoint.Progress{Phase: "expired-deadline"})
		expectNoUpdate(t, updates, 350*time.Millisecond)
	})
}

type m5NoDeadlineWriter struct {
	http.ResponseWriter
}

func TestM5UnsupportedStreamWriterRejectedWithoutHang(t *testing.T) {
	store := testStore("agent-m5-nodeadline")
	provider, _ := m5Policy(t, []policy.Entry{
		m5Entry("reader", "tok_m5_nodeadline", policy.LevelRuntime, "agent-m5-nodeadline", nil),
	})
	svc, err := New(Config{AgentID: "agent-m5-nodeadline", Store: store, Policy: provider, MaxSendBlock: 500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	base := svc.Handler()
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w = &m5NoDeadlineWriter{ResponseWriter: w}
		}
		base.ServeHTTP(w, r)
	})
	ts := httptest.NewServer(wrapped)
	t.Cleanup(ts.Close)
	sid := rawInitSubscribe(t, ts, "tok_m5_nodeadline")
	req, _ := http.NewRequest(http.MethodGet, ts.URL+MCPPath, nil)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Mcp-Session-Id", sid)
	req.Header.Set("Authorization", "Bearer tok_m5_nodeadline")
	start := time.Now()
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("GET with unsupported writer: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("unsupported GET status = %d, want 500", resp.StatusCode)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("unsupported GET took %v", elapsed)
	}
}

func TestM5StdioBlockedWriteReclaimedOnShutdown(t *testing.T) {
	store := testStore("agent-m5-stdio-block")
	svc, err := New(Config{
		AgentID: "agent-m5-stdio-block", Store: store,
		StdioLevel: policy.LevelRuntime, MaxLevel: policy.LevelRuntime,
		MaxSendBlock: 10 * time.Second,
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
	defer cancelServe()
	serveErr := make(chan error, 1)
	go func() { serveErr <- svc.ServeStdio(serveCtx) }()

	readLine := func() string {
		t.Helper()
		_ = serverOutR.SetReadDeadline(time.Now().Add(2 * time.Second))
		line, err := bufio.NewReader(serverOutR).ReadString('\n')
		if err != nil {
			t.Fatalf("read server line: %v", err)
		}
		return line
	}
	sendLine := func(s string) {
		t.Helper()
		if _, err := io.WriteString(clientInW, s+"\n"); err != nil {
			t.Fatalf("write client line: %v", err)
		}
	}
	sendLine(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"stdio-slow","version":"1"}}}`)
	if line := readLine(); !strings.Contains(line, `"result"`) {
		t.Fatalf("initialize response = %q", line)
	}
	sendLine(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	sendLine(`{"jsonrpc":"2.0","id":2,"method":"resources/subscribe","params":{"uri":"status://self"}}`)
	if line := readLine(); !strings.Contains(line, `"id":2`) || strings.Contains(line, `"error"`) {
		t.Fatalf("subscribe response = %q", line)
	}
	// Fill the stdout pipe so the next server write blocks in the transport.
	fill := bytes.Repeat([]byte("x"), 4096)
	for {
		_ = serverOutW.SetWriteDeadline(time.Now().Add(2 * time.Millisecond))
		_, err := serverOutW.Write(fill)
		if err != nil {
			break
		}
	}
	_ = serverOutW.SetWriteDeadline(time.Time{})
	beforeCalls := svc.middlewareCalls.Load()
	store.SetProgress(endpoint.Progress{Phase: "stdio-blocked"})
	deadline := time.Now().Add(2 * time.Second)
	for svc.middlewareCalls.Load() == beforeCalls {
		if time.Now().After(deadline) {
			t.Fatal("blocked stdio notification never reached the sender")
		}
		time.Sleep(time.Millisecond)
	}
	// Let the transport write enter the blocked state, then shut down without
	// releasing the pipe manually.
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	closed := make(chan struct{})
	go func() {
		svc.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("Service.Close hung on blocked stdio write")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Service.Close took %v", elapsed)
	}
	select {
	case <-serveErr:
	case <-time.After(2 * time.Second):
		t.Fatal("ServeStdio did not stop after shutdown")
	}
	restore()
}
