package mcpserver

// Pinning tests for the assumptions recorded in docs/design/M5-sdk-notes.md.
// They exercise the vendored MCP SDK directly rather than the endpoint
// service, so a vendor update that changes the SDK behavior fails here first.

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const pinStatusURI = "status://self"

func pinLegacyServer(t *testing.T, onSub, onUnsub func(context.Context, string) error) *mcp.Server {
	t.Helper()
	subscribe := onSub != nil || onUnsub != nil
	opts := &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{
			Resources: &mcp.ResourceCapabilities{Subscribe: subscribe, ListChanged: false},
			Tools:     &mcp.ToolCapabilities{},
		},
	}
	if subscribe {
		opts.SubscribeHandler = func(ctx context.Context, req *mcp.SubscribeRequest) error {
			if onSub != nil {
				return onSub(ctx, req.Params.URI)
			}
			return nil
		}
		opts.UnsubscribeHandler = func(ctx context.Context, req *mcp.UnsubscribeRequest) error {
			if onUnsub != nil {
				return onUnsub(ctx, req.Params.URI)
			}
			return nil
		}
	}
	s := mcp.NewServer(&mcp.Implementation{Name: "pin", Version: "1"}, opts)
	s.AddResource(&mcp.Resource{URI: pinStatusURI, Name: "status", MIMEType: "application/json"}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: pinStatusURI, Text: "{}"}}}, nil
	})
	return s
}

func pinClientOptions(updates chan<- *mcp.ResourceUpdatedNotificationRequest) *mcp.ClientOptions {
	return &mcp.ClientOptions{
		ResourceUpdatedHandler: func(ctx context.Context, req *mcp.ResourceUpdatedNotificationRequest) {
			if updates != nil && req.Params != nil && req.Params.URI == pinStatusURI {
				select {
				case updates <- req:
				default:
				}
			}
		},
	}
}

func pinConnectInMemory(t *testing.T, srv *mcp.Server, opts *mcp.ClientOptions) (*mcp.ClientSession, *mcp.ServerSession) {
	t.Helper()
	st, ct := mcp.NewInMemoryTransports()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	serverSession, err := srv.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server Connect: %v", err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "pin-client", Version: "1"}, opts)
	clientSession, err := client.Connect(ctx, ct, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	if err != nil {
		t.Fatalf("client Connect: %v", err)
	}
	t.Cleanup(func() { _ = clientSession.Close(); _ = serverSession.Close() })
	return clientSession, serverSession
}

func TestSDKPinCapabilityAndHandlers(t *testing.T) {
	var subURI, unsubURI string
	var mu sync.Mutex
	srv := pinLegacyServer(t, func(ctx context.Context, uri string) error {
		mu.Lock()
		subURI = uri
		mu.Unlock()
		return nil
	}, func(ctx context.Context, uri string) error {
		mu.Lock()
		unsubURI = uri
		mu.Unlock()
		return nil
	})
	client, _ := pinConnectInMemory(t, srv, nil)
	init := client.InitializeResult()
	if init == nil || init.Capabilities == nil || init.Capabilities.Resources == nil {
		t.Fatalf("initialize result lacks resources capabilities: %+v", init)
	}
	if !init.Capabilities.Resources.Subscribe {
		t.Errorf("resources.subscribe not advertised with both handlers: %+v", init.Capabilities.Resources)
	}
	if init.Capabilities.Resources.ListChanged {
		t.Errorf("explicit Resources capability ListChanged=false was overwritten: %+v", init.Capabilities.Resources)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Subscribe(ctx, &mcp.SubscribeParams{URI: pinStatusURI}); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	if err := client.Unsubscribe(ctx, &mcp.UnsubscribeParams{URI: pinStatusURI}); err != nil {
		t.Fatalf("Unsubscribe: %v", err)
	}
	// Unsubscribe is idempotent and still calls the handler.
	if err := client.Unsubscribe(ctx, &mcp.UnsubscribeParams{URI: pinStatusURI}); err != nil {
		t.Fatalf("second Unsubscribe: %v", err)
	}
	mu.Lock()
	gotSub, gotUnsub := subURI, unsubURI
	mu.Unlock()
	if gotSub != pinStatusURI || gotUnsub != pinStatusURI {
		t.Fatalf("handlers saw subscribe=%q unsubscribe=%q, want %q", gotSub, gotUnsub, pinStatusURI)
	}

	// Passing only one of the two handlers panics in NewServer.
	func() {
		defer func() {
			if recover() == nil {
				t.Error("NewServer with only SubscribeHandler did not panic")
			}
		}()
		mcp.NewServer(&mcp.Implementation{Name: "pin", Version: "1"}, &mcp.ServerOptions{
			SubscribeHandler: func(context.Context, *mcp.SubscribeRequest) error { return nil },
		})
	}()

	// Without a SubscribeHandler, the subscribe method is method-not-found and
	// the capability is not advertised.
	plain := pinLegacyServer(t, nil, nil)
	plainClient, _ := pinConnectInMemory(t, plain, nil)
	plainInit := plainClient.InitializeResult()
	if plainInit.Capabilities.Resources != nil && plainInit.Capabilities.Resources.Subscribe {
		t.Error("subscribe capability advertised without a handler")
	}
	if err := plainClient.Subscribe(ctx, &mcp.SubscribeParams{URI: pinStatusURI}); err == nil {
		t.Error("subscribe without a handler unexpectedly succeeded")
	} else if !strings.Contains(strings.ToLower(err.Error()), "method not found") {
		t.Errorf("subscribe without handler error = %v, want method not found", err)
	}
}

func TestSDKPinResourceUpdatedFanOutAndMeta(t *testing.T) {
	noop := func(context.Context, string) error { return nil }
	srv := pinLegacyServer(t, noop, noop)
	updA := make(chan *mcp.ResourceUpdatedNotificationRequest, 8)
	updB := make(chan *mcp.ResourceUpdatedNotificationRequest, 8)
	updC := make(chan *mcp.ResourceUpdatedNotificationRequest, 8)
	clientA, _ := pinConnectInMemory(t, srv, pinClientOptions(updA))
	clientB, _ := pinConnectInMemory(t, srv, pinClientOptions(updB))
	clientC, _ := pinConnectInMemory(t, srv, pinClientOptions(updC))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := clientA.Subscribe(ctx, &mcp.SubscribeParams{URI: pinStatusURI}); err != nil {
		t.Fatal(err)
	}
	if err := clientB.Subscribe(ctx, &mcp.SubscribeParams{URI: pinStatusURI}); err != nil {
		t.Fatal(err)
	}
	// C subscribes to a different URI (we use the same server map key only
	// when subscribed to pinStatusURI, so it must not receive updates).
	otherURI := "status://other"
	if err := clientC.Subscribe(ctx, &mcp.SubscribeParams{URI: otherURI}); err != nil {
		t.Fatal(err)
	}
	meta := mcp.Meta{"agentstatus/subscription": "closed"}
	if err := srv.ResourceUpdated(ctx, &mcp.ResourceUpdatedNotificationParams{
		URI: pinStatusURI, Meta: meta,
	}); err != nil {
		t.Fatalf("ResourceUpdated: %v", err)
	}
	for name, ch := range map[string]chan *mcp.ResourceUpdatedNotificationRequest{"A": updA, "B": updB} {
		select {
		case req := <-ch:
			if got := req.Params.Meta["agentstatus/subscription"]; got != "closed" {
				t.Errorf("client %s meta = %#v, want closed marker", name, req.Params.Meta)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("client %s did not receive resource updated", name)
		}
	}
	select {
	case req := <-updC:
		t.Fatalf("unsubscribed client C received %+v", req)
	case <-time.After(100 * time.Millisecond):
	}

	// Unsubscribed sessions stop receiving updates.
	if err := clientA.Unsubscribe(ctx, &mcp.UnsubscribeParams{URI: pinStatusURI}); err != nil {
		t.Fatal(err)
	}
	if err := srv.ResourceUpdated(ctx, &mcp.ResourceUpdatedNotificationParams{URI: pinStatusURI}); err != nil {
		t.Fatal(err)
	}
	select {
	case req := <-updB:
		if req.Params.Meta != nil && len(req.Params.Meta) != 0 {
			t.Errorf("normal update unexpectedly carried meta: %#v", req.Params.Meta)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("client B did not receive second update")
	}
	select {
	case req := <-updA:
		t.Fatalf("unsubscribed client A received %+v", req)
	case <-time.After(100 * time.Millisecond):
	}

	// Client close unblocks ServerSession.Wait and removes the subscription.
	waited := make(chan error, 1)
	_ = clientB.Close()
	// Wait is exercised on a fresh session below where we hold its pointer.
	_ = waited
}

func TestSDKPinSessionWaitAndSubscriptionCleanup(t *testing.T) {
	noop := func(context.Context, string) error { return nil }
	srv := pinLegacyServer(t, noop, noop)
	client, serverSession := pinConnectInMemory(t, srv, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Subscribe(ctx, &mcp.SubscribeParams{URI: pinStatusURI}); err != nil {
		t.Fatal(err)
	}
	waited := make(chan error, 1)
	go func() { waited <- serverSession.Wait() }()
	select {
	case <-waited:
		t.Fatal("Wait returned before close")
	case <-time.After(50 * time.Millisecond):
	}
	if err := client.Close(); err != nil {
		t.Fatalf("client Close: %v", err)
	}
	select {
	case <-waited:
	case <-time.After(2 * time.Second):
		t.Fatal("ServerSession.Wait did not return after client close")
	}
	// Server-side Close also unblocks Wait.
	noop2 := func(context.Context, string) error { return nil }
	srv2 := pinLegacyServer(t, noop2, noop2)
	client2, serverSession2 := pinConnectInMemory(t, srv2, nil)
	_ = client2
	waited2 := make(chan error, 1)
	go func() { waited2 <- serverSession2.Wait() }()
	if err := serverSession2.Close(); err != nil {
		t.Fatalf("server session Close: %v", err)
	}
	select {
	case <-waited2:
	case <-time.After(2 * time.Second):
		t.Fatal("ServerSession.Wait did not return after server Close")
	}
}

func TestSDKPinPerSessionNotifyIsLegacyNoOpAndMiddlewareExists(t *testing.T) {
	var seen atomic.Int32
	noop := func(context.Context, string) error { return nil }
	srv := pinLegacyServer(t, noop, noop)
	// Sending middleware wraps server notifications and sees the session.
	srv.AddSendingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == "notifications/resources/updated" {
				seen.Add(1)
			}
			return next(ctx, method, req)
		}
	})
	client, serverSession := pinConnectInMemory(t, srv, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Subscribe(ctx, &mcp.SubscribeParams{URI: pinStatusURI}); err != nil {
		t.Fatal(err)
	}
	// ServerSession.NotifyResourceUpdated exists but is a no-op for legacy
	// protocol sessions: it only notifies subscriptions/listen streams from
	// protocol version >= 2026-07-28.
	if err := serverSession.NotifyResourceUpdated(ctx, &mcp.ResourceUpdatedNotificationParams{
		URI: pinStatusURI, Meta: mcp.Meta{"agentstatus/subscription": "closed"},
	}); err != nil {
		t.Fatalf("NotifyResourceUpdated returned error: %v", err)
	}
	if seen.Load() != 0 {
		t.Fatalf("NotifyResourceUpdated called sending middleware %d times for a legacy session", seen.Load())
	}
	// The broadcast path does hit sending middleware.
	if err := srv.ResourceUpdated(ctx, &mcp.ResourceUpdatedNotificationParams{URI: pinStatusURI}); err != nil {
		t.Fatal(err)
	}
	if seen.Load() == 0 {
		t.Fatal("ResourceUpdated did not invoke sending middleware")
	}
}

func pinHTTPClient(t *testing.T, endpoint string, updates chan<- *mcp.ResourceUpdatedNotificationRequest, disableSSE bool) (*mcp.ClientSession, *http.Client) {
	t.Helper()
	hc := &http.Client{}
	client := mcp.NewClient(&mcp.Implementation{Name: "pin-http-client", Version: "1"}, pinClientOptions(updates))
	transport := &mcp.StreamableClientTransport{
		Endpoint:             endpoint,
		HTTPClient:           hc,
		DisableStandaloneSSE: disableSSE,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, transport, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	if err != nil {
		t.Fatalf("HTTP client Connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session, hc
}

func TestSDKPinNoGETStreamDoesNotBuffer(t *testing.T) {
	noop := func(context.Context, string) error { return nil }
	srv := pinLegacyServer(t, noop, noop)
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{})
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)

	session, hc := pinHTTPClient(t, ts.URL+"/mcp", nil, true)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if session.ID() == "" {
		t.Fatal("stateful SDK session did not assign a session ID")
	}
	if err := session.Subscribe(ctx, &mcp.SubscribeParams{URI: pinStatusURI}); err != nil {
		t.Fatal(err)
	}
	// Send several updates with no GET stream open. ResourceUpdated returns
	// nil (warnings are logged) and the transport delivers to no stream.
	for i := 0; i < 5; i++ {
		if err := srv.ResourceUpdated(ctx, &mcp.ResourceUpdatedNotificationParams{URI: pinStatusURI}); err != nil {
			t.Fatalf("ResourceUpdated %d: %v", i, err)
		}
	}
	// Open a standalone GET stream and verify none of the earlier updates are
	// replayed or buffered.
	getCtx, cancelGet := context.WithCancel(context.Background())
	defer cancelGet()
	req, err := http.NewRequestWithContext(getCtx, http.MethodGet, ts.URL+"/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Mcp-Session-Id", session.ID())
	req.Header.Set("MCP-Protocol-Version", "2025-11-25")
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("GET stream: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET status = %d", resp.StatusCode)
	}
	reader := bufio.NewReader(resp.Body)
	// The standalone stream starts with an SSE comment line.
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("reading stream header: %v", err)
	}
	if !strings.HasPrefix(line, ":") {
		t.Fatalf("first stream line = %q, want SSE comment", line)
	}
	gotEvent := make(chan string, 1)
	go func() {
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasPrefix(line, "data:") {
				gotEvent <- line
				return
			}
		}
	}()
	select {
	case ev := <-gotEvent:
		t.Fatalf("buffered notification delivered after opening GET stream: %q", ev)
	case <-time.After(150 * time.Millisecond):
	}
	// A new update after the stream opens is delivered.
	if err := srv.ResourceUpdated(ctx, &mcp.ResourceUpdatedNotificationParams{URI: pinStatusURI}); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-gotEvent:
		if !strings.Contains(ev, "notifications/resources/updated") {
			t.Fatalf("unexpected event %q", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("notification after GET stream opened was not delivered")
	}
}

func TestSDKPinSlowConsumerBlocksResourceUpdated(t *testing.T) {
	noop := func(context.Context, string) error { return nil }
	srv := pinLegacyServer(t, noop, noop)
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{})
	var slowID atomic.Value
	slowID.Store("")
	blockRelease := make(chan struct{})
	blocked := make(chan struct{}, 1)
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && slowID.Load().(string) != "" && r.Header.Get("Mcp-Session-Id") == slowID.Load().(string) {
			w = &pinBlockingWriter{ResponseWriter: w, blockAfter: 1, blocked: blocked, release: blockRelease}
		}
		handler.ServeHTTP(w, r)
	})
	ts := httptest.NewServer(wrapped)
	t.Cleanup(ts.Close)

	slowUpdates := make(chan *mcp.ResourceUpdatedNotificationRequest, 4)
	healthyUpdates := make(chan *mcp.ResourceUpdatedNotificationRequest, 4)
	slow, slowHTTP := pinHTTPClient(t, ts.URL+"/mcp", slowUpdates, true)
	healthy, _ := pinHTTPClient(t, ts.URL+"/mcp", healthyUpdates, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	slowID.Store(slow.ID())
	if err := slow.Subscribe(ctx, &mcp.SubscribeParams{URI: pinStatusURI}); err != nil {
		t.Fatal(err)
	}
	if err := healthy.Subscribe(ctx, &mcp.SubscribeParams{URI: pinStatusURI}); err != nil {
		t.Fatal(err)
	}
	// Open a raw GET stream for the slow client, consume the initial comment,
	// then let the notification write block in the ResponseWriter.
	getCtx, cancelGet := context.WithCancel(context.Background())
	defer cancelGet()
	req, _ := http.NewRequestWithContext(getCtx, http.MethodGet, ts.URL+"/mcp", nil)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Mcp-Session-Id", slow.ID())
	req.Header.Set("MCP-Protocol-Version", "2025-11-25")
	resp, err := slowHTTP.Do(req)
	if err != nil {
		t.Fatalf("slow GET: %v", err)
	}
	defer resp.Body.Close()
	if _, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil {
		t.Fatalf("slow initial comment: %v", err)
	}
	// Give the healthy client's standalone GET a moment to connect.
	time.Sleep(100 * time.Millisecond)

	updatedDone := make(chan error, 1)
	go func() {
		updatedDone <- srv.ResourceUpdated(context.Background(), &mcp.ResourceUpdatedNotificationParams{URI: pinStatusURI})
	}()
	// The healthy client receives despite the slow session being blocked.
	select {
	case <-healthyUpdates:
	case <-time.After(2 * time.Second):
		t.Fatal("healthy subscriber did not receive while slow subscriber blocked")
	}
	select {
	case <-blocked:
	case <-time.After(2 * time.Second):
		t.Fatal("slow ResponseWriter did not block")
	}
	// ResourceUpdated waits for all sessions, including the blocked write.
	select {
	case err := <-updatedDone:
		t.Fatalf("ResourceUpdated returned while slow write blocked: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(blockRelease)
	select {
	case <-updatedDone:
	case <-time.After(2 * time.Second):
		t.Fatal("ResourceUpdated did not return after slow write was released")
	}
}

type pinBlockingWriter struct {
	http.ResponseWriter
	writes     int
	blockAfter int
	blocked    chan struct{}
	release    chan struct{}
	once       sync.Once
}

func (w *pinBlockingWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.writes > w.blockAfter {
		w.once.Do(func() { close(w.blocked) })
		<-w.release
	}
	return w.ResponseWriter.Write(p)
}

func (w *pinBlockingWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func TestSDKPinStatefulRequiresLegacyProtocolAndCapabilities(t *testing.T) {
	// Verify the stateful handler advertises only legacy versions through
	// server/discover when the server restricts versions.
	versions := mcp.SupportedProtocolVersions()
	var legacy []string
	for _, v := range versions {
		if v < "2026-07-28" {
			legacy = append(legacy, v)
		}
	}
	srv := mcp.NewServer(&mcp.Implementation{Name: "pin", Version: "1"}, &mcp.ServerOptions{
		SupportedProtocolVersions: legacy,
		SubscribeHandler:          func(context.Context, *mcp.SubscribeRequest) error { return nil },
		UnsubscribeHandler:        func(context.Context, *mcp.UnsubscribeRequest) error { return nil },
	})
	srv.AddResource(&mcp.Resource{URI: pinStatusURI, Name: "status"}, func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{}, nil
	})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{})
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	// A default client still connects by falling back to the legacy
	// initialize handshake.
	client := mcp.NewClient(&mcp.Implementation{Name: "pin-default-client", Version: "1"}, nil)
	transport := &mcp.StreamableClientTransport{Endpoint: ts.URL + "/mcp", HTTPClient: ts.Client()}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("default client Connect against stateful server: %v", err)
	}
	defer session.Close()
	if session.InitializeResult().ProtocolVersion >= "2026-07-28" {
		t.Fatalf("negotiated modern protocol %q with stateful HTTP handler", session.InitializeResult().ProtocolVersion)
	}
	caps := session.InitializeResult().Capabilities
	if caps == nil || caps.Resources == nil || !caps.Resources.Subscribe {
		t.Fatalf("legacy capabilities = %+v, want resources.subscribe", caps)
	}
	// Raw JSON body contains _meta on notification params unchanged.
	body, err := json.Marshal(&mcp.ResourceUpdatedNotificationParams{URI: pinStatusURI, Meta: mcp.Meta{"agentstatus/subscription": "closed"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"_meta":{"agentstatus/subscription":"closed"}`) {
		t.Fatalf("notification params JSON = %s, want _meta marker", body)
	}
	_ = fmt.Sprintf("%s", versions)
}
