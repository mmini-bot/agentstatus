package serve

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/mcpserver"
	"github.com/mmini-bot/agentstatus/internal/pinning"
	"github.com/mmini-bot/agentstatus/internal/policy"
)

type m5ServeAuthRoundTripper struct {
	base  http.RoundTripper
	token string
}

func (a m5ServeAuthRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	clone.Header.Set("Authorization", "Bearer "+a.token)
	base := a.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(clone)
}

func TestServeStartSubscriptionWiringOverTLS(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath, pin := writeServeSyntheticCert(t, dir, "m5sub")
	now := time.Now().UTC().Truncate(time.Second)
	token := "tok_serve_m5_sub"
	entry := policy.NewEntry("reader", policy.LevelProgress, token, []string{"agent-serve-m5"}, nil, now.Add(-time.Hour), now.Add(2*time.Hour))
	data, err := json.MarshalIndent([]policy.Entry{entry}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(dir, "tokens.json")
	if err := os.WriteFile(tokenPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	addr := freeTCPAddr(t, "127.0.0.1")
	ep, err := Start(context.Background(), Config{
		AgentID:     "agent-serve-m5",
		Listen:      addr,
		RuntimeDir:  shortRuntimeDir(t),
		TLSCertFile: certPath,
		TLSKeyFile:  keyPath,
		TokenFile:   tokenPath,
		Retention:   Duration(time.Hour),
		Subscriptions: &SubscriptionsConfig{
			MinInterval: Duration(time.Second),
		},
	}, nil)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { ep.Stop(); _ = ep.Wait() })

	tlsCfg, err := pinning.BuildTLSConfig([]string{pin}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	base := &http.Transport{TLSClientConfig: tlsCfg}
	client := &http.Client{Transport: m5ServeAuthRoundTripper{base: base, token: token}}
	endpointURL := "https://" + dialTargetFor(ep.Addr()) + mcpserver.MCPPath

	post := func(sessionID, body string) ([]byte, *http.Response) {
		req, err := http.NewRequest(http.MethodPost, endpointURL, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version", "2025-11-25")
		if sessionID != "" {
			req.Header.Set("Mcp-Session-Id", sessionID)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST: %v", err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return raw, resp
	}

	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"serve-raw-client","version":"1"}}}`
	initResp, resp := post("", initBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("initialize status=%d body=%s", resp.StatusCode, initResp)
	}
	sessionID := resp.Header.Get("Mcp-Session-Id")
	if sessionID == "" {
		t.Fatal("initialize did not return Mcp-Session-Id")
	}
	if _, resp := post(sessionID, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		t.Fatalf("initialized notification status=%d", resp.StatusCode)
	}
	subBody, resp := post(sessionID, `{"jsonrpc":"2.0","id":2,"method":"resources/subscribe","params":{"uri":"status://self"}}`)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(subBody), `"error"`) {
		t.Fatalf("subscribe status=%d body=%s", resp.StatusCode, subBody)
	}

	// Open the standalone SSE stream with raw HTTP and receive a real
	// notification without importing the MCP SDK in the serve package.
	getCtx, cancelGet := context.WithCancel(context.Background())
	defer cancelGet()
	getReq, _ := http.NewRequestWithContext(getCtx, http.MethodGet, endpointURL, nil)
	getReq.Header.Set("Accept", "text/event-stream")
	getReq.Header.Set("Mcp-Session-Id", sessionID)
	getReq.Header.Set("MCP-Protocol-Version", "2025-11-25")
	getResp, err := client.Do(getReq)
	if err != nil {
		t.Fatalf("GET stream: %v", err)
	}
	defer getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET stream status=%d", getResp.StatusCode)
	}
	reader := bufio.NewReader(getResp.Body)
	if line, err := reader.ReadString('\n'); err != nil || !strings.HasPrefix(line, ":") {
		t.Fatalf("initial SSE line = %q err=%v", line, err)
	}
	events := make(chan string, 4)
	go func() {
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			if strings.Contains(line, "notifications/resources/updated") {
				select {
				case events <- line:
				default:
				}
			}
		}
	}()
	ep.Store().SetProgress(endpoint.Progress{Phase: "serve-sub"})
	select {
	case <-events:
	case <-time.After(2 * time.Second):
		t.Fatal("no subscription notification from serve endpoint")
	}
	// Stopping an endpoint with an open subscribed session must close the
	// session/stream rather than waiting out the HTTP shutdown timeout.
	start := time.Now()
	ep.Stop()
	done := make(chan error, 1)
	go func() { done <- ep.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("endpoint Wait: %v", err)
		}
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("endpoint shutdown with active subscriber took %v", elapsed)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("endpoint stop hung with active subscription")
	}
}
