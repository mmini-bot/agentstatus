package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/roster"
)

type reviewMCPConfig struct {
	statusBody   string
	stallStatus  bool
	stallDelete  bool
	deleteStart  chan struct{}
	refuseCode   string
	refuseStatus int
	refuseOnce   bool
	retryAfter   string
	onRequest    func(auth string)
}

type reviewMCP struct {
	cfg      reviewMCPConfig
	srv      *httptest.Server
	addr     string
	requests atomic.Int64
	mu       sync.Mutex
	headers  []string
}

func startReviewMCP(t *testing.T, cfg reviewMCPConfig) *reviewMCP {
	t.Helper()
	m := &reviewMCP{cfg: cfg}
	m.srv = httptest.NewTLSServer(http.HandlerFunc(m.handle))
	m.addr = strings.TrimPrefix(m.srv.URL, "https://")
	t.Cleanup(m.srv.Close)
	return m
}

func (m *reviewMCP) handle(w http.ResponseWriter, r *http.Request) {
	m.requests.Add(1)
	auth := r.Header.Get("AgentStatus-Auth")
	if auth != "" {
		m.mu.Lock()
		m.headers = append(m.headers, auth)
		m.mu.Unlock()
	}
	if m.cfg.onRequest != nil {
		m.cfg.onRequest(auth)
	}
	if m.cfg.refuseCode != "" && (!m.cfg.refuseOnce || m.requests.Load() == 1) {
		status := m.cfg.refuseStatus
		if status == 0 {
			status = http.StatusUnauthorized
		}
		w.Header().Set("AgentStatus-Error", m.cfg.refuseCode)
		if m.cfg.retryAfter != "" {
			w.Header().Set("Retry-After", m.cfg.retryAfter)
		}
		w.WriteHeader(status)
		return
	}
	if r.Method == http.MethodDelete {
		if m.cfg.deleteStart != nil {
			select {
			case m.cfg.deleteStart <- struct{}{}:
			default:
			}
		}
		if m.cfg.stallDelete {
			<-r.Context().Done()
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read failed", http.StatusBadRequest)
		return
	}
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if len(req.ID) == 0 || string(req.ID) == "null" {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if m.cfg.stallStatus {
		if req.Method == "resources/read" {
			<-r.Context().Done()
			return
		}
		if req.Method == "tools/call" {
			var params struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(req.Params, &params)
			if params.Name == "get_status" {
				<-r.Context().Done()
				return
			}
		}
	}
	var result any
	switch req.Method {
	case "initialize":
		result = map[string]any{
			"protocolVersion": mcpProtocolVersion,
			"capabilities": map[string]any{
				"resources": map[string]any{},
				"tools":     map[string]any{},
			},
		}
	case "tools/call":
		var params struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(req.Params, &params)
		text := m.cfg.statusBody
		if params.Name == "whoami" {
			text = `{"level":"progress"}`
		}
		result = map[string]any{
			"content": []map[string]any{{"type": "text", "text": text}},
		}
	case "resources/read":
		result = map[string]any{
			"contents": []map[string]any{{
				"uri": "status://self", "mimeType": "application/json", "text": m.cfg.statusBody,
			}},
		}
	default:
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"method not found"}}`, string(req.ID))
		return
	}
	data, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      json.RawMessage(req.ID),
		"result":  result,
	})
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if req.Method == "initialize" {
		w.Header().Set("Mcp-Session-Id", "review-session")
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func reviewStatus(agentID, state string) string {
	return fmt.Sprintf(`{"schema":1,"agent_id":%q,"level":"progress","availability":{"effective":%q,"since":"2026-12-27T10:00:00Z"},"withheld":[]}`, agentID, state)
}

func reviewSelected(agentID string, m *reviewMCP, notBefore, issuedAt, notAfter time.Time) selectedAgent {
	return selectedAgent{
		agentID:    agentID,
		nodeID:     "node-a",
		address:    m.addr,
		audience:   agentID + "@node-a.example.net",
		listenHost: "node-a.example.net",
		pins:       []string{rosterSPKIPin(m.srv.Certificate())},
		notBefore:  notBefore,
		issuedAt:   issuedAt,
		notAfter:   notAfter,
	}
}

func reviewOptions(timeout time.Duration) *options {
	return &options{
		nodeID:   "node-c",
		path:     "/mcp",
		cred:     "auto",
		skew:     60 * time.Second,
		timeout:  timeout,
		parallel: 1,
	}
}

func TestReviewPrepareStatusRejectsInvalidSnapshots(t *testing.T) {
	malformed := []string{
		`null`,
		`{}`,
		`[]`,
		`{"schema":1,"agent_id":"a1"}`,
		`{"schema":1,"agent_id":"a1","availability":null}`,
		`{"schema":1,"agent_id":"a1","availability":{"effective":""}}`,
		`{"schema":1,"agent_id":"a1","availability":{"effective":"bogus"}}`,
		`{"availability":{"effective":"busy"}}`,
		`{"schema":2,"agent_id":"a1","availability":{"effective":"busy"}}`,
		`{"schema":1,"agent_id":"","availability":{"effective":"busy"}}`,
	}
	for _, raw := range malformed {
		_, _, err := prepareStatus([]byte(raw), false)
		if err == nil {
			t.Errorf("prepareStatus(%s) succeeded, want protocol error", raw)
			continue
		}
		if got := classifyError(err); got != "protocol_error" {
			t.Errorf("prepareStatus(%s) error code = %q, want protocol_error", raw, got)
		}
	}
	for state := range stateValues {
		raw := reviewStatus("a1", state)
		_, view, err := prepareStatus([]byte(raw), false)
		if err != nil {
			t.Errorf("prepareStatus state %q rejected: %v", state, err)
			continue
		}
		if view.state() != state {
			t.Errorf("view state = %q, want %q", view.state(), state)
		}
	}
}

func TestReviewQueryAgentRejectsMalformedStatusSnapshot(t *testing.T) {
	base := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	priv := testKey(t, "node-c").Private
	for _, body := range []string{`null`, `{}`} {
		m := startReviewMCP(t, reviewMCPConfig{statusBody: body})
		sa := reviewSelected("a1", m, base.Add(-time.Hour), base.Add(-time.Hour), base.Add(time.Hour))
		res := queryAgent(sa, priv, reviewOptions(time.Second), "", func() time.Time { return base })
		if res.Reachable || res.Error == nil || *res.Error != "protocol_error" || res.state != "unknown" {
			t.Fatalf("status %s result = %+v, want protocol_error unknown", body, res)
		}
	}
}

func TestReviewRefusalHeaderCodeIsSanitized(t *testing.T) {
	base := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	priv := testKey(t, "node-c").Private
	const secret = "TOP-SECRET-HEADER-9f3a"
	m := startReviewMCP(t, reviewMCPConfig{refuseCode: secret, refuseStatus: http.StatusUnauthorized})
	sa := reviewSelected("a1", m, base.Add(-time.Hour), base.Add(-time.Hour), base.Add(time.Hour))
	res := queryAgent(sa, priv, reviewOptions(time.Second), "", func() time.Time { return base })
	if res.Reachable || res.Error == nil || *res.Error != "auth:unknown_error" {
		t.Fatalf("refusal result = %+v, want auth:unknown_error", res)
	}
	var textOut, jsonOut bytes.Buffer
	if err := writeText(&textOut, []agentResult{res}); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(&jsonOut, []agentResult{res}); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{textOut.String(), jsonOut.String()} {
		if strings.Contains(out, secret) {
			t.Fatalf("output leaked refusal header content: %s", out)
		}
		if !strings.Contains(out, "auth:unknown_error") {
			t.Fatalf("output missing safe refusal code: %s", out)
		}
	}
	if normalizeRefusalCode("credential_expired") != "credential_expired" {
		t.Fatal("known refusal code was not preserved")
	}
	if got := classifyError(&authRefusal{Code: "credential_expired", Status: http.StatusUnauthorized}); got != "auth:credential_expired" {
		t.Fatalf("known refusal classification = %q", got)
	}
}

func TestReviewQueryAgentCleanupBoundedByAgentDeadline(t *testing.T) {
	base := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	priv := testKey(t, "node-c").Private
	status := reviewStatus("a1", "busy")

	t.Run("stalled DELETE", func(t *testing.T) {
		started := make(chan struct{}, 1)
		m := startReviewMCP(t, reviewMCPConfig{
			statusBody: status, stallDelete: true, deleteStart: started,
		})
		sa := reviewSelected("a1", m, base.Add(-time.Hour), base.Add(-time.Hour), base.Add(time.Hour))
		opts := reviewOptions(300 * time.Millisecond)
		start := time.Now()
		res := queryAgent(sa, priv, opts, "", func() time.Time { return base })
		elapsed := time.Since(start)
		if !res.Reachable || res.Error != nil || res.state != "busy" {
			t.Fatalf("result = %+v, want reachable busy", res)
		}
		if elapsed > 1500*time.Millisecond {
			t.Fatalf("query with stalled DELETE took %v, must be bounded by the agent deadline", elapsed)
		}
		select {
		case <-started:
		default:
			t.Fatal("DELETE was not attempted")
		}
	})

	t.Run("timed-out status request", func(t *testing.T) {
		m := startReviewMCP(t, reviewMCPConfig{statusBody: status, stallStatus: true})
		sa := reviewSelected("a1", m, base.Add(-time.Hour), base.Add(-time.Hour), base.Add(time.Hour))
		opts := reviewOptions(250 * time.Millisecond)
		start := time.Now()
		res := queryAgent(sa, priv, opts, "", func() time.Time { return base })
		elapsed := time.Since(start)
		if res.Reachable || res.Error == nil || *res.Error != "timeout" || res.state != "unknown" {
			t.Fatalf("result = %+v, want timeout unknown", res)
		}
		if elapsed > 1500*time.Millisecond {
			t.Fatalf("timed-out status request took %v, must be bounded by the agent deadline", elapsed)
		}
	})
}

func TestReviewNonceCacheFullRetryRequiresValidRetryAfter(t *testing.T) {
	cases := []struct {
		name         string
		retryAfter   string
		alwaysRefuse bool
		wantRequests int64
		wantCode     string
		wantDelay    time.Duration
	}{
		{name: "missing header", retryAfter: "", wantRequests: 1, wantCode: "nonce_cache_full"},
		{name: "malformed header", retryAfter: "soon", wantRequests: 1, wantCode: "nonce_cache_full"},
		{name: "negative header", retryAfter: "-1", wantRequests: 1, wantCode: "nonce_cache_full"},
		{name: "valid header", retryAfter: "1", wantRequests: 2, wantDelay: 900 * time.Millisecond},
		{name: "repeated refusal", retryAfter: "0", alwaysRefuse: true, wantRequests: 2, wantCode: "nonce_cache_full"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := requests.Add(1)
				if tc.alwaysRefuse || n == 1 {
					w.Header().Set("AgentStatus-Error", "nonce_cache_full")
					if tc.retryAfter != "" {
						w.Header().Set("Retry-After", tc.retryAfter)
					}
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("ok"))
			}))
			defer srv.Close()
			client := newRPCClient(srv.URL+"/mcp", &http.Client{Timeout: 5 * time.Second})
			start := time.Now()
			resp, _, err := client.do(context.Background(), http.MethodPost, []byte(`{}`))
			elapsed := time.Since(start)
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			if got := requests.Load(); got != tc.wantRequests {
				t.Fatalf("requests = %d, want %d (err=%v)", got, tc.wantRequests, err)
			}
			if tc.wantCode == "" {
				if err != nil {
					t.Fatalf("retry failed: %v", err)
				}
			} else {
				var refusal *authRefusal
				if !errors.As(err, &refusal) || refusal.Code != tc.wantCode {
					t.Fatalf("error = %v, want auth refusal %q", err, tc.wantCode)
				}
			}
			if tc.wantDelay > 0 && elapsed < tc.wantDelay {
				t.Fatalf("retry delay %v is shorter than %v", elapsed, tc.wantDelay)
			}
		})
	}
	if got := parseRetryAfter("+1"); got != -1 {
		t.Fatalf("parseRetryAfter(+1) = %v, want -1", got)
	}
	if got := parseRetryAfter("1"); got != time.Second {
		t.Fatalf("parseRetryAfter(1) = %v, want 1s", got)
	}
}

func TestReviewCredentialSelectedAtQueryStart(t *testing.T) {
	base := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	now := base
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(t time.Time) {
		mu.Lock()
		now = t
		mu.Unlock()
	}
	var once sync.Once
	m := startReviewMCP(t, reviewMCPConfig{
		statusBody: reviewStatus("a1", "busy"),
		onRequest: func(string) {
			once.Do(func() { advance(base.Add(2 * time.Minute)) })
		},
	})
	coord := testKey(t, "coord")
	nodeA := testKey(t, "node-a")
	nodeB := testKey(t, "node-b")
	nodeC := testKey(t, "node-c")
	pin := rosterSPKIPin(m.srv.Certificate())
	spec := rosterSpec{
		seq: 1, coord: coord, nodeA: nodeA, nodeB: nodeB, nodeC: nodeC,
		listenA: "node-a.example.net:8443", listenB: "node-b.example.net:8443",
		pinA: pin, pinB: pin,
		notBefore: base.Add(-time.Hour), issuedAt: base.Add(-time.Hour), notAfter: base.Add(24 * time.Hour),
		credentials: []roster.Credential{
			{ID: "cred-a1", Node: "node-c", Scope: "read", Agents: []string{"a1"}, HolderFor: []string{}, NotBefore: base.Add(-time.Hour), NotAfter: base.Add(time.Hour)},
			{ID: "cred-b1", Node: "node-c", Scope: "read", Agents: []string{"b1"}, HolderFor: []string{}, NotBefore: base.Add(-time.Hour), NotAfter: base.Add(time.Minute)},
		},
	}
	snap := testSnapshot(t, spec)
	selected, err := selectAgents(snap, &options{nodeID: "node-c"}, map[string]string{
		"a1": m.addr, "b1": m.addr,
	})
	if err != nil {
		t.Fatal(err)
	}
	table := map[string]int{"observe": 1, "read": 2, "operate": 3, "hold": 4}
	results := queryAgents(selected, snap, nodeC.Private, reviewOptions(2*time.Second), table, clock)
	if len(results) != 2 {
		t.Fatalf("results = %d, want 2", len(results))
	}
	byID := mapResults(results)
	if a := byID["a1"]; !a.Reachable || a.Credential == nil || *a.Credential != "cred-a1" {
		t.Fatalf("a1 = %+v, want reachable with cred-a1", a)
	}
	if b := byID["b1"]; !b.Reachable || b.Credential != nil {
		t.Fatalf("b1 = %+v, want reachable without an expired queued credential", b)
	}
}

func TestReviewRosterValidityEnforcedAtBoundariesAndRetries(t *testing.T) {
	base := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	priv := testKey(t, "node-c").Private
	status := reviewStatus("a1", "busy")
	skew := 5 * time.Minute
	notBefore := base.Add(-time.Hour)
	issuedAt := base.Add(-30 * time.Minute)
	notAfter := base.Add(time.Hour)

	cases := []struct {
		name       string
		at         time.Time
		wantError  string
		wantReach  bool
		wantNoReqs bool
	}{
		{name: "before lower skew boundary", at: issuedAt.Add(-skew - time.Second), wantError: "auth:roster_not_yet_valid", wantNoReqs: true},
		{name: "at lower skew boundary", at: issuedAt.Add(-skew), wantReach: true},
		{name: "inside window", at: base, wantReach: true},
		{name: "before upper skew boundary", at: notAfter.Add(skew - time.Second), wantReach: true},
		{name: "at upper skew boundary", at: notAfter.Add(skew), wantError: "auth:roster_expired", wantNoReqs: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := startReviewMCP(t, reviewMCPConfig{statusBody: status})
			sa := reviewSelected("a1", m, notBefore, issuedAt, notAfter)
			opts := reviewOptions(time.Second)
			opts.skew = skew
			at := tc.at
			res := queryAgent(sa, priv, opts, "", func() time.Time { return at })
			if res.Reachable != tc.wantReach {
				t.Fatalf("result = %+v, want reachable=%v", res, tc.wantReach)
			}
			if tc.wantError != "" {
				if res.Error == nil || *res.Error != tc.wantError || res.state != "unknown" {
					t.Fatalf("result = %+v, want error %q unknown", res, tc.wantError)
				}
			}
			if tc.wantNoReqs && m.requests.Load() != 0 {
				t.Fatalf("requests = %d, want 0 before roster validity", m.requests.Load())
			}
		})
	}

	t.Run("roster expiry during retry", func(t *testing.T) {
		var mu sync.Mutex
		now := base
		clock := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}
		advance := func(t time.Time) {
			mu.Lock()
			now = t
			mu.Unlock()
		}
		var once sync.Once
		m := startReviewMCP(t, reviewMCPConfig{
			refuseCode: "nonce_cache_full", refuseStatus: http.StatusServiceUnavailable, retryAfter: "0",
			onRequest: func(string) {
				once.Do(func() { advance(notAfter.Add(skew + time.Second)) })
			},
		})
		sa := reviewSelected("a1", m, notBefore, issuedAt, notAfter)
		opts := reviewOptions(time.Second)
		opts.skew = skew
		res := queryAgent(sa, priv, opts, "", clock)
		if res.Reachable || res.Error == nil || *res.Error != "auth:roster_expired" || res.state != "unknown" {
			t.Fatalf("result = %+v, want auth:roster_expired unknown", res)
		}
		if got := m.requests.Load(); got != 1 {
			t.Fatalf("requests = %d, want 1; retry must not connect after roster expiry", got)
		}
	})
}

func headerMembers(t *testing.T, header string) map[string]string {
	t.Helper()
	members := map[string]string{}
	for _, part := range strings.Split(header, ";") {
		part = strings.TrimSpace(part)
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			t.Fatalf("malformed header member %q", part)
		}
		members[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
	}
	return members
}

func TestReviewExplicitCredentialValidityRevocationAndHolder(t *testing.T) {
	base := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	table := map[string]int{"observe": 1, "read": 2, "operate": 3, "hold": 4}
	coord := testKey(t, "coord")
	nodeA := testKey(t, "node-a")
	nodeB := testKey(t, "node-b")
	nodeC := testKey(t, "node-c")
	spec := rosterSpec{
		seq: 1, coord: coord, nodeA: nodeA, nodeB: nodeB, nodeC: nodeC,
		listenA: "node-a.example.net:8443", listenB: "node-b.example.net:8443",
		pinA: strings.Repeat("a", 64), pinB: strings.Repeat("b", 64),
		notBefore: base.Add(-time.Hour), issuedAt: base.Add(-time.Hour), notAfter: base.Add(24 * time.Hour),
		agentHolders: []string{"node-c"},
		revokedCreds: []roster.RevokedCredential{{ID: "cred-revoked", Seq: 1}},
		credentials: []roster.Credential{
			{ID: "cred-expired", Node: "node-c", Scope: "read", Agents: []string{"a1"}, HolderFor: []string{}, NotBefore: base.Add(-time.Hour), NotAfter: base.Add(time.Minute)},
			{ID: "cred-future", Node: "node-c", Scope: "read", Agents: []string{"a1"}, HolderFor: []string{}, NotBefore: base.Add(time.Hour), NotAfter: base.Add(2 * time.Hour)},
			{ID: "cred-hold-no-for", Node: "node-c", Scope: "hold", Agents: []string{"a1"}, HolderFor: []string{}, NotBefore: base.Add(-time.Hour), NotAfter: base.Add(time.Hour)},
			{ID: "cred-hold-ok", Node: "node-c", Scope: "hold", Agents: []string{"a1"}, HolderFor: []string{"a1"}, NotBefore: base.Add(-time.Hour), NotAfter: base.Add(time.Hour)},
		},
	}
	snap := testSnapshot(t, spec)
	at := base.Add(5 * time.Minute)
	if got := selectCredential(snap, "node-c", "a1", table, true, at, 60*time.Second, "cred-expired"); got != "" {
		t.Fatalf("expired explicit credential = %q, want empty", got)
	}
	if got := selectCredential(snap, "node-c", "a1", table, true, at, 60*time.Second, "cred-future"); got != "" {
		t.Fatalf("not-yet-valid explicit credential = %q, want empty", got)
	}
	if got := selectCredential(snap, "node-c", "a1", table, true, at, 60*time.Second, "cred-revoked"); got != "" {
		t.Fatalf("revoked explicit credential = %q, want empty", got)
	}
	if got := selectCredential(snap, "node-c", "a1", table, true, at, 60*time.Second, "cred-hold-no-for"); got != "" {
		t.Fatalf("holder_for-less explicit credential = %q, want empty", got)
	}
	if got := selectCredential(snap, "node-c", "a1", table, true, at, 60*time.Second, "cred-hold-ok"); got != "cred-hold-ok" {
		t.Fatalf("eligible explicit holder credential = %q, want cred-hold-ok", got)
	}

	// End-to-end with injected clock: no request may carry an ineligible
	// explicit credential, and the result must not report one.
	m := startReviewMCP(t, reviewMCPConfig{statusBody: reviewStatus("a1", "busy")})
	pin := rosterSPKIPin(m.srv.Certificate())
	spec.pinA = pin
	spec.pinB = pin
	snap = testSnapshot(t, spec)
	selected, err := selectAgents(snap, &options{nodeID: "node-c", agentIDs: []string{"a1"}}, map[string]string{"a1": m.addr})
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"cred-expired", "cred-future", "cred-revoked", "cred-hold-no-for"} {
		t.Run(mode, func(t *testing.T) {
			m.mu.Lock()
			m.headers = nil
			m.mu.Unlock()
			opts := reviewOptions(2 * time.Second)
			opts.cred = mode
			results := queryAgents(selected, snap, nodeC.Private, opts, table, func() time.Time { return at })
			if len(results) != 1 {
				t.Fatalf("results = %d, want 1", len(results))
			}
			res := results[0]
			if !res.Reachable || res.Error != nil || res.Credential != nil {
				t.Fatalf("result = %+v, want reachable without credential", res)
			}
			m.mu.Lock()
			headers := append([]string(nil), m.headers...)
			m.mu.Unlock()
			if len(headers) == 0 {
				t.Fatal("no signed requests recorded")
			}
			for _, header := range headers {
				if members := headerMembers(t, header); members["cred"] != "" {
					t.Fatalf("ineligible explicit credential %q was sent in %q", members["cred"], header)
				}
			}
		})
	}
}

func TestReviewAutomaticCredentialRecheckedDuringRetryAfter(t *testing.T) {
	base := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	coord := testKey(t, "coord")
	nodeA := testKey(t, "node-a")
	nodeB := testKey(t, "node-b")
	nodeC := testKey(t, "node-c")
	table := map[string]int{"observe": 1, "read": 2, "operate": 3, "hold": 4}

	run := func(t *testing.T, credentials []roster.Credential, wantRetryCred string, wantResultCred *string) {
		t.Helper()
		var mu sync.Mutex
		now := base
		clock := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}
		advance := func(at time.Time) {
			mu.Lock()
			now = at
			mu.Unlock()
		}
		var once sync.Once
		m := startReviewMCP(t, reviewMCPConfig{
			statusBody:   reviewStatus("a1", "busy"),
			refuseCode:   "nonce_cache_full",
			refuseStatus: http.StatusServiceUnavailable,
			refuseOnce:   true,
			retryAfter:   "0",
			onRequest: func(string) {
				once.Do(func() { advance(base.Add(10 * time.Minute)) })
			},
		})
		pin := rosterSPKIPin(m.srv.Certificate())
		spec := rosterSpec{
			seq: 1, coord: coord, nodeA: nodeA, nodeB: nodeB, nodeC: nodeC,
			listenA: "node-a.example.net:8443", listenB: "node-b.example.net:8443",
			pinA: pin, pinB: pin,
			notBefore: base.Add(-time.Hour), issuedAt: base.Add(-time.Hour), notAfter: base.Add(24 * time.Hour),
			credentials: credentials,
		}
		snap := testSnapshot(t, spec)
		selected, err := selectAgents(snap, &options{nodeID: "node-c", agentIDs: []string{"a1"}}, map[string]string{"a1": m.addr})
		if err != nil {
			t.Fatal(err)
		}
		opts := reviewOptions(2 * time.Second)
		results := queryAgents(selected, snap, nodeC.Private, opts, table, clock)
		if len(results) != 1 {
			t.Fatalf("results = %d, want 1", len(results))
		}
		res := results[0]
		if !res.Reachable || res.Error != nil || res.state != "busy" {
			t.Fatalf("result = %+v, want reachable busy", res)
		}
		if wantResultCred == nil {
			if res.Credential != nil {
				t.Fatalf("result credential = %q, want none", *res.Credential)
			}
		} else if res.Credential == nil || *res.Credential != *wantResultCred {
			t.Fatalf("result credential = %v, want %q", res.Credential, *wantResultCred)
		}
		m.mu.Lock()
		headers := append([]string(nil), m.headers...)
		m.mu.Unlock()
		if len(headers) < 2 {
			t.Fatalf("headers = %d, want at least first refusal and retry", len(headers))
		}
		first := headerMembers(t, headers[0])
		if first["cred"] == "" {
			t.Fatalf("first request had no credential: %q", headers[0])
		}
		second := headerMembers(t, headers[1])
		if second["cred"] != wantRetryCred {
			t.Fatalf("retry credential = %q, want %q", second["cred"], wantRetryCred)
		}
		for _, header := range headers[1:] {
			members := headerMembers(t, header)
			if members["cred"] == first["cred"] {
				t.Fatalf("expired credential %q was reused after Retry-After: %q", first["cred"], header)
			}
		}
	}

	shortCred := roster.Credential{
		ID: "cred-short", Node: "node-c", Scope: "operate", Agents: []string{"a1"},
		HolderFor: []string{}, NotBefore: base.Add(-time.Hour), NotAfter: base.Add(time.Minute),
	}
	longCred := roster.Credential{
		ID: "cred-long", Node: "node-c", Scope: "read", Agents: []string{"a1"},
		HolderFor: []string{}, NotBefore: base.Add(-time.Hour), NotAfter: base.Add(time.Hour),
	}
	t.Run("expires with no replacement", func(t *testing.T) {
		run(t, []roster.Credential{shortCred}, "", nil)
	})
	t.Run("reselects eligible credential", func(t *testing.T) {
		want := "cred-long"
		run(t, []roster.Credential{shortCred, longCred}, want, &want)
	})
}
