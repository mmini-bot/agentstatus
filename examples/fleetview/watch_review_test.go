package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/roster"
)

type watchFault struct {
	status  int
	errCode string
}

type watchFake struct {
	t    *testing.T
	srv  *httptest.Server
	addr string

	mu            sync.Mutex
	nextSession   int
	initFailures  int
	initGate      <-chan struct{}
	whoamiFn      func(string) (string, *string)
	statusFn      func(string) string
	faultFn       func(string, string) *watchFault
	requests      []string
	sessions      map[string]int
	deleted       map[string]int
	streams       map[chan string]struct{}
	failedDeletes int
}

func newWatchFake(t *testing.T) *watchFake {
	t.Helper()
	f := &watchFake{
		t:        t,
		sessions: map[string]int{},
		deleted:  map[string]int{},
		streams:  map[chan string]struct{}{},
	}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.handle))
	f.addr = strings.TrimPrefix(f.srv.URL, "https://")
	t.Cleanup(f.srv.Close)
	f.setWhoami(func(string) (string, *string) {
		exp := "2027-01-24T09:00:00Z"
		return "progress", &exp
	})
	f.setStatus(func(string) string {
		return `{"schema":1,"agent_id":"a1","level":"progress","availability":{"effective":"busy","since":"2026-12-27T10:00:00Z"},"progress":{"phase":"testing"},"withheld":[]}`
	})
	return f
}

func (f *watchFake) pin() string {
	return rosterSPKIPin(f.srv.Certificate())
}

func (f *watchFake) setWhoami(fn func(string) (string, *string)) {
	f.mu.Lock()
	f.whoamiFn = fn
	f.mu.Unlock()
}

func (f *watchFake) setStatus(fn func(string) string) {
	f.mu.Lock()
	f.statusFn = fn
	f.mu.Unlock()
}

func (f *watchFake) setFault(fn func(string, string) *watchFault) {
	f.mu.Lock()
	f.faultFn = fn
	f.mu.Unlock()
}

func (f *watchFake) setInitFailures(n int) {
	f.mu.Lock()
	f.initFailures = n
	f.mu.Unlock()
}

func (f *watchFake) setInitGate(gate <-chan struct{}) {
	f.mu.Lock()
	f.initGate = gate
	f.mu.Unlock()
}

func (f *watchFake) record(method, sid string) {
	f.mu.Lock()
	f.requests = append(f.requests, method+":"+sid)
	if sid != "" {
		f.sessions[sid]++
	}
	f.mu.Unlock()
}

func (f *watchFake) countMethod(method string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, entry := range f.requests {
		if strings.HasPrefix(entry, method+":") {
			n++
		}
	}
	return n
}

func (f *watchFake) deletedSessions() map[string]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]int, len(f.deleted))
	for k, v := range f.deleted {
		out[k] = v
	}
	return out
}

func (f *watchFake) deletedTotal() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	total := 0
	for _, v := range f.deleted {
		total += v
	}
	return total
}

func (f *watchFake) writeFault(w http.ResponseWriter, fault *watchFault) {
	if fault.status == 0 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if fault.errCode != "" {
		w.Header().Set("AgentStatus-Error", fault.errCode)
	}
	w.WriteHeader(fault.status)
}

func (f *watchFake) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/mcp" {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet {
		f.handleStream(w, r)
		return
	}
	if r.Method == http.MethodDelete {
		sid := r.Header.Get("Mcp-Session-Id")
		f.record("DELETE", sid)
		f.mu.Lock()
		faultFn := f.faultFn
		f.mu.Unlock()
		if faultFn != nil {
			if fault := faultFn("DELETE", sid); fault != nil {
				f.mu.Lock()
				f.failedDeletes++
				f.mu.Unlock()
				f.writeFault(w, fault)
				return
			}
		}
		if sid != "" {
			f.mu.Lock()
			f.deleted[sid]++
			f.mu.Unlock()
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
	method := req.Method
	if method == "tools/call" {
		var params struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(req.Params, &params)
		if params.Name != "" {
			method = params.Name
		}
	}
	if method == "initialize" {
		f.mu.Lock()
		gate := f.initGate
		initFailures := f.initFailures
		if initFailures > 0 {
			f.initFailures--
		}
		f.mu.Unlock()
		f.record(method, "")
		f.mu.Lock()
		faultFn := f.faultFn
		f.mu.Unlock()
		if faultFn != nil {
			if fault := faultFn(method, ""); fault != nil {
				f.writeFault(w, fault)
				return
			}
		}
		if initFailures > 0 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if gate != nil {
			select {
			case <-gate:
			case <-r.Context().Done():
				return
			}
		}
		f.mu.Lock()
		f.nextSession++
		sid := fmt.Sprintf("s%d", f.nextSession)
		f.mu.Unlock()
		w.Header().Set("Mcp-Session-Id", sid)
		f.respond(w, req.ID, map[string]any{
			"protocolVersion": mcpProtocolVersion,
			"capabilities": map[string]any{
				"resources": map[string]any{},
				"tools":     map[string]any{},
			},
		})
		return
	}
	sid := r.Header.Get("Mcp-Session-Id")
	f.record(method, sid)
	f.mu.Lock()
	faultFn := f.faultFn
	whoamiFn := f.whoamiFn
	statusFn := f.statusFn
	f.mu.Unlock()
	if faultFn != nil {
		if fault := faultFn(method, sid); fault != nil {
			f.writeFault(w, fault)
			return
		}
	}
	switch method {
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
		return
	case "whoami":
		level, expires := whoamiFn(sid)
		payload := map[string]any{"level": level}
		if expires != nil {
			payload["expires_at"] = *expires
		}
		data, _ := json.Marshal(payload)
		f.respond(w, req.ID, map[string]any{
			"content": []map[string]any{{"type": "text", "text": string(data)}},
		})
		return
	case "resources/subscribe":
		f.respond(w, req.ID, map[string]any{})
		return
	case "resources/read":
		body := statusFn(sid)
		f.respond(w, req.ID, map[string]any{
			"contents": []map[string]any{{
				"uri": "status://self", "mimeType": "application/json", "text": body,
			}},
		})
		return
	default:
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"method not found"}}`, string(req.ID))
		return
	}
}

func (f *watchFake) respond(w http.ResponseWriter, id json.RawMessage, result any) {
	data, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      json.RawMessage(id),
		"result":  result,
	})
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (f *watchFake) handleStream(w http.ResponseWriter, r *http.Request) {
	sid := r.Header.Get("Mcp-Session-Id")
	f.record("stream", sid)
	f.mu.Lock()
	faultFn := f.faultFn
	f.mu.Unlock()
	if faultFn != nil {
		if fault := faultFn("stream", sid); fault != nil {
			f.writeFault(w, fault)
			return
		}
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	ch := make(chan string, 64)
	f.mu.Lock()
	f.streams[ch] = struct{}{}
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		delete(f.streams, ch)
		f.mu.Unlock()
	}()
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()
	for {
		select {
		case msg := <-ch:
			if msg == "__close__" {
				return
			}
			if _, err := io.WriteString(w, msg); err != nil {
				return
			}
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	}
}

func (f *watchFake) streamCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.streams)
}

func (f *watchFake) waitStreams(want int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if f.streamCount() >= want {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return f.streamCount() >= want
}

func (f *watchFake) notify(channel string) {
	f.mu.Lock()
	streams := make([]chan string, 0, len(f.streams))
	for ch := range f.streams {
		streams = append(streams, ch)
	}
	f.mu.Unlock()
	for _, ch := range streams {
		select {
		case ch <- channel:
		default:
		}
	}
}

func (f *watchFake) notifyUpdate() {
	f.notify("data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/resources/updated\",\"params\":{\"uri\":\"status://self\"}}\n\n")
}

func (f *watchFake) notifyClosed() {
	f.notify("data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/resources/updated\",\"params\":{\"uri\":\"status://self\",\"_meta\":{\"agentstatus/subscription\":\"closed\"}}}\n\n")
}

func (f *watchFake) closeStreams() {
	f.mu.Lock()
	streams := make([]chan string, 0, len(f.streams))
	for ch := range f.streams {
		streams = append(streams, ch)
	}
	f.mu.Unlock()
	for _, ch := range streams {
		select {
		case ch <- "__close__":
		default:
		}
	}
}

type watchTestEnv struct {
	now        time.Time
	spec       rosterSpec
	snap       *roster.Snapshot
	dir        string
	rosterPath string
	anchorPath string
	priv       *roster.KeyPair
	opts       *options
	scopeTable map[string]int
	selected   []selectedAgent
	sleepMu    sync.Mutex
	sleeps     []time.Duration
}

func watchTestScopeTable() map[string]int {
	return map[string]int{"observe": 1, "read": 2, "operate": 3, "hold": 4}
}

func newWatchTestEnv(t *testing.T, fakes map[string]*watchFake) *watchTestEnv {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	nodeC := testKey(t, "node-c")
	coord := testKey(t, "coord")
	nodeA := testKey(t, "node-a")
	nodeB := testKey(t, "node-b")
	spec := rosterSpec{
		seq: 1, coord: coord, nodeA: nodeA, nodeB: nodeB, nodeC: nodeC,
		listenA: "node-a.example.net:8443", listenB: "node-b.example.net:8443",
		pinA: strings.Repeat("a", 64), pinB: strings.Repeat("b", 64),
		notBefore: now.Add(-time.Hour), issuedAt: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour),
		credentials: []roster.Credential{
			{ID: "cred-read-a1", Node: "node-c", Scope: "read", Agents: []string{"a1"}, HolderFor: []string{}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)},
			{ID: "cred-operate-b1", Node: "node-c", Scope: "operate", Agents: []string{"b1"}, HolderFor: []string{}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)},
		},
	}
	if f, ok := fakes["a1"]; ok && f != nil {
		spec.listenA = f.addr
		spec.pinA = f.pin()
	}
	if f, ok := fakes["b1"]; ok && f != nil {
		spec.listenB = f.addr
		spec.pinB = f.pin()
	}
	dir := t.TempDir()
	rosterPath, anchorPath, _ := writeRosterFiles(t, dir, "base", spec)
	snap := testSnapshot(t, spec)
	opts := &options{
		rosterPath: rosterPath, anchorPath: anchorPath,
		nodeID: "node-c", path: "/mcp", cred: "auto",
		skew: 60 * time.Second, timeout: 2 * time.Second, parallel: 8,
		cliAddrs: map[string]string{},
	}
	selected, lerr := selectAgents(snap, opts, nil)
	if lerr != nil {
		t.Fatal(lerr)
	}
	return &watchTestEnv{
		now: now, spec: spec, snap: snap, dir: dir,
		rosterPath: rosterPath, anchorPath: anchorPath,
		priv: nodeC, opts: opts, scopeTable: watchTestScopeTable(), selected: selected,
	}
}

func (e *watchTestEnv) selectAgent(t *testing.T, agentID string) selectedAgent {
	t.Helper()
	for _, sa := range e.selected {
		if sa.agentID == agentID {
			return sa
		}
	}
	t.Fatalf("agent %q not in selection", agentID)
	return selectedAgent{}
}

func (e *watchTestEnv) writeRoster(t *testing.T, spec rosterSpec) {
	t.Helper()
	data, err := roster.CanonicalRosterBytes(spec.roster(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.rosterPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (e *watchTestEnv) newAgent(t *testing.T, sa selectedAgent, events chan<- watchEvent, sleepFn func(context.Context, time.Duration) bool) *watchAgent {
	t.Helper()
	return &watchAgent{
		sa:         sa,
		priv:       e.priv.Private,
		opts:       e.opts,
		scopeTable: e.scopeTable,
		nowFn:      func() time.Time { return e.now },
		rosters:    &rosterState{opts: e.opts, nowFn: func() time.Time { return e.now }, snap: e.snap},
		events:     events,
		sleepFn:    sleepFn,
		res: agentResult{
			AgentID:  sa.agentID,
			Node:     sa.nodeID,
			Address:  sa.address,
			Audience: sa.audience,
			state:    "unknown",
		},
	}
}

func (e *watchTestEnv) startRunWatch(ctx context.Context, opts *options, selected []selectedAgent, stdout, stderr io.Writer) <-chan int {
	code := make(chan int, 1)
	go func() {
		code <- runWatch(ctx, opts, e.snap, e.priv.Private, e.scopeTable, selected, stdout, stderr, func() time.Time { return e.now })
	}()
	return code
}

func waitCode(t *testing.T, code <-chan int, timeout time.Duration) int {
	t.Helper()
	select {
	case c := <-code:
		return c
	case <-time.After(timeout):
		t.Fatal("timed out waiting for watch exit")
		return -1
	}
}

func waitCondition(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func decodePrefixLines(t *testing.T, buf *syncBuffer) []agentResult {
	t.Helper()
	text := buf.String()
	if text == "" {
		return nil
	}
	lines := strings.Split(strings.TrimSpace(text), "\n")
	out := make([]agentResult, 0, len(lines))
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var res agentResult
		if err := json.Unmarshal([]byte(line), &res); err != nil {
			t.Fatalf("invalid NDJSON line %q: %v", line, err)
		}
		out = append(out, res)
	}
	return out
}

func waitJSONResults(t *testing.T, buf *syncBuffer, want int, timeout time.Duration) []agentResult {
	t.Helper()
	var out []agentResult
	waitCondition(t, timeout, fmt.Sprintf("%d NDJSON results", want), func() bool {
		out = decodePrefixLines(t, buf)
		return len(out) >= want
	})
	return out
}

func resultPhaseName(t *testing.T, res agentResult) string {
	t.Helper()
	return resultPhase(t, res)
}

func tableHeaderCount(text string) int {
	n := 0
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "AGENT") {
			n++
		}
	}
	return n
}

func tableRows(text string) []string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	start := -1
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "AGENT") {
			start = i
		}
	}
	if start < 0 {
		return nil
	}
	var rows []string
	for _, line := range lines[start+1:] {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "a1 ") || strings.HasPrefix(trimmed, "b1 ") {
			rows = append(rows, trimmer(line))
		}
	}
	return rows
}

func trimmer(line string) string {
	return strings.TrimRight(line, " \t")
}

func TestWatchLiveDowngradeRefreshesAuthorization(t *testing.T) {
	statusFor := func(level, phase string) string {
		return fmt.Sprintf(`{"schema":1,"agent_id":"a1","level":%q,"availability":{"effective":"busy","since":"2026-12-27T10:00:00Z"},"progress":{"phase":%q},"withheld":[]}`, level, phase)
	}

	t.Run("json metadata and table refresh", func(t *testing.T) {
		fake := newWatchFake(t)
		env := newWatchTestEnv(t, map[string]*watchFake{"a1": fake})
		saA1 := env.selectAgent(t, "a1")
		oldExp := "2027-01-24T09:00:00Z"
		newExp := "2027-01-25T12:34:56Z"
		fake.setWhoami(func(string) (string, *string) {
			return "runtime", &oldExp
		})
		fake.setStatus(func(string) string { return statusFor("runtime", "initial") })
		opts := *env.opts
		opts.jsonOutput = true
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var out, errOut syncBuffer
		code := env.startRunWatch(ctx, &opts, []selectedAgent{saA1}, &out, &errOut)
		results := waitJSONResults(t, &out, 1, 3*time.Second)
		if results[0].Level == nil || *results[0].Level != 3 || results[0].CredentialNotAfter == nil || *results[0].CredentialNotAfter != oldExp {
			t.Fatalf("initial result = %+v, want level 3 old expiry", results[0])
		}
		if !fake.waitStreams(1, 8*time.Second) {
			t.Fatal("stream did not open")
		}
		fake.setWhoami(func(string) (string, *string) {
			return "progress", &newExp
		})
		fake.setStatus(func(string) string { return statusFor("progress", "downgraded") })
		fake.notifyUpdate()
		results = waitJSONResults(t, &out, 2, 3*time.Second)
		if results[1].Level == nil || *results[1].Level != 2 || results[1].CredentialNotAfter == nil || *results[1].CredentialNotAfter != newExp {
			t.Fatalf("downgraded result = %+v, want level 2 new expiry", results[1])
		}
		if resultPhaseName(t, results[1]) != "downgraded" {
			t.Fatalf("downgraded phase = %q", resultPhaseName(t, results[1]))
		}
		cancel()
		if got := waitCode(t, code, 3*time.Second); got != 0 {
			t.Fatalf("watch code = %d, want 0", got)
		}
	})

	t.Run("min-level filter drops downgraded agent", func(t *testing.T) {
		fake := newWatchFake(t)
		env := newWatchTestEnv(t, map[string]*watchFake{"a1": fake})
		saA1 := env.selectAgent(t, "a1")
		fake.setWhoami(func(string) (string, *string) {
			return "runtime", nil
		})
		fake.setStatus(func(string) string { return statusFor("runtime", "initial") })
		opts := *env.opts
		opts.minLevelSet = true
		opts.minLevel = 3
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var out, errOut syncBuffer
		code := env.startRunWatch(ctx, &opts, []selectedAgent{saA1}, &out, &errOut)
		waitCondition(t, 8*time.Second, "initial table with a1 at level 3", func() bool {
			rows := tableRows(out.String())
			return len(rows) == 1 && strings.Fields(rows[0])[2] == "3"
		})
		if !fake.waitStreams(1, 8*time.Second) {
			t.Fatal("stream did not open")
		}
		fake.setWhoami(func(string) (string, *string) {
			return "progress", nil
		})
		fake.setStatus(func(string) string { return statusFor("progress", "downgraded") })
		fake.notifyUpdate()
		waitCondition(t, 8*time.Second, "second table without downgraded a1", func() bool {
			text := out.String()
			return tableHeaderCount(text) >= 2 && len(tableRows(text)) == 0
		})
		cancel()
		if got := waitCode(t, code, 3*time.Second); got != 0 {
			t.Fatalf("watch code = %d, want 0", got)
		}
	})

	t.Run("table shows downgraded level", func(t *testing.T) {
		fake := newWatchFake(t)
		env := newWatchTestEnv(t, map[string]*watchFake{"a1": fake})
		saA1 := env.selectAgent(t, "a1")
		fake.setWhoami(func(string) (string, *string) {
			return "runtime", nil
		})
		fake.setStatus(func(string) string { return statusFor("runtime", "initial") })
		opts := *env.opts
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var out, errOut syncBuffer
		code := env.startRunWatch(ctx, &opts, []selectedAgent{saA1}, &out, &errOut)
		waitCondition(t, 8*time.Second, "initial table at level 3", func() bool {
			rows := tableRows(out.String())
			return len(rows) == 1 && strings.Fields(rows[0])[2] == "3"
		})
		if !fake.waitStreams(1, 8*time.Second) {
			t.Fatal("stream did not open")
		}
		fake.setWhoami(func(string) (string, *string) {
			return "progress", nil
		})
		fake.setStatus(func(string) string { return statusFor("progress", "downgraded") })
		fake.notifyUpdate()
		waitCondition(t, 8*time.Second, "table rows at level 2", func() bool {
			rows := tableRows(out.String())
			return len(rows) == 1 && strings.Fields(rows[0])[2] == "2"
		})
		cancel()
		if got := waitCode(t, code, 3*time.Second); got != 0 {
			t.Fatalf("watch code = %d, want 0", got)
		}
	})
}

func TestWatchDelayedSecondEndpointKeepsUpdates(t *testing.T) {
	t.Run("NDJSON emits before slow endpoint starts", func(t *testing.T) {
		fast := newWatchFake(t)
		slow := newWatchFake(t)
		gate := make(chan struct{})
		slow.setInitGate(gate)
		env := newWatchTestEnv(t, map[string]*watchFake{"a1": fast, "b1": slow})
		env.spec.listenA = fast.addr
		env.spec.pinA = fast.pin()
		env.spec.listenB = slow.addr
		env.spec.pinB = slow.pin()
		opts := *env.opts
		opts.jsonOutput = true
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var out, errOut syncBuffer
		code := env.startRunWatch(ctx, &opts, env.selected, &out, &errOut)
		if !fast.waitStreams(1, 8*time.Second) {
			t.Fatal("fast stream did not open")
		}
		results := waitJSONResults(t, &out, 1, 1500*time.Millisecond)
		if results[0].AgentID != "a1" || resultPhaseName(t, results[0]) != "testing" {
			t.Fatalf("first result = %+v, want a1 testing", results[0])
		}
		if len(results) != 1 {
			t.Fatalf("slow endpoint result arrived before release: %+v", results)
		}
		fast.setStatus(func(string) string {
			return `{"schema":1,"agent_id":"a1","level":"progress","availability":{"effective":"busy","since":"2026-12-27T10:00:00Z"},"progress":{"phase":"during-slow"},"withheld":[]}`
		})
		fast.notifyUpdate()
		results = waitJSONResults(t, &out, 2, 1500*time.Millisecond)
		if results[1].AgentID != "a1" || resultPhaseName(t, results[1]) != "during-slow" {
			t.Fatalf("second result = %+v, want a1 during-slow", results[1])
		}
		close(gate)
		results = waitJSONResults(t, &out, 3, 3*time.Second)
		if results[2].AgentID != "b1" || !results[2].Reachable {
			t.Fatalf("b1 result = %+v", results[2])
		}
		cancel()
		if got := waitCode(t, code, 3*time.Second); got != 0 {
			t.Fatalf("watch code = %d, want 0", got)
		}
	})

	t.Run("text initial table keeps updates received while waiting", func(t *testing.T) {
		fast := newWatchFake(t)
		slow := newWatchFake(t)
		gate := make(chan struct{})
		slow.setInitGate(gate)
		env := newWatchTestEnv(t, map[string]*watchFake{"a1": fast, "b1": slow})
		env.spec.listenA = fast.addr
		env.spec.pinA = fast.pin()
		env.spec.listenB = slow.addr
		env.spec.pinB = slow.pin()
		opts := *env.opts
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var out, errOut syncBuffer
		code := env.startRunWatch(ctx, &opts, env.selected, &out, &errOut)
		if !fast.waitStreams(1, 8*time.Second) {
			t.Fatal("fast stream did not open")
		}
		waitCondition(t, 8*time.Second, "a1 initial read", func() bool {
			return fast.countMethod("resources/read") >= 1
		})
		fast.setStatus(func(string) string {
			return `{"schema":1,"agent_id":"a1","level":"progress","availability":{"effective":"busy","since":"2026-12-27T10:00:00Z"},"progress":{"phase":"during-slow"},"withheld":[]}`
		})
		fast.notifyUpdate()
		waitCondition(t, 8*time.Second, "a1 update read", func() bool {
			return fast.countMethod("resources/read") >= 2
		})
		close(gate)
		waitCondition(t, 8*time.Second, "initial table with updated a1 phase", func() bool {
			text := out.String()
			return strings.Contains(text, "a1") && strings.Contains(text, "during-slow") && strings.Contains(text, "b1")
		})
		cancel()
		if got := waitCode(t, code, 3*time.Second); got != 0 {
			t.Fatalf("watch code = %d, want 0", got)
		}
	})
}

func TestWatchSessionCleanupOnAbandonedSessions(t *testing.T) {
	t.Run("partially initialized session is deleted", func(t *testing.T) {
		fake := newWatchFake(t)
		fake.setFault(func(method, _ string) *watchFault {
			if method == "notifications/initialized" {
				return &watchFault{status: http.StatusInternalServerError}
			}
			return nil
		})
		env := newWatchTestEnv(t, map[string]*watchFake{"a1": fake})
		saA1 := env.selectAgent(t, "a1")
		events := make(chan watchEvent, 8)
		agent := env.newAgent(t, saA1, events, nil)
		err := agent.startSession(context.Background(), env.snap)
		if err == nil {
			t.Fatal("startSession succeeded, want initialize failure after session id")
		}
		if fake.deletedTotal() == 0 {
			t.Fatalf("session was not deleted after partial initialize (requests=%v)", fake.requests)
		}
	})

	t.Run("protocol failure deletes live session", func(t *testing.T) {
		fake := newWatchFake(t)
		env := newWatchTestEnv(t, map[string]*watchFake{"a1": fake})
		saA1 := env.selectAgent(t, "a1")
		events := make(chan watchEvent, 16)
		stopped := make(chan struct{})
		var agent *watchAgent
		agent = env.newAgent(t, saA1, events, func(context.Context, time.Duration) bool {
			return false
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			agent.run(ctx)
			close(stopped)
		}()
		if !fake.waitStreams(1, 8*time.Second) {
			t.Fatal("stream did not open")
		}
		select {
		case ev := <-events:
			if !ev.result.Reachable {
				t.Fatalf("initial event = %+v, want reachable", ev.result)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("no initial event")
		}
		fake.setStatus(func(string) string { return `{}` })
		fake.notifyUpdate()
		waitCondition(t, 8*time.Second, "session deletion after protocol failure", func() bool {
			return fake.deletedTotal() > 0
		})
		waitCondition(t, 8*time.Second, "unknown protocol_error event", func() bool {
			for {
				select {
				case ev := <-events:
					if !ev.result.Reachable && ev.result.Error != nil && *ev.result.Error == "protocol_error" {
						return true
					}
				default:
					return false
				}
			}
		})
		select {
		case <-stopped:
		case <-time.After(2 * time.Second):
			t.Fatal("watch agent did not stop after protocol failure retry")
		}
	})

	t.Run("auth failure deletes live session", func(t *testing.T) {
		fake := newWatchFake(t)
		env := newWatchTestEnv(t, map[string]*watchFake{"a1": fake})
		saA1 := env.selectAgent(t, "a1")
		events := make(chan watchEvent, 16)
		agent := env.newAgent(t, saA1, events, nil)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			agent.run(ctx)
			close(done)
		}()
		if !fake.waitStreams(1, 8*time.Second) {
			t.Fatal("stream did not open")
		}
		select {
		case <-events:
		case <-time.After(2 * time.Second):
			t.Fatal("no initial event")
		}
		var faulted sync.Once
		fake.setFault(func(method, sid string) *watchFault {
			if method == "resources/read" && sid == "s1" {
				var fault *watchFault
				faulted.Do(func() {
					fault = &watchFault{status: http.StatusForbidden, errCode: "credential_expired"}
				})
				return fault
			}
			return nil
		})
		fake.notifyUpdate()
		waitCondition(t, 8*time.Second, "session s1 deletion after auth failure", func() bool {
			return fake.deletedSessions()["s1"] > 0
		})
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("watch agent did not stop")
		}
	})
}

func TestWatchSetupSession404Routing(t *testing.T) {
	t.Run("established session 404 retries immediately", func(t *testing.T) {
		for _, stage := range []string{"notifications/initialized", "whoami", "resources/subscribe", "stream", "resources/read"} {
			t.Run(stage, func(t *testing.T) {
				fake := newWatchFake(t)
				var once sync.Once
				fake.setFault(func(method, sid string) *watchFault {
					if method == stage && sid == "s1" {
						var fault *watchFault
						once.Do(func() {
							fault = &watchFault{status: http.StatusNotFound}
						})
						return fault
					}
					return nil
				})
				env := newWatchTestEnv(t, map[string]*watchFake{"a1": fake})
				saA1 := env.selectAgent(t, "a1")
				events := make(chan watchEvent, 16)
				var sleeps []time.Duration
				var sleepMu sync.Mutex
				agent := env.newAgent(t, saA1, events, func(context.Context, time.Duration) bool {
					return true
				})
				agent.sleepFn = func(ctx context.Context, d time.Duration) bool {
					sleepMu.Lock()
					sleeps = append(sleeps, d)
					sleepMu.Unlock()
					return true
				}
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan struct{})
				go func() {
					agent.run(ctx)
					close(done)
				}()
				select {
				case ev := <-events:
					if !ev.result.Reachable || ev.result.Error != nil {
						t.Fatalf("result = %+v, want reachable after immediate re-session", ev.result)
					}
				case <-time.After(1500 * time.Millisecond):
					t.Fatal("no reachable result after setup 404")
				}
				sleepMu.Lock()
				gotSleeps := append([]time.Duration(nil), sleeps...)
				sleepMu.Unlock()
				if len(gotSleeps) != 0 {
					t.Fatalf("sleeps = %v, want immediate retry with no backoff", gotSleeps)
				}
				if fake.countMethod("initialize") < 2 {
					t.Fatalf("initialize calls = %d, want 2 sessions", fake.countMethod("initialize"))
				}
				cancel()
				select {
				case <-done:
				case <-time.After(2 * time.Second):
					t.Fatal("watch agent did not stop")
				}
			})
		}
	})

	t.Run("re-session failure uses 60 second cadence", func(t *testing.T) {
		fake := newWatchFake(t)
		fake.setFault(func(method, _ string) *watchFault {
			if method == "whoami" {
				return &watchFault{status: http.StatusNotFound}
			}
			return nil
		})
		env := newWatchTestEnv(t, map[string]*watchFake{"a1": fake})
		saA1 := env.selectAgent(t, "a1")
		events := make(chan watchEvent, 16)
		var sleeps []time.Duration
		var sleepMu sync.Mutex
		agent := env.newAgent(t, saA1, events, func(ctx context.Context, d time.Duration) bool {
			sleepMu.Lock()
			sleeps = append(sleeps, d)
			sleepMu.Unlock()
			return false
		})
		agent.run(context.Background())
		sleepMu.Lock()
		got := append([]time.Duration(nil), sleeps...)
		sleepMu.Unlock()
		if len(got) != 1 || got[0] != watchClosureRetry {
			t.Fatalf("sleeps = %v, want [%v]", got, watchClosureRetry)
		}
		if fake.countMethod("initialize") != 2 {
			t.Fatalf("initialize calls = %d, want exactly two (initial plus one re-session)", fake.countMethod("initialize"))
		}
	})

	t.Run("initialized notification 404 uses immediate re-session and 60 second cadence", func(t *testing.T) {
		fake := newWatchFake(t)
		fake.setFault(func(method, _ string) *watchFault {
			if method == "notifications/initialized" {
				return &watchFault{status: http.StatusNotFound}
			}
			return nil
		})
		env := newWatchTestEnv(t, map[string]*watchFake{"a1": fake})
		saA1 := env.selectAgent(t, "a1")
		events := make(chan watchEvent, 16)
		var sleeps []time.Duration
		var sleepMu sync.Mutex
		agent := env.newAgent(t, saA1, events, func(ctx context.Context, d time.Duration) bool {
			sleepMu.Lock()
			sleeps = append(sleeps, d)
			sleepMu.Unlock()
			return false
		})
		agent.run(context.Background())
		sleepMu.Lock()
		got := append([]time.Duration(nil), sleeps...)
		sleepMu.Unlock()
		if len(got) != 1 || got[0] != watchClosureRetry {
			t.Fatalf("sleeps = %v, want [%v]", got, watchClosureRetry)
		}
		if fake.countMethod("initialize") != 2 {
			t.Fatalf("initialize calls = %d, want exactly two (initial plus one re-session)", fake.countMethod("initialize"))
		}
		if fake.deletedTotal() != 0 {
			t.Fatalf("session 404 issued DELETE: %v", fake.deletedSessions())
		}
	})

	t.Run("initialization 404 uses ordinary backoff", func(t *testing.T) {
		fake := newWatchFake(t)
		fake.setFault(func(method, _ string) *watchFault {
			if method == "initialize" {
				return &watchFault{status: http.StatusNotFound}
			}
			return nil
		})
		env := newWatchTestEnv(t, map[string]*watchFake{"a1": fake})
		saA1 := env.selectAgent(t, "a1")
		events := make(chan watchEvent, 16)
		var sleeps []time.Duration
		var sleepMu sync.Mutex
		agent := env.newAgent(t, saA1, events, func(ctx context.Context, d time.Duration) bool {
			sleepMu.Lock()
			sleeps = append(sleeps, d)
			sleepMu.Unlock()
			return false
		})
		agent.run(context.Background())
		sleepMu.Lock()
		got := append([]time.Duration(nil), sleeps...)
		sleepMu.Unlock()
		if len(got) != 1 || got[0] != watchBackoffBase {
			t.Fatalf("sleeps = %v, want [%v]", got, watchBackoffBase)
		}
		if fake.countMethod("initialize") != 1 {
			t.Fatalf("initialize calls = %d, want 1 before backoff", fake.countMethod("initialize"))
		}
	})
}

func TestWatchRefreshedRosterBinding(t *testing.T) {
	t.Run("recomputes owner address audience and pins", func(t *testing.T) {
		fakeA := newWatchFake(t)
		fakeB := newWatchFake(t)
		env := newWatchTestEnv(t, map[string]*watchFake{"a1": fakeA, "b1": fakeB})
		saA1 := env.selectAgent(t, "a1")
		if saA1.nodeID != "node-a" || saA1.address != fakeA.addr {
			t.Fatalf("initial selection = %+v", saA1)
		}
		events := make(chan watchEvent, 16)
		agent := env.newAgent(t, saA1, events, nil)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan struct{})
		go func() {
			agent.run(ctx)
			close(done)
		}()
		if !fakeA.waitStreams(1, 8*time.Second) {
			t.Fatal("initial stream did not open on A")
		}
		select {
		case ev := <-events:
			if !ev.result.Reachable || ev.result.Node != "node-a" || ev.result.Address != fakeA.addr {
				t.Fatalf("initial event = %+v", ev.result)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("no initial event")
		}
		updated := env.spec
		updated.seq = 2
		updated.issuedAt = env.now
		updated.notBefore = env.now.Add(-30 * time.Minute)
		updated.notAfter = env.now.Add(48 * time.Hour)
		updated.listenB = fakeB.addr
		updated.pinB = fakeB.pin()
		updated.credentials = append([]roster.Credential(nil), env.spec.credentials...)
		for i := range updated.credentials {
			updated.credentials[i].NotBefore = env.now.Add(-30 * time.Minute)
			updated.credentials[i].NotAfter = env.now.Add(48 * time.Hour)
		}
		updated.agents = []roster.Agent{
			{ID: "a1", Node: "node-b", Holders: []string{}}, {ID: "b1", Node: "node-b", Holders: []string{}},
		}
		env.writeRoster(t, updated)
		fakeA.notifyClosed()
		if !fakeB.waitStreams(1, 8*time.Second) {
			t.Fatal("refreshed binding did not connect to B")
		}
		var got agentResult
		waitCondition(t, 8*time.Second, "refreshed result from node-b", func() bool {
			for {
				select {
				case ev := <-events:
					if ev.result.Reachable && ev.result.Node == "node-b" {
						got = ev.result
						return true
					}
				default:
					return false
				}
			}
		})
		if got.Address != fakeB.addr || got.Audience != "a1@"+roster.ListenHost(fakeB.addr) {
			t.Fatalf("refreshed result = %+v", got)
		}
		if fakeA.deletedTotal() != 0 {
			t.Fatalf("confirmed closed session issued DELETE: %v", fakeA.deletedSessions())
		}
		if fakeA.countMethod("initialize") != 1 {
			t.Fatalf("old endpoint saw extra initialize calls: %d", fakeA.countMethod("initialize"))
		}
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("watch agent did not stop")
		}
	})

	t.Run("preserves address override and fails closed when binding disappears", func(t *testing.T) {
		fake := newWatchFake(t)
		env := newWatchTestEnv(t, map[string]*watchFake{"a1": fake})
		updated := env.spec
		updated.seq = 2
		updated.listenB = "node-b.example.net:8443"
		updated.pinB = strings.Repeat("c", 64)
		updated.agents = []roster.Agent{
			{ID: "a1", Node: "node-b", Holders: []string{}}, {ID: "b1", Node: "node-b", Holders: []string{}},
		}
		snap2 := testSnapshot(t, updated)
		resolved, err := resolveWatchAgent(snap2, "a1", map[string]string{"a1": "127.0.0.1:9443"})
		if err != nil {
			t.Fatal(err)
		}
		if resolved.nodeID != "node-b" || resolved.address != "127.0.0.1:9443" ||
			resolved.listenHost != "node-b.example.net" || resolved.audience != "a1@node-b.example.net" ||
			len(resolved.pins) != 1 || resolved.pins[0] != strings.Repeat("c", 64) ||
			!resolved.notBefore.Equal(snap2.NotBefore()) || !resolved.notAfter.Equal(snap2.NotAfter()) {
			t.Fatalf("resolved binding = %+v", resolved)
		}
		removed := env.spec
		removed.seq = 2
		removed.agents = []roster.Agent{{ID: "b1", Node: "node-b", Holders: []string{}}}
		removed.credentials = []roster.Credential{{
			ID: "cred-operate-b1", Node: "node-c", Scope: "operate", Agents: []string{"b1"},
			HolderFor: []string{}, NotBefore: env.spec.notBefore, NotAfter: env.spec.notAfter,
		}}
		snapRemoved := testSnapshot(t, removed)
		saA1 := env.selectAgent(t, "a1")
		events := make(chan watchEvent, 8)
		agent := env.newAgent(t, saA1, events, nil)
		before := fake.countMethod("initialize")
		if err := agent.startSession(context.Background(), snapRemoved); err == nil {
			t.Fatal("startSession succeeded after agent disappeared")
		}
		if fake.countMethod("initialize") != before {
			t.Fatalf("requests sent after binding disappeared: %v", fake.requests)
		}
	})
}

func TestWatchReconnectBinding(t *testing.T) {
	changedSpec := func(env *watchTestEnv, listenB, pinB string, agents []roster.Agent) rosterSpec {
		updated := env.spec
		updated.seq = 2
		updated.issuedAt = env.now
		updated.notBefore = env.now.Add(-30 * time.Minute)
		updated.notAfter = env.now.Add(48 * time.Hour)
		updated.listenB = listenB
		updated.pinB = pinB
		updated.agents = agents
		updated.credentials = append([]roster.Credential(nil), env.spec.credentials...)
		for i := range updated.credentials {
			updated.credentials[i].NotBefore = env.now.Add(-30 * time.Minute)
			updated.credentials[i].NotAfter = env.now.Add(48 * time.Hour)
		}
		return updated
	}
	movedAgents := []roster.Agent{
		{ID: "a1", Node: "node-b", Holders: []string{}},
		{ID: "b1", Node: "node-b", Holders: []string{}},
	}
	immediateSleep := func(ctx context.Context, _ time.Duration) bool {
		return ctx.Err() == nil
	}

	t.Run("connection loss refreshes changed binding", func(t *testing.T) {
		fakeA := newWatchFake(t)
		fakeB := newWatchFake(t)
		env := newWatchTestEnv(t, map[string]*watchFake{"a1": fakeA, "b1": fakeB})
		saA1 := env.selectAgent(t, "a1")
		events := make(chan watchEvent, 32)
		agent := env.newAgent(t, saA1, events, immediateSleep)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan struct{})
		go func() {
			agent.run(ctx)
			close(done)
		}()
		if !fakeA.waitStreams(1, 8*time.Second) {
			t.Fatal("initial stream did not open on A")
		}
		select {
		case ev := <-events:
			if !ev.result.Reachable || ev.result.Node != "node-a" {
				t.Fatalf("initial event = %+v", ev.result)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("no initial event")
		}
		env.writeRoster(t, changedSpec(env, fakeB.addr, fakeB.pin(), movedAgents))
		fakeA.closeStreams()
		if !fakeB.waitStreams(1, 8*time.Second) {
			t.Fatal("connection loss did not reconnect to refreshed binding on B")
		}
		var got agentResult
		waitCondition(t, 8*time.Second, "refreshed result from node-b", func() bool {
			for {
				select {
				case ev := <-events:
					if ev.result.Reachable && ev.result.Node == "node-b" {
						got = ev.result
						return true
					}
				default:
					return false
				}
			}
		})
		if got.Address != fakeB.addr || got.Audience != "a1@"+roster.ListenHost(fakeB.addr) {
			t.Fatalf("refreshed result = %+v", got)
		}
		if fakeA.deletedTotal() == 0 {
			t.Fatalf("old session was not cleaned up: %v", fakeA.deletedSessions())
		}
		if fakeA.countMethod("initialize") != 1 || fakeA.countMethod("stream") != 1 {
			t.Fatalf("old endpoint saw reopen traffic: requests=%v", fakeA.requests)
		}
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("watch agent did not stop")
		}
	})

	t.Run("connection loss preserves explicit address override", func(t *testing.T) {
		fakeB := newWatchFake(t)
		env := newWatchTestEnv(t, map[string]*watchFake{"a1": fakeB})
		saA1 := env.selectAgent(t, "a1")
		events := make(chan watchEvent, 32)
		agent := env.newAgent(t, saA1, events, immediateSleep)
		agent.overrides = map[string]string{"a1": fakeB.addr}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan struct{})
		go func() {
			agent.run(ctx)
			close(done)
		}()
		if !fakeB.waitStreams(1, 8*time.Second) {
			t.Fatal("initial stream did not open")
		}
		select {
		case ev := <-events:
			if !ev.result.Reachable || ev.result.Node != "node-a" {
				t.Fatalf("initial event = %+v", ev.result)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("no initial event")
		}
		env.writeRoster(t, changedSpec(env, "node-b.example.net:8443", fakeB.pin(), movedAgents))
		fakeB.closeStreams()
		var got agentResult
		waitCondition(t, 8*time.Second, "override result from node-b", func() bool {
			for {
				select {
				case ev := <-events:
					if ev.result.Reachable && ev.result.Node == "node-b" {
						got = ev.result
						return true
					}
				default:
					return false
				}
			}
		})
		if got.Address != fakeB.addr || got.Audience != "a1@node-b.example.net" {
			t.Fatalf("override result = %+v", got)
		}
		if fakeB.deletedSessions()["s1"] == 0 {
			t.Fatalf("old session was not cleaned up: %v", fakeB.deletedSessions())
		}
		if fakeB.countMethod("initialize") < 2 {
			t.Fatalf("initialize calls = %d, want fresh session", fakeB.countMethod("initialize"))
		}
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("watch agent did not stop")
		}
	})

	t.Run("connection loss with removed binding fails closed", func(t *testing.T) {
		fakeA := newWatchFake(t)
		env := newWatchTestEnv(t, map[string]*watchFake{"a1": fakeA})
		saA1 := env.selectAgent(t, "a1")
		removed := env.spec
		removed.seq = 2
		removed.issuedAt = env.now
		removed.notBefore = env.now.Add(-30 * time.Minute)
		removed.notAfter = env.now.Add(48 * time.Hour)
		removed.agents = []roster.Agent{{ID: "b1", Node: "node-b", Holders: []string{}}}
		removed.credentials = []roster.Credential{{
			ID: "cred-operate-b1", Node: "node-c", Scope: "operate", Agents: []string{"b1"},
			HolderFor: []string{}, NotBefore: env.now.Add(-30 * time.Minute), NotAfter: env.now.Add(48 * time.Hour),
		}}
		events := make(chan watchEvent, 32)
		var sleeps []time.Duration
		agent := env.newAgent(t, saA1, events, func(ctx context.Context, d time.Duration) bool {
			sleeps = append(sleeps, d)
			return len(sleeps) < 2
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan struct{})
		go func() {
			agent.run(ctx)
			close(done)
		}()
		if !fakeA.waitStreams(1, 8*time.Second) {
			t.Fatal("initial stream did not open")
		}
		select {
		case ev := <-events:
			if !ev.result.Reachable || ev.result.Node != "node-a" {
				t.Fatalf("initial event = %+v", ev.result)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("no initial event")
		}
		env.writeRoster(t, removed)
		fakeA.closeStreams()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("watch agent did not fail closed after binding removal")
		}
		foundProtocol := false
		for {
			select {
			case ev := <-events:
				if !ev.result.Reachable && ev.result.Error != nil && *ev.result.Error == "protocol_error" {
					foundProtocol = true
				}
			default:
				goto drained
			}
		}
	drained:
		if !foundProtocol {
			t.Fatal("missing protocol_error event after binding removal")
		}
		if len(sleeps) != 2 || sleeps[0] != watchBackoffBase || sleeps[1] != watchClosureRetry {
			t.Fatalf("sleeps = %v, want [%v %v]", sleeps, watchBackoffBase, watchClosureRetry)
		}
		if fakeA.countMethod("initialize") != 1 || fakeA.countMethod("stream") != 1 {
			t.Fatalf("old endpoint saw reconnect traffic: requests=%v", fakeA.requests)
		}
		if fakeA.deletedTotal() == 0 {
			t.Fatalf("old session was not cleaned up: %v", fakeA.deletedSessions())
		}
	})
}

type failWatchWriter struct {
	mu                 sync.Mutex
	buf                strings.Builder
	failNow            bool
	failAfterMatch     string
	failOnSecondHeader bool
}

func (w *failWatchWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	text := string(p)
	fail := w.failNow ||
		(w.failAfterMatch != "" && strings.Contains(w.buf.String(), w.failAfterMatch)) ||
		(w.failOnSecondHeader && strings.Contains(text, "AGENT") && strings.Contains(w.buf.String(), "AGENT"))
	if fail {
		return 0, errors.New("output failed")
	}
	return w.buf.WriteString(text)
}

func (w *failWatchWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func TestWatchTextOutputErrorCancelsAndCleansUp(t *testing.T) {
	t.Run("initial table write failure", func(t *testing.T) {
		fake := newWatchFake(t)
		env := newWatchTestEnv(t, map[string]*watchFake{"a1": fake})
		saA1 := env.selectAgent(t, "a1")
		opts := *env.opts
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		out := &failWatchWriter{failNow: true}
		var errOut syncBuffer
		code := env.startRunWatch(ctx, &opts, []selectedAgent{saA1}, out, &errOut)
		if got := waitCode(t, code, 3*time.Second); got != 1 {
			t.Fatalf("watch code = %d, want 1 (stderr=%s)", got, errOut.String())
		}
		if !strings.Contains(errOut.String(), "output failed") {
			t.Fatalf("stderr = %q, want output error", errOut.String())
		}
		if fake.deletedTotal() == 0 {
			t.Fatal("session was not deleted after initial table write failure")
		}
	})

	t.Run("update table write failure", func(t *testing.T) {
		fake := newWatchFake(t)
		env := newWatchTestEnv(t, map[string]*watchFake{"a1": fake})
		saA1 := env.selectAgent(t, "a1")
		opts := *env.opts
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		out := &failWatchWriter{failOnSecondHeader: true}
		var errOut syncBuffer
		code := env.startRunWatch(ctx, &opts, []selectedAgent{saA1}, out, &errOut)
		waitCondition(t, 8*time.Second, "initial table output", func() bool {
			return strings.Contains(out.String(), "testing")
		})
		if !fake.waitStreams(1, 8*time.Second) {
			t.Fatalf("stream did not open (requests=%v out=%q stderr=%q)", fake.requests, out.String(), errOut.String())
		}
		fake.setStatus(func(string) string {
			return `{"schema":1,"agent_id":"a1","level":"progress","availability":{"effective":"busy","since":"2026-12-27T10:00:00Z"},"progress":{"phase":"updated"},"withheld":[]}`
		})
		fake.notifyUpdate()
		if got := waitCode(t, code, 3*time.Second); got != 1 {
			t.Fatalf("watch code = %d, want 1 (stderr=%s)", got, errOut.String())
		}
		if !strings.Contains(errOut.String(), "output failed") {
			t.Fatalf("stderr = %q, want output error", errOut.String())
		}
		if fake.deletedTotal() == 0 {
			t.Fatal("session was not deleted after update table write failure")
		}
	})
}

func TestWatchBackoffProgressionResetAndClosureRetry(t *testing.T) {
	t.Run("progression caps at max", func(t *testing.T) {
		d := watchBackoffBase
		want := []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second, 60 * time.Second, 60 * time.Second}
		for _, w := range want {
			d = nextWatchBackoff(d)
			if d != w {
				t.Fatalf("nextWatchBackoff = %v, want %v", d, w)
			}
		}
	})

	t.Run("progression resets after successful session", func(t *testing.T) {
		fake := newWatchFake(t)
		fake.setInitFailures(2)
		env := newWatchTestEnv(t, map[string]*watchFake{"a1": fake})
		saA1 := env.selectAgent(t, "a1")
		events := make(chan watchEvent, 32)
		var mu sync.Mutex
		var sleeps []time.Duration
		agent := env.newAgent(t, saA1, events, func(ctx context.Context, d time.Duration) bool {
			mu.Lock()
			sleeps = append(sleeps, d)
			n := len(sleeps)
			mu.Unlock()
			if n == 2 {
				fake.setInitFailures(0)
			}
			return true
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan struct{})
		go func() {
			agent.run(ctx)
			close(done)
		}()
		if !fake.waitStreams(1, 8*time.Second) {
			t.Fatal("session did not become healthy after two failures")
		}
		fake.closeStreams()
		waitCondition(t, 8*time.Second, "reconnect backoff after reset", func() bool {
			mu.Lock()
			defer mu.Unlock()
			return len(sleeps) >= 3
		})
		mu.Lock()
		got := append([]time.Duration(nil), sleeps[:3]...)
		mu.Unlock()
		if got[0] != time.Second || got[1] != 2*time.Second || got[2] != time.Second {
			t.Fatalf("sleeps = %v, want [1s 2s 1s]", got)
		}
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("watch agent did not stop")
		}
	})
}

func TestWatchSSEScannerLimits(t *testing.T) {
	line := "data: " + strings.Repeat("x", watchMaxSSELine+10) + "\n\n"
	scanner := newSSEScanner(strings.NewReader(line))
	if _, err := scanner.next(); !errors.Is(err, errSSELineTooLong) {
		t.Fatalf("oversized line error = %v, want %v", err, errSSELineTooLong)
	}
	var b strings.Builder
	chunk := strings.Repeat("y", 60000)
	for i := 0; i < 6; i++ {
		b.WriteString("data: ")
		b.WriteString(chunk)
		b.WriteString("\n")
	}
	b.WriteString("\n")
	scanner = newSSEScanner(strings.NewReader(b.String()))
	if _, err := scanner.next(); !errors.Is(err, errSSEEventTooLarge) {
		t.Fatalf("oversized event error = %v, want %v", err, errSSEEventTooLarge)
	}
}
