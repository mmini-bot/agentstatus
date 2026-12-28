package mcpserver

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mmini-bot/agentstatus/internal/policy"
	"github.com/mmini-bot/agentstatus/internal/roster"
)

type rosterIdentity struct {
	name string
	priv ed25519.PrivateKey
	cred string
}

type rosterSigningRoundTripper struct {
	base     http.RoundTripper
	id       rosterIdentity
	audience string
	now      time.Time
	counter  *atomic.Uint64
	override func(*http.Request)
}

func (rt *rosterSigningRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	var body []byte
	if req.Body != nil {
		var err error
		body, err = io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		_ = req.Body.Close()
		clone.Body = io.NopCloser(bytes.NewReader(body))
		clone.ContentLength = int64(len(body))
	}
	if rt.override != nil {
		rt.override(clone)
	}
	path := clone.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	query := clone.URL.RawQuery
	nonce := fmt.Sprintf("%032x", rt.counter.Add(1))
	sum := sha256.Sum256(body)
	in := roster.RequestInput{
		Method: clone.Method, Path: path, Query: query, Audience: rt.audience,
		Node: rt.id.name, Credential: rt.id.cred, Timestamp: roster.FormatTimestamp(rt.now),
		Nonce: nonce, BodyDigest: sum,
	}
	hdr, err := roster.SignRequestHeader(rt.id.priv, in)
	if err != nil {
		return nil, err
	}
	clone.Header.Set("AgentStatus-Auth", hdr)
	base := rt.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(clone)
}

func syntheticKey(t *testing.T, label string) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	sum := sha256.Sum256([]byte("agentstatus-mcpserver-synthetic-" + label))
	kp, err := roster.KeyPairFromSeed(sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return kp.Private, kp.Public
}

type rosterHTTPFixture struct {
	provider   *policy.RosterProvider
	ids        map[string]rosterIdentity
	aud        string
	now        time.Time
	rosterPath string
	coordPriv  ed25519.PrivateKey
}

func newRosterHTTPFixtureFull(t *testing.T) *rosterHTTPFixture {
	t.Helper()
	fixedNow, _ := roster.ParseTimestamp("2027-01-15T12:00:00Z")
	issued := fixedNow.Add(-5 * 24 * time.Hour)
	notBefore := fixedNow.Add(-5 * 24 * time.Hour)
	notAfter := fixedNow.Add(25 * 24 * time.Hour)

	coordPriv, coordPub := syntheticKey(t, "coord")
	nodeAPriv, nodeAPub := syntheticKey(t, "node-a")
	nodeBPriv, nodeBPub := syntheticKey(t, "node-b")
	nodeCPriv, nodeCPub := syntheticKey(t, "node-c")

	mkCred := func(id, node, scope string, holderFor []string) roster.Credential {
		if holderFor == nil {
			holderFor = []string{}
		}
		return roster.Credential{
			ID: id, Node: node, Scope: scope,
			Agents: []string{"agent-build"}, HolderFor: holderFor,
			NotBefore: notBefore, NotAfter: notAfter,
		}
	}
	r := &roster.Roster{
		Version: 1, Seq: 1,
		IssuedAt: issued, NotBefore: notBefore, NotAfter: notAfter,
		Threshold: 1,
		SigningKeys: []roster.SigningKey{{
			KID: roster.KeyID(coordPub), Key: roster.PublicKeyText(coordPub),
		}},
		Nodes: []roster.Node{
			{ID: "node-a", Key: roster.PublicKeyText(nodeAPub), Roles: []string{"agent-host"}, Listen: "node-a.example.net:8443", HasListen: true, TLSSPKISHA256: []string{}},
			{ID: "node-b", Key: roster.PublicKeyText(nodeBPub), Roles: []string{"operator"}, TLSSPKISHA256: []string{}},
			{ID: "node-c", Key: roster.PublicKeyText(nodeCPub), Roles: []string{}, TLSSPKISHA256: []string{}},
		},
		Agents: []roster.Agent{{ID: "agent-build", Node: "node-a", Holders: []string{"node-b"}}},
		Credentials: []roster.Credential{
			mkCred("cred-observe", "node-c", "observe", nil),
			mkCred("cred-read", "node-c", "read", nil),
			mkCred("cred-read-2", "node-c", "read", nil),
			mkCred("cred-hold-no", "node-c", "hold", nil),
			mkCred("cred-hold-ok", "node-b", "hold", []string{"agent-build"}),
		},
		RevokedKeys: []roster.RevokedKey{}, RevokedCredentials: []roster.RevokedCredential{},
	}
	roster.CanonicalizeRoster(r)
	if err := roster.SignRoster(r, coordPriv); err != nil {
		t.Fatal(err)
	}
	rosterBytes, err := roster.CanonicalRosterBytes(r)
	if err != nil {
		t.Fatal(err)
	}
	anchorBytes, err := roster.CanonicalAnchorBytes(&roster.Anchor{
		Version: 1, Threshold: 1,
		SigningKeys: []roster.SigningKey{{KID: roster.KeyID(coordPub), Key: roster.PublicKeyText(coordPub)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	rosterPath := filepath.Join(dir, "roster.json")
	anchorPath := filepath.Join(dir, "anchor.json")
	if err := os.WriteFile(rosterPath, rosterBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(anchorPath, anchorBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	provider, err := policy.NewRosterProvider(policy.RosterConfig{
		Path: rosterPath, AnchorPath: anchorPath,
		NodeID: "node-a", AgentID: "agent-build",
		Skew:          60 * time.Second,
		ScopeTable:    policy.DefaultScopeTable(),
		RoleBaseline:  map[string]policy.Level{"operator": policy.LevelRuntime},
		StartedAt:     fixedNow.Add(-time.Hour),
		Now:           func() time.Time { return fixedNow },
		ForkStateFile: filepath.Join(dir, "fork.json"),
	})
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]rosterIdentity{
		"level0":     {name: "node-a", priv: nodeAPriv, cred: ""},
		"level1":     {name: "node-c", priv: nodeCPriv, cred: "cred-observe"},
		"level2":     {name: "node-c", priv: nodeCPriv, cred: "cred-read"},
		"level2-alt": {name: "node-c", priv: nodeCPriv, cred: "cred-read-2"},
		"level3":     {name: "node-b", priv: nodeBPriv, cred: ""},
		"level4":     {name: "node-b", priv: nodeBPriv, cred: "cred-hold-ok"},
	}
	return &rosterHTTPFixture{
		provider:   provider,
		ids:        ids,
		aud:        "agent-build@node-a.example.net",
		now:        fixedNow,
		rosterPath: rosterPath,
		coordPriv:  coordPriv,
	}
}

func newRosterHTTPFixture(t *testing.T) (*policy.RosterProvider, map[string]rosterIdentity, string, time.Time) {
	t.Helper()
	f := newRosterHTTPFixtureFull(t)
	return f.provider, f.ids, f.aud, f.now
}

func connectRosterHTTP(t *testing.T, url string, rt *rosterSigningRoundTripper) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "roster-test-client", Version: "1"}, nil)
	transport := &mcp.StreamableClientTransport{
		Endpoint:             url + "/mcp",
		HTTPClient:           &http.Client{Transport: rt},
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

func TestRosterBackendHTTPLevels0To4(t *testing.T) {
	provider, ids, aud, fixedNow := newRosterHTTPFixture(t)
	store := m3SensitiveStore("agent-build")
	svc, err := New(Config{
		AgentID:    "agent-build",
		Store:      store,
		Policy:     provider,
		StdioLevel: policy.LevelRuntime,
		MaxLevel:   policy.LevelHolder,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	ts := httptest.NewServer(svc.Handler())
	defer ts.Close()

	var counter atomic.Uint64
	mkSession := func(key string) *mcp.ClientSession {
		id := ids[key]
		rt := &rosterSigningRoundTripper{
			id: id, audience: aud, now: fixedNow, counter: &counter,
		}
		return connectRosterHTTP(t, ts.URL, rt)
	}

	// Level 0: authenticated roster requests are refused at the HTTP layer
	// with insufficient_level and an empty body.
	rt0 := &rosterSigningRoundTripper{
		id: ids["level0"], audience: aud, now: fixedNow, counter: &counter,
	}
	req0, err := http.NewRequest(http.MethodGet, ts.URL+"/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp0, err := (&http.Client{Transport: rt0}).Do(req0)
	if err != nil {
		t.Fatal(err)
	}
	body0, _ := io.ReadAll(resp0.Body)
	_ = resp0.Body.Close()
	if resp0.StatusCode != http.StatusForbidden || resp0.Header.Get("AgentStatus-Error") != "insufficient_level" || len(body0) != 0 {
		t.Fatalf("level 0: status=%d code=%q body=%q", resp0.StatusCode, resp0.Header.Get("AgentStatus-Error"), body0)
	}

	// Level 1: presence only.
	snap1 := readSnapshot(t, mkSession("level1"), StatusURI)
	if snap1["level"] != "presence" {
		t.Errorf("level 1 snapshot level = %v", snap1["level"])
	}
	if _, ok := snap1["runtime"]; ok {
		t.Errorf("level 1 snapshot contains runtime: %v", snap1)
	}
	if _, ok := snap1["sensitive"]; ok {
		t.Errorf("level 1 snapshot contains sensitive: %v", snap1)
	}

	// Level 2: progress.
	snap2 := readSnapshot(t, mkSession("level2"), StatusURI)
	if snap2["level"] != "progress" {
		t.Errorf("level 2 snapshot level = %v", snap2["level"])
	}
	if _, ok := snap2["runtime"]; ok {
		t.Errorf("level 2 snapshot contains runtime: %v", snap2)
	}
	if _, ok := snap2["sensitive"]; ok {
		t.Errorf("level 2 snapshot contains sensitive: %v", snap2)
	}

	// Level 3: runtime via role baseline operator=3, no credential.
	snap3 := readSnapshot(t, mkSession("level3"), StatusURI)
	if snap3["level"] != "runtime" {
		t.Errorf("level 3 snapshot level = %v", snap3["level"])
	}
	if _, ok := snap3["runtime"]; !ok {
		t.Errorf("level 3 snapshot missing runtime: %v", snap3)
	}
	if _, ok := snap3["sensitive"]; ok {
		t.Errorf("level 3 snapshot contains sensitive: %v", snap3)
	}

	// Level 4: named holder with hold credential.
	holderSession := mkSession("level4")
	snap4 := readSnapshot(t, holderSession, StatusURI)
	if snap4["level"] != "holder" {
		t.Errorf("level 4 snapshot level = %v", snap4["level"])
	}
	if _, ok := snap4["sensitive"]; !ok {
		t.Errorf("holder snapshot missing sensitive: %v", snap4)
	}
	who := callToolJSON(t, holderSession, "whoami", map[string]any{})
	if who["level"] != "holder" || who["holder"] != true || who["principal"] != "node-b" {
		t.Errorf("holder whoami = %v", who)
	}
}

func TestRosterBackendHTTPRefusals(t *testing.T) {
	provider, ids, aud, fixedNow := newRosterHTTPFixture(t)
	svc, err := New(Config{
		AgentID: "agent-build", Store: m3SensitiveStore("agent-build"), Policy: provider,
		StdioLevel: policy.LevelRuntime, MaxLevel: policy.LevelHolder,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	ts := httptest.NewServer(svc.Handler())
	defer ts.Close()

	// Missing AgentStatus-Auth header.
	resp, err := http.Get(ts.URL + "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("AgentStatus-Error") != "missing_auth" || len(body) != 0 {
		t.Fatalf("missing header: status=%d code=%q body=%q", resp.StatusCode, resp.Header.Get("AgentStatus-Error"), body)
	}

	// Wrong audience: signed for another agent.
	var counter atomic.Uint64
	rtWrong := &rosterSigningRoundTripper{id: ids["level2"], audience: "other-agent@node-a.example.net", now: fixedNow, counter: &counter}
	client := &http.Client{Transport: rtWrong}
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/mcp", nil)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("AgentStatus-Error") != "bad_audience" || len(body) != 0 {
		t.Fatalf("wrong audience: status=%d code=%q body=%q", resp.StatusCode, resp.Header.Get("AgentStatus-Error"), body)
	}

	// Nonce replay: same signed request bytes sent twice.
	nonce := fmt.Sprintf("%032x", counter.Add(1))
	priv := ids["level2"].priv
	bodyBytes := []byte(nil)
	sum := sha256.Sum256(bodyBytes)
	hdr, err := roster.SignRequestHeader(priv, roster.RequestInput{
		Method: "GET", Path: "/mcp", Query: "", Audience: aud, Node: "node-c",
		Credential: "cred-read", Timestamp: roster.FormatTimestamp(fixedNow), Nonce: nonce, BodyDigest: sum,
	})
	if err != nil {
		t.Fatal(err)
	}
	send := func() *http.Response {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/mcp", nil)
		req.Header.Set("AgentStatus-Auth", hdr)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp
	}
	first := send()
	if first.StatusCode == http.StatusUnauthorized {
		t.Fatalf("first signed GET unexpectedly unauthorized code=%q", first.Header.Get("AgentStatus-Error"))
	}
	second := send()
	if second.StatusCode != http.StatusUnauthorized || second.Header.Get("AgentStatus-Error") != "replay" {
		t.Fatalf("replayed request: status=%d code=%q", second.StatusCode, second.Header.Get("AgentStatus-Error"))
	}

	// Replayed with a different body digest: bad_signature, not replay.
	hdrWrongBody, err := roster.SignRequestHeader(priv, roster.RequestInput{
		Method: "POST", Path: "/mcp", Query: "", Audience: aud, Node: "node-c",
		Credential: "cred-read", Timestamp: roster.FormatTimestamp(fixedNow),
		Nonce: fmt.Sprintf("%032x", counter.Add(1)), BodyDigest: sum,
	})
	if err != nil {
		t.Fatal(err)
	}
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader("tampered"))
	req.Header.Set("AgentStatus-Auth", hdrWrongBody)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("AgentStatus-Error") != "bad_signature" || len(body) != 0 {
		t.Fatalf("replayed different body: status=%d code=%q body=%q", resp.StatusCode, resp.Header.Get("AgentStatus-Error"), body)
	}
}
