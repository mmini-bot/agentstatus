package policy

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/roster"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

const (
	rosterTestNowStr = "2027-01-15T12:00:00Z"
	rosterTestAud    = "agent-build@node-a.example.net"
)

func rosterTestNow(t *testing.T) time.Time {
	t.Helper()
	ts, ok := roster.ParseTimestamp(rosterTestNowStr)
	if !ok {
		t.Fatal("bad timestamp")
	}
	return ts
}

func loadRosterKey(t *testing.T, name string) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "roster", "keys", name+".key"))
	if err != nil {
		t.Fatal(err)
	}
	priv, err := roster.ParsePrivateKeyFile(data)
	if err != nil {
		t.Fatal(err)
	}
	return priv, priv.Public().(ed25519.PublicKey)
}

func loadRosterFixture(t *testing.T, rel string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "roster", rel))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

type testRosterEnv struct {
	dir        string
	anchorPath string
	rosterPath string
	forkPath   string
	now        *time.Time
	nowFn      func() time.Time
	cfg        RosterConfig
	provider   *RosterProvider
}

func newRosterTestEnv(t *testing.T, rosterData []byte) *testRosterEnv {
	t.Helper()
	dir := t.TempDir()
	env := &testRosterEnv{
		dir:        dir,
		anchorPath: filepath.Join(dir, "anchor.json"),
		rosterPath: filepath.Join(dir, "roster.json"),
		forkPath:   filepath.Join(dir, "fork.json"),
	}
	if err := os.WriteFile(env.anchorPath, loadRosterFixture(t, "anchor.json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rosterData == nil {
		rosterData = loadRosterFixture(t, "request/001-valid/roster.json")
	}
	if err := os.WriteFile(env.rosterPath, rosterData, 0o600); err != nil {
		t.Fatal(err)
	}
	now := rosterTestNow(t)
	env.now = &now
	env.nowFn = func() time.Time { return *env.now }
	env.cfg = RosterConfig{
		Path:          env.rosterPath,
		AnchorPath:    env.anchorPath,
		NodeID:        "node-a",
		AgentID:       "agent-build",
		Skew:          60 * time.Second,
		ScopeTable:    DefaultScopeTable(),
		RoleBaseline:  map[string]Level{"operator": LevelRuntime},
		StartedAt:     now.Add(-time.Hour),
		Now:           env.nowFn,
		ForkStateFile: env.forkPath,
		Logger:        testLogger(),
	}
	p, err := NewRosterProvider(env.cfg)
	if err != nil {
		t.Fatalf("NewRosterProvider: %v", err)
	}
	if p == nil {
		t.Fatal("nil provider")
	}
	env.provider = p
	return env
}

func (e *testRosterEnv) reloadProvider(t *testing.T) *RosterProvider {
	t.Helper()
	p, err := NewRosterProvider(e.cfg)
	if err != nil {
		t.Fatalf("NewRosterProvider: %v", err)
	}
	return p
}

type signedReqOpts struct {
	node             string
	cred             string
	method           string
	path             string
	query            string
	aud              string
	ts               time.Time
	nonce            string
	body             []byte
	bodyHashOverride *[32]byte
	mutateHeader     func(string) string
}

func makeSignedRequest(t *testing.T, o signedReqOpts) *Request {
	t.Helper()
	priv, _ := loadRosterKey(t, o.node)
	if o.method == "" {
		o.method = "GET"
	}
	if o.path == "" {
		o.path = "/mcp"
	}
	if o.aud == "" {
		o.aud = rosterTestAud
	}
	if o.ts.IsZero() {
		ts, _ := roster.ParseTimestamp(rosterTestNowStr)
		o.ts = ts
	}
	if o.nonce == "" {
		sum := sha256.Sum256([]byte("nonce-" + o.node + "-" + o.cred + "-" + o.path))
		o.nonce = hex.EncodeToString(sum[:16])
	}
	bodyHash := sha256.Sum256(o.body)
	signingHash := bodyHash
	if o.bodyHashOverride != nil {
		signingHash = *o.bodyHashOverride
	}
	in := roster.RequestInput{
		Method: o.method, Path: o.path, Query: o.query, Audience: o.aud,
		Node: o.node, Credential: o.cred, Timestamp: roster.FormatTimestamp(o.ts),
		Nonce: o.nonce, BodyDigest: signingHash,
	}
	hdr, err := roster.SignRequestHeader(priv, in)
	if err != nil {
		t.Fatal(err)
	}
	if o.mutateHeader != nil {
		hdr = o.mutateHeader(hdr)
	}
	actualHash := bodyHash
	if o.bodyHashOverride != nil {
		actualHash = *o.bodyHashOverride
	}
	return &Request{
		Method: o.method, Path: o.path, Query: o.query,
		Headers:  map[string][]string{"AgentStatus-Auth": {hdr}},
		BodyHash: actualHash, BodySize: len(o.body), Audience: rosterTestAud,
	}
}

func requireAuthCode(t *testing.T, err error, want string, wantStatus int) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %q, got nil", want)
	}
	code, ok := AuthErrorCode(err)
	if !ok || code != want {
		t.Fatalf("error code = %q (ok=%v, err=%v), want %q", code, ok, err, want)
	}
	if got := AuthErrorStatus(err); got != wantStatus {
		t.Errorf("status = %d, want %d", got, wantStatus)
	}
	if !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("error should satisfy errors.Is(ErrUnauthenticated): %v", err)
	}
}

func TestRosterProviderAuthHeaderSignatureAndNonce(t *testing.T) {
	env := newRosterTestEnv(t, nil)
	ctx := context.Background()
	now := rosterTestNow(t)

	// Good request with a read credential reaches level 2.
	good := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", nonce: "00000000000000000000000000000001"})
	p, d, err := env.provider.VerifyRequest(ctx, good, LevelProgress)
	if err != nil {
		t.Fatalf("valid request refused: %v", err)
	}
	if p.ID != "node-c" || p.Holder {
		t.Errorf("principal = %+v", p)
	}
	if d.Level != LevelProgress {
		t.Errorf("level = %v, want progress", d.Level)
	}
	if p.NotAfter.IsZero() {
		t.Errorf("credential expiry should be set on principal")
	}

	// Missing header.
	if _, _, err := env.provider.VerifyRequest(ctx, &Request{Method: "GET", Path: "/mcp"}, LevelProgress); true {
		requireAuthCode(t, err, "missing_auth", 401)
	}
	// Duplicate header lines.
	dup := &Request{Method: "GET", Path: "/mcp", Headers: map[string][]string{
		"AgentStatus-Auth": {"v=1", "v=1"},
	}}
	_, err = env.provider.Authenticate(ctx, dup)
	requireAuthCode(t, err, "malformed_auth", 401)
	// Oversized header value.
	big := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", nonce: "00000000000000000000000000000002"})
	big.Headers["AgentStatus-Auth"][0] += ";" + strings.Repeat("x", 1100)
	_, err = env.provider.Authenticate(ctx, big)
	requireAuthCode(t, err, "malformed_auth", 401)
	// Parse errors: missing '=', duplicate member, missing required, bad nonce.
	badHeaders := []string{
		"v=1;node=node-c;aud=" + rosterTestAud + ";ts=" + rosterTestNowStr + ";nonce=00000000000000000000000000000003;sig=zz;broken",
		"v=1;v=1;node=node-c;aud=" + rosterTestAud + ";ts=" + rosterTestNowStr + ";nonce=00000000000000000000000000000003;sig=zz",
		"v=1;node=node-c;aud=" + rosterTestAud + ";ts=" + rosterTestNowStr + ";nonce=00000000000000000000000000000003",
		"v=1;node=node-c;aud=" + rosterTestAud + ";ts=" + rosterTestNowStr + ";nonce=short;sig=zz",
	}
	for i, hv := range badHeaders {
		_, err := env.provider.Authenticate(ctx, &Request{Method: "GET", Path: "/mcp", Headers: map[string][]string{"AgentStatus-Auth": {hv}}})
		requireAuthCode(t, err, "malformed_auth", 401)
		_ = i
	}

	// Unsupported header version.
	v2 := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", nonce: "00000000000000000000000000000004",
		mutateHeader: func(s string) string { return strings.Replace(s, "v=1", "v=2", 1) }})
	_, err = env.provider.Authenticate(ctx, v2)
	requireAuthCode(t, err, "unsupported_version", 401)

	// Unknown header member is ignored and not signed.
	extra := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", nonce: "00000000000000000000000000000005",
		mutateHeader: func(s string) string { return s + "; foo=bar" }})
	if _, d, err := env.provider.VerifyRequest(ctx, extra, LevelProgress); err != nil || d.Level != LevelProgress {
		t.Fatalf("unknown member request: level=%v err=%v", d.Level, err)
	}

	// Tampered signature.
	tampered := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", nonce: "00000000000000000000000000000006"})
	hdr := tampered.Headers["AgentStatus-Auth"][0]
	idx := strings.LastIndex(hdr, "sig=")
	badSig := hdr[:idx+4] + strings.Repeat("0", 128)
	tampered.Headers["AgentStatus-Auth"][0] = badSig
	_, err = env.provider.Authenticate(ctx, tampered)
	requireAuthCode(t, err, "bad_signature", 401)

	// Wrong target path: signed for /other but sent as /mcp.
	wrongTarget := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", path: "/other", nonce: "00000000000000000000000000000007"})
	wrongTarget.Path = "/mcp"
	_, err = env.provider.Authenticate(ctx, wrongTarget)
	requireAuthCode(t, err, "bad_signature", 401)

	// Wrong audience: signature verifies, audience binding rejects.
	wrongAud := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", aud: "agent-other@node-a.example.net", nonce: "00000000000000000000000000000008"})
	_, err = env.provider.Authenticate(ctx, wrongAud)
	requireAuthCode(t, err, "bad_audience", 401)

	// Stale timestamp 61 seconds before now.
	stale := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", ts: now.Add(-61 * time.Second), nonce: "00000000000000000000000000000009"})
	_, err = env.provider.Authenticate(ctx, stale)
	requireAuthCode(t, err, "stale_timestamp", 401)

	// Invalid timestamp syntax.
	badTs := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", nonce: "0000000000000000000000000000000a",
		mutateHeader: func(s string) string {
			return strings.Replace(s, "ts="+rosterTestNowStr, "ts=2027-01-15T12:00:00.5Z", 1)
		}})
	_, err = env.provider.Authenticate(ctx, badTs)
	requireAuthCode(t, err, "stale_timestamp", 401)

	// Nonce reuse, then replayed request with a different body.
	reuse := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", nonce: "0000000000000000000000000000000b", body: []byte("body-a")})
	if _, _, err := env.provider.VerifyRequest(ctx, reuse, LevelProgress); err != nil {
		t.Fatalf("first request failed: %v", err)
	}
	replay := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", nonce: "0000000000000000000000000000000b", body: []byte("body-a")})
	_, err = env.provider.Authenticate(ctx, replay)
	requireAuthCode(t, err, "replay", 401)
	// Same header but a different body digest: signature check runs before
	// nonce insertion, so this is bad_signature rather than replay.
	diffBodyHash := sha256.Sum256([]byte("body-b"))
	diffBody := *reuse
	diffBody.BodyHash = diffBodyHash
	diffBody.BodySize = len("body-b")
	_, err = env.provider.Authenticate(ctx, &diffBody)
	requireAuthCode(t, err, "bad_signature", 401)

	// Unauthenticated traffic must not fill the nonce cache.
	quotaEnv := newRosterTestEnv(t, nil)
	quotaEnv.cfg.NoncePerNodeCapacity = 1
	quotaEnv.cfg.NonceCapacity = 2
	quotaEnv.cfg.Now = quotaEnv.nowFn
	p2, err := NewRosterProvider(quotaEnv.cfg)
	if err != nil {
		t.Fatal(err)
	}
	badNonceReq := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", nonce: "0000000000000000000000000000000c"})
	badNonceReq.Headers["AgentStatus-Auth"][0] = strings.Replace(badNonceReq.Headers["AgentStatus-Auth"][0], "sig=", "sig=", 1)
	idx = strings.LastIndex(badNonceReq.Headers["AgentStatus-Auth"][0], "sig=")
	badNonceReq.Headers["AgentStatus-Auth"][0] = badNonceReq.Headers["AgentStatus-Auth"][0][:idx+4] + strings.Repeat("1", 128)
	_, err = p2.Authenticate(ctx, badNonceReq)
	requireAuthCode(t, err, "bad_signature", 401)
	validSameNonce := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", nonce: "0000000000000000000000000000000c"})
	if _, _, err := p2.VerifyRequest(ctx, validSameNonce, LevelProgress); err != nil {
		t.Fatalf("bad signature filled nonce cache: %v", err)
	}
	// Per-node quota 1: second distinct nonce is nonce_cache_full 503.
	second := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", nonce: "0000000000000000000000000000000d"})
	_, err = p2.Authenticate(ctx, second)
	requireAuthCode(t, err, "nonce_cache_full", 503)
	if AuthErrorRetryAfter(err) != 1 {
		t.Errorf("Retry-After = %d, want 1", AuthErrorRetryAfter(err))
	}
	// Expired entries are evicted and allow new inserts at a later clock.
	p3, err := NewRosterProvider(quotaEnv.cfg)
	if err != nil {
		t.Fatal(err)
	}
	oldReq := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", ts: now, nonce: "0000000000000000000000000000000f"})
	if _, err := p3.Authenticate(ctx, oldReq); err != nil {
		t.Fatal(err)
	}
	*quotaEnv.now = now.Add(62 * time.Second)
	later := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", ts: *quotaEnv.now, nonce: "0000000000000000000000000000000e"})
	// Need roster still valid at later time (roster not_after Feb 9, yes).
	if _, err := p3.Authenticate(ctx, later); err != nil {
		t.Fatalf("expired nonce was not evicted: %v", err)
	}
}

func TestRosterProviderStartupGuardAndBodyLimit(t *testing.T) {
	env := newRosterTestEnv(t, nil)
	now := rosterTestNow(t)
	ctx := context.Background()
	// started_at is now-30s: a ts 45s ago is within skew but before start.
	env.cfg.StartedAt = now.Add(-30 * time.Second)
	p, err := NewRosterProvider(env.cfg)
	if err != nil {
		t.Fatal(err)
	}
	req := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", ts: now.Add(-45 * time.Second), nonce: "00000000000000000000000000000010"})
	_, err = p.Authenticate(ctx, req)
	requireAuthCode(t, err, "stale_timestamp", 401)

	// Body limit: default provider configured to 10 bytes.
	env2 := newRosterTestEnv(t, nil)
	env2.cfg.BodyLimit = 10
	p2, err := NewRosterProvider(env2.cfg)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"x":"12345"}`)
	req2 := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", method: "POST", body: body, nonce: "00000000000000000000000000000011"})
	_, _, err = p2.VerifyRequest(ctx, req2, LevelProgress)
	requireAuthCode(t, err, "body_too_large", 413)

	// Empty body is allowed and hashes the empty string.
	emptyReq := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", method: "POST", body: nil, nonce: "00000000000000000000000000000012"})
	if _, _, err := p2.VerifyRequest(ctx, emptyReq, LevelProgress); err != nil {
		t.Fatalf("empty body request: %v", err)
	}
}

func TestRosterProviderCredentialRolesRevocationHolder(t *testing.T) {
	ctx := context.Background()

	// Default scope mapping levels 0-4 through custom table too.
	env := newRosterTestEnv(t, nil)
	for _, tc := range []struct {
		scope string
		level Level
	}{
		{"observe", LevelPresence},
		{"read", LevelProgress},
		{"operate", LevelRuntime},
		{"hold", LevelHolder},
	} {
		if DefaultScopeTable()[tc.scope] != tc.level {
			t.Errorf("default scope %s = %v, want %v", tc.scope, DefaultScopeTable()[tc.scope], tc.level)
		}
	}
	// Configurable scope table: read maps to level 1, unknown scope missing.
	customEnv := newRosterTestEnv(t, nil)
	customEnv.cfg.ScopeTable = map[string]Level{"read": LevelPresence, "observe": LevelPresence, "operate": LevelRuntime, "hold": LevelHolder}
	pCustom, err := NewRosterProvider(customEnv.cfg)
	if err != nil {
		t.Fatal(err)
	}
	reqCustom := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", nonce: "00000000000000000000000000000020"})
	_, d, err := pCustom.VerifyRequest(ctx, reqCustom, LevelPresence)
	if err != nil || d.Level != LevelPresence {
		t.Fatalf("custom scope mapping: level=%v err=%v", d.Level, err)
	}
	customEnv.cfg.ScopeTable = map[string]Level{"other": LevelPresence}
	pNoScope, err := NewRosterProvider(customEnv.cfg)
	if err != nil {
		t.Fatal(err)
	}
	reqNoScope := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", nonce: "00000000000000000000000000000021"})
	_, _, err = pNoScope.VerifyRequest(ctx, reqNoScope, LevelPresence)
	requireAuthCode(t, err, "unknown_scope", 401)

	// Role baseline: node-b operator = level 3, never level 4.
	roleReq := makeSignedRequest(t, signedReqOpts{node: "node-b", nonce: "00000000000000000000000000000022"})
	p, d, err := env.provider.VerifyRequest(ctx, roleReq, LevelRuntime)
	if err != nil || d.Level != LevelRuntime || p.Holder {
		t.Fatalf("role baseline: principal=%+v level=%v err=%v", p, d.Level, err)
	}
	roleReq4 := makeSignedRequest(t, signedReqOpts{node: "node-b", nonce: "0000000000000000000000000000002a"})
	_, _, err = env.provider.VerifyRequest(ctx, roleReq4, LevelHolder)
	requireAuthCode(t, err, "insufficient_level", 403)
	// Role baseline never grants level 4 even with role configured; config
	// mapping a role to level 4 is refused at startup.
	badCfg := env.cfg
	badCfg.RoleBaseline = map[string]Level{"operator": LevelHolder}
	if p, err := NewRosterProvider(badCfg); p != nil || roster.ErrorCode(err) != roster.CodeBadConfig {
		t.Fatalf("role level 4 config: p=%v err=%v (code %q)", p, err, roster.ErrorCode(err))
	}
	// A node with no mapped roles has baseline 0 and fails at policy.
	noneReq := makeSignedRequest(t, signedReqOpts{node: "node-c", nonce: "00000000000000000000000000000023"})
	_, _, err = env.provider.VerifyRequest(ctx, noneReq, LevelPresence)
	requireAuthCode(t, err, "insufficient_level", 403)

	// Holder valid: node-b hold credential with holder_for and named holder.
	holderReq := makeSignedRequest(t, signedReqOpts{node: "node-b", cred: "cred-hold-ok", nonce: "00000000000000000000000000000024"})
	hp, hd, err := env.provider.VerifyRequest(ctx, holderReq, LevelHolder)
	if err != nil || hd.Level != LevelHolder || !hp.Holder {
		t.Fatalf("holder valid: principal=%+v level=%v err=%v", hp, hd.Level, err)
	}
	// Clearing Principal.Holder caps level 4 at 3 (central invariant).
	hpFalse := hp
	hpFalse.Holder = false
	d2, err := env.provider.Authorize(ctx, hpFalse, "agent-build")
	if err != nil {
		t.Fatalf("Authorize with cleared holder: %v", err)
	}
	if d2.Level != LevelRuntime {
		t.Errorf("cleared holder level = %v, want runtime cap", d2.Level)
	}
	// Hold credential without holder standing is refused outright.
	badHolder := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-hold-no-holder", nonce: "00000000000000000000000000000025"})
	pbad, err := env.provider.Authenticate(ctx, badHolder)
	if err != nil {
		t.Fatalf("Authenticate holder escalation should defer to Authorize: %v", err)
	}
	if pbad.Holder {
		t.Errorf("non-holder got Principal.Holder=true")
	}
	dBad, err := env.provider.Authorize(ctx, pbad, "agent-build")
	requireAuthCode(t, err, "holder_required", 401)
	if dBad.Level != LevelNone {
		t.Errorf("holder_required decision level = %v, want 0", dBad.Level)
	}

	// Revoked credential never falls back to the role baseline.
	revReq := makeSignedRequest(t, signedReqOpts{node: "node-b", cred: "cred-old-1", nonce: "00000000000000000000000000000026"})
	revP, err := env.provider.Authenticate(ctx, revReq)
	if err != nil {
		t.Fatal(err)
	}
	dRev, err := env.provider.Authorize(ctx, revP, "agent-build")
	requireAuthCode(t, err, "revoked_credential", 401)
	if dRev.Level != LevelNone {
		t.Errorf("revoked credential fell back to level %v", dRev.Level)
	}
	// Unknown credential.
	unkReq := makeSignedRequest(t, signedReqOpts{node: "node-b", cred: "cred-missing", nonce: "00000000000000000000000000000027"})
	_, _, err = env.provider.VerifyRequest(ctx, unkReq, LevelPresence)
	requireAuthCode(t, err, "unknown_credential", 401)
	// Credential node mismatch: node-c presenting node-b's credential.
	misReq := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-hold-ok", nonce: "00000000000000000000000000000028"})
	_, _, err = env.provider.VerifyRequest(ctx, misReq, LevelPresence)
	requireAuthCode(t, err, "credential_mismatch", 401)

	// Credential expired: build a roster with an expired read credential.
	expRoster, err := roster.ParseRoster(loadRosterFixture(t, "request/001-valid/roster.json"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range expRoster.Credentials {
		if expRoster.Credentials[i].ID == "cred-read-1" {
			expRoster.Credentials[i].NotBefore = expRoster.IssuedAt
			expRoster.Credentials[i].NotAfter = expRoster.IssuedAt.Add(24 * time.Hour)
		}
	}
	expRoster.Signatures = nil
	// Re-sign with coord-1.
	cpriv, _ := loadRosterKey(t, "coord-1")
	roster.CanonicalizeRoster(expRoster)
	if err := roster.SignRoster(expRoster, cpriv); err != nil {
		t.Fatal(err)
	}
	expBytes, err := roster.CanonicalRosterBytes(expRoster)
	if err != nil {
		t.Fatal(err)
	}
	expEnv := newRosterTestEnv(t, expBytes)
	expReq := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", nonce: "00000000000000000000000000000029"})
	_, _, err = expEnv.provider.VerifyRequest(ctx, expReq, LevelPresence)
	requireAuthCode(t, err, "credential_expired", 401)

	// Forged principal without binding fails closed at level 0.
	dForge, err := env.provider.Authorize(ctx, Principal{ID: "node-b", Holder: true}, "agent-build")
	if err == nil || dForge.Level != LevelNone {
		t.Fatalf("forged principal decision=%v err=%v", dForge, err)
	}
}

func TestRosterProviderReloadForkPersistenceAndStateErrors(t *testing.T) {
	ctx := context.Background()
	env := newRosterTestEnv(t, nil)
	now := rosterTestNow(t)

	// Initial valid request with cred-read-1.
	req := func(nonce string) *Request {
		return makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", nonce: nonce})
	}
	if _, _, err := env.provider.VerifyRequest(ctx, req("00000000000000000000000000000030"), LevelProgress); err != nil {
		t.Fatalf("initial request: %v", err)
	}

	// Write a valid higher-seq roster (seq 2, removing cred-read-1). mtime
	// change triggers automatic reload.
	replacementRoster, err := roster.ParseRoster(loadRosterFixture(t, "request/001-valid/roster.json"))
	if err != nil {
		t.Fatal(err)
	}
	replacementRoster.Seq = 2
	replacementRoster.IssuedAt = now.Add(-time.Minute)
	filtered := make([]roster.Credential, 0, len(replacementRoster.Credentials))
	for _, c := range replacementRoster.Credentials {
		if c.ID != "cred-read-1" {
			filtered = append(filtered, c)
		}
	}
	replacementRoster.Credentials = filtered
	replacementRoster.Signatures = nil
	cpriv, _ := loadRosterKey(t, "coord-1")
	roster.CanonicalizeRoster(replacementRoster)
	if err := roster.SignRoster(replacementRoster, cpriv); err != nil {
		t.Fatal(err)
	}
	replacement, err := roster.CanonicalRosterBytes(replacementRoster)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env.rosterPath, replacement, 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(env.rosterPath, future, future)
	// The new roster does not contain cred-read-1, so authorization fails
	// with unknown_credential, proving the reload took effect.
	afterReload := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", nonce: "00000000000000000000000000000031"})
	_, _, err = env.provider.VerifyRequest(ctx, afterReload, LevelProgress)
	requireAuthCode(t, err, "unknown_credential", 401)

	// Invalid candidate bytes are refused and the previous roster is kept.
	if err := os.WriteFile(env.rosterPath, []byte("not a roster"), 0o600); err != nil {
		t.Fatal(err)
	}
	future = future.Add(2 * time.Second)
	_ = os.Chtimes(env.rosterPath, future, future)
	// No credential works, but a node-b role request still authenticates
	// against the kept roster (level 3).
	roleReq := makeSignedRequest(t, signedReqOpts{node: "node-b", nonce: "00000000000000000000000000000032"})
	_, d, err := env.provider.VerifyRequest(ctx, roleReq, LevelRuntime)
	if err != nil || d.Level != LevelRuntime {
		t.Fatalf("invalid candidate should keep previous roster: level=%v err=%v", d.Level, err)
	}

	// Fork: restore the base roster first, then write a same-seq different
	// body signed by coord-1.
	baseData := loadRosterFixture(t, "request/001-valid/roster.json")
	if err := os.WriteFile(env.rosterPath, baseData, 0o600); err != nil {
		t.Fatal(err)
	}
	// Use a fresh provider so the current roster is seq 1 again.
	env2 := newRosterTestEnv(t, baseData)
	forkRoster, err := roster.ParseRoster(baseData)
	if err != nil {
		t.Fatal(err)
	}
	forkRoster.Credentials[0].ID = "cred-ops-2"
	forkRoster.Signatures = nil
	roster.CanonicalizeRoster(forkRoster)
	if err := roster.SignRoster(forkRoster, cpriv); err != nil {
		t.Fatal(err)
	}
	forkBytes, err := roster.CanonicalRosterBytes(forkRoster)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env2.rosterPath, forkBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	future = time.Now().Add(4 * time.Second)
	_ = os.Chtimes(env2.rosterPath, future, future)
	// Request triggers reload -> fork state; Authenticate fails roster_fork.
	forkReq := makeSignedRequest(t, signedReqOpts{node: "node-b", nonce: "00000000000000000000000000000033"})
	_, err = env2.provider.Authenticate(ctx, forkReq)
	requireAuthCode(t, err, "roster_fork", 401)
	if _, statErr := os.Stat(env2.forkPath); statErr != nil {
		t.Fatalf("fork state file not persisted: %v", statErr)
	}
	// Fork state persists across a restart (provider instance).
	restarted := env2.reloadProvider(t)
	restartReq := makeSignedRequest(t, signedReqOpts{node: "node-b", nonce: "00000000000000000000000000000034"})
	_, err = restarted.Authenticate(ctx, restartReq)
	requireAuthCode(t, err, "roster_fork", 401)
	// A strictly higher seq accepted clears fork state and removes the file.
	higher := *forkRoster
	higher.Seq = 2
	higher.IssuedAt = now.Add(-time.Minute)
	higher.Signatures = nil
	roster.CanonicalizeRoster(&higher)
	if err := roster.SignRoster(&higher, cpriv); err != nil {
		t.Fatal(err)
	}
	higherBytes, err := roster.CanonicalRosterBytes(&higher)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env2.rosterPath, higherBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := restarted.Reload(); err != nil {
		t.Fatalf("higher seq reload: %v", err)
	}
	if _, err := os.Stat(env2.forkPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("fork state file still exists after higher seq accepted: %v", err)
	}
	okReq := makeSignedRequest(t, signedReqOpts{node: "node-b", nonce: "00000000000000000000000000000035"})
	if _, d, err := restarted.VerifyRequest(ctx, okReq, LevelRuntime); err != nil || d.Level != LevelRuntime {
		t.Fatalf("after fork cleared: level=%v err=%v", d.Level, err)
	}

	// Expired roster: move the clock beyond not_after + skew.
	expEnv := newRosterTestEnv(t, nil)
	*expEnv.now = expEnv.now.Add(40 * 24 * time.Hour)
	expReq := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", ts: *expEnv.now, nonce: "00000000000000000000000000000036"})
	_, err = expEnv.provider.Authenticate(ctx, expReq)
	requireAuthCode(t, err, "roster_expired", 401)

	// Missing anchor: provider stays usable but fail-closed with no_anchor.
	noAnchorCfg := env2.cfg
	noAnchorCfg.AnchorPath = filepath.Join(env2.dir, "missing-anchor.json")
	pNoAnchor, err := NewRosterProvider(noAnchorCfg)
	if pNoAnchor == nil {
		t.Fatalf("missing anchor should return fail-closed provider: %v", err)
	}
	_, err = pNoAnchor.Authenticate(ctx, makeSignedRequest(t, signedReqOpts{node: "node-b", nonce: "00000000000000000000000000000037"}))
	requireAuthCode(t, err, "no_anchor", 401)

	// Missing roster file: fail-closed with no_roster.
	noRosterCfg := env2.cfg
	noRosterCfg.Path = filepath.Join(env2.dir, "missing-roster.json")
	noRosterCfg.ForkStateFile = filepath.Join(env2.dir, "no-roster-fork.json")
	pNoRoster, err := NewRosterProvider(noRosterCfg)
	if pNoRoster == nil {
		t.Fatalf("missing roster should return fail-closed provider: %v", err)
	}
	_, err = pNoRoster.Authenticate(ctx, makeSignedRequest(t, signedReqOpts{node: "node-b", nonce: "00000000000000000000000000000038"}))
	requireAuthCode(t, err, "no_roster", 401)
}

func TestRosterProviderAdditionalFailClosedCases(t *testing.T) {
	ctx := context.Background()
	// Clock moved back before the current roster's not_before.
	env := newRosterTestEnv(t, nil)
	back := rosterTestNow(t).Add(-20 * 24 * time.Hour)
	*env.now = back
	req := makeSignedRequest(t, signedReqOpts{
		node: "node-c", cred: "cred-read-1", ts: back,
		nonce: "00000000000000000000000000000040",
	})
	_, err := env.provider.Authenticate(ctx, req)
	requireAuthCode(t, err, "roster_not_yet_valid", 401)

	// Node id not present in the roster.
	env2 := newRosterTestEnv(t, nil)
	privCoord, _ := loadRosterKey(t, "coord-1")
	sum := sha256.Sum256(nil)
	hdr, err := roster.SignRequestHeader(privCoord, roster.RequestInput{
		Method: "GET", Path: "/mcp", Query: "", Audience: rosterTestAud,
		Node: "coord-1", Timestamp: rosterTestNowStr,
		Nonce: "00000000000000000000000000000041", BodyDigest: sum,
	})
	if err != nil {
		t.Fatal(err)
	}
	reqUnknown := &Request{
		Method: "GET", Path: "/mcp",
		Headers:  map[string][]string{"AgentStatus-Auth": {hdr}},
		BodyHash: sum, BodySize: 0, Audience: rosterTestAud,
	}
	_, err = env2.provider.Authenticate(ctx, reqUnknown)
	requireAuthCode(t, err, "unknown_node", 401)

	// Agent not in credential scope.
	r, err := roster.ParseRoster(loadRosterFixture(t, "request/001-valid/roster.json"))
	if err != nil {
		t.Fatal(err)
	}
	r.Agents = append(r.Agents, roster.Agent{ID: "agent-other", Node: "node-a", Holders: []string{}})
	for i := range r.Credentials {
		if r.Credentials[i].ID == "cred-read-1" {
			r.Credentials[i].Agents = []string{"agent-other"}
		}
	}
	r.Signatures = nil
	roster.CanonicalizeRoster(r)
	cpriv, _ := loadRosterKey(t, "coord-1")
	if err := roster.SignRoster(r, cpriv); err != nil {
		t.Fatal(err)
	}
	scopeBytes, err := roster.CanonicalRosterBytes(r)
	if err != nil {
		t.Fatal(err)
	}
	env3 := newRosterTestEnv(t, scopeBytes)
	scopeReq := makeSignedRequest(t, signedReqOpts{
		node: "node-c", cred: "cred-read-1",
		nonce: "00000000000000000000000000000042",
	})
	_, _, err = env3.provider.VerifyRequest(ctx, scopeReq, LevelProgress)
	requireAuthCode(t, err, "agent_not_in_scope", 401)
}

func signedTestRoster(t *testing.T, base []byte, mutate func(*roster.Roster), signers ...string) []byte {
	t.Helper()
	r, err := roster.ParseRoster(base)
	if err != nil {
		t.Fatal(err)
	}
	mutate(r)
	r.Signatures = nil
	roster.CanonicalizeRoster(r)
	for _, name := range signers {
		priv, _ := loadRosterKey(t, name)
		if err := roster.SignRoster(r, priv); err != nil {
			t.Fatal(err)
		}
	}
	out, err := roster.CanonicalRosterBytes(r)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRosterProviderBindsAuthenticatedSnapshot(t *testing.T) {
	env := newRosterTestEnv(t, nil)
	ctx := context.Background()
	now := rosterTestNow(t)
	base := loadRosterFixture(t, "request/001-valid/roster.json")
	next := signedTestRoster(t, base, func(r *roster.Roster) {
		r.Seq = 2
		r.IssuedAt = now.Add(-time.Minute)
		kept := make([]roster.Credential, 0, len(r.Credentials))
		for _, c := range r.Credentials {
			if c.ID != "cred-read-1" {
				kept = append(kept, c)
			}
		}
		r.Credentials = kept
	}, "coord-1")

	req := makeSignedRequest(t, signedReqOpts{
		node: "node-c", cred: "cred-read-1",
		nonce: "00000000000000000000000000000050",
	})
	principal, err := env.provider.Authenticate(ctx, req)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if err := os.WriteFile(env.rosterPath, next, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := env.provider.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	decision, err := env.provider.Authorize(ctx, principal, "agent-build")
	if err != nil {
		t.Fatalf("Authorize against bound snapshot failed: %v", err)
	}
	if decision.Level != LevelProgress {
		t.Fatalf("bound snapshot level = %v, want progress", decision.Level)
	}
	// The new snapshot no longer has cred-read-1, proving the reload happened.
	fresh := makeSignedRequest(t, signedReqOpts{
		node: "node-c", cred: "cred-read-1",
		nonce: "00000000000000000000000000000051",
	})
	_, _, err = env.provider.VerifyRequest(ctx, fresh, LevelProgress)
	requireAuthCode(t, err, "unknown_credential", 401)
}

func TestRosterProviderTimestampSkewBoundariesAndOverflow(t *testing.T) {
	env := newRosterTestEnv(t, nil)
	ctx := context.Background()
	now := rosterTestNow(t)
	distant, ok := roster.ParseTimestamp("0002-01-01T00:00:00Z")
	if !ok {
		t.Fatal("distant timestamp fixture is not valid")
	}
	oldReq := makeSignedRequest(t, signedReqOpts{
		node: "node-c", cred: "cred-read-1", ts: distant,
		nonce: "00000000000000000000000000000052",
	})
	_, err := env.provider.Authenticate(ctx, oldReq)
	requireAuthCode(t, err, "stale_timestamp", 401)

	past := makeSignedRequest(t, signedReqOpts{
		node: "node-c", cred: "cred-read-1", ts: now.Add(-60 * time.Second),
		nonce: "00000000000000000000000000000053",
	})
	if _, _, err := env.provider.VerifyRequest(ctx, past, LevelProgress); err != nil {
		t.Fatalf("exact past skew boundary rejected: %v", err)
	}
	future := makeSignedRequest(t, signedReqOpts{
		node: "node-c", cred: "cred-read-1", ts: now.Add(60 * time.Second),
		nonce: "00000000000000000000000000000054",
	})
	if _, _, err := env.provider.VerifyRequest(ctx, future, LevelProgress); err != nil {
		t.Fatalf("exact future skew boundary rejected: %v", err)
	}
}

func TestRosterProviderConfigurableSkewAndNonceRetention(t *testing.T) {
	env := newRosterTestEnv(t, nil)
	env.cfg.Skew = 10 * time.Second
	p := env.reloadProvider(t)
	ctx := context.Background()
	now := rosterTestNow(t)

	stale := makeSignedRequest(t, signedReqOpts{
		node: "node-c", cred: "cred-read-1", ts: now.Add(-11 * time.Second),
		nonce: "00000000000000000000000000000080",
	})
	_, err := p.Authenticate(ctx, stale)
	requireAuthCode(t, err, "stale_timestamp", 401)

	boundary := makeSignedRequest(t, signedReqOpts{
		node: "node-c", cred: "cred-read-1", ts: now.Add(-10 * time.Second),
		nonce: "00000000000000000000000000000081",
	})
	if _, _, err := p.VerifyRequest(ctx, boundary, LevelProgress); err != nil {
		t.Fatalf("configured skew boundary rejected: %v", err)
	}

	futureTS := now.Add(10 * time.Second)
	future := makeSignedRequest(t, signedReqOpts{
		node: "node-c", cred: "cred-read-1", ts: futureTS,
		nonce: "00000000000000000000000000000082",
	})
	if _, _, err := p.VerifyRequest(ctx, future, LevelProgress); err != nil {
		t.Fatalf("future edge request rejected: %v", err)
	}

	// The nonce is retained through ts + skew + 1s (futureTS + 11s), so at
	// ts + skew the replay is still rejected even though the timestamp itself
	// remains inside the configured skew window.
	*env.now = futureTS.Add(10 * time.Second)
	replay := makeSignedRequest(t, signedReqOpts{
		node: "node-c", cred: "cred-read-1", ts: futureTS,
		nonce: "00000000000000000000000000000082",
	})
	_, err = p.Authenticate(ctx, replay)
	requireAuthCode(t, err, "replay", 401)

	*env.now = futureTS.Add(11 * time.Second)
	afterExpiry := makeSignedRequest(t, signedReqOpts{
		node: "node-c", cred: "cred-read-1", ts: futureTS,
		nonce: "00000000000000000000000000000082",
	})
	_, err = p.Authenticate(ctx, afterExpiry)
	requireAuthCode(t, err, "stale_timestamp", 401)
}

func TestRosterProviderExplicitEmptyOrMalformedCredential(t *testing.T) {
	env := newRosterTestEnv(t, nil)
	ctx := context.Background()
	for i, replacement := range []string{"cred=", "cred=BAD!"} {
		req := makeSignedRequest(t, signedReqOpts{
			node: "node-b", cred: "cred-read-1",
			nonce: "0000000000000000000000000000005" + string(rune('5'+i)),
			mutateHeader: func(h string) string {
				return strings.Replace(h, "cred=cred-read-1", replacement, 1)
			},
		})
		_, err := env.provider.Authenticate(ctx, req)
		requireAuthCode(t, err, "malformed_auth", 401)
	}
}

func TestRosterProviderAudienceCheckedBeforeNonce(t *testing.T) {
	env := newRosterTestEnv(t, nil)
	env.cfg.NonceCapacity = 1
	env.cfg.NoncePerNodeCapacity = 1
	p, err := NewRosterProvider(env.cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const nonce = "00000000000000000000000000000060"
	wrongAud := makeSignedRequest(t, signedReqOpts{
		node: "node-c", cred: "cred-read-1",
		aud: "agent-other@node-a.example.net", nonce: nonce,
	})
	_, err = p.Authenticate(ctx, wrongAud)
	requireAuthCode(t, err, "bad_audience", 401)
	// The wrong-audience refusal did not consume the nonce.
	valid := makeSignedRequest(t, signedReqOpts{
		node: "node-c", cred: "cred-read-1", nonce: nonce,
	})
	if _, _, err := p.VerifyRequest(ctx, valid, LevelProgress); err != nil {
		t.Fatalf("nonce was consumed by wrong audience: %v", err)
	}
	// With the cache full, a wrong-audience request is still bad_audience.
	wrongAud2 := makeSignedRequest(t, signedReqOpts{
		node: "node-c", cred: "cred-read-1",
		aud:   "agent-other@node-a.example.net",
		nonce: "00000000000000000000000000000061",
	})
	_, err = p.Authenticate(ctx, wrongAud2)
	requireAuthCode(t, err, "bad_audience", 401)
}

func TestRosterProviderRetriesNotYetValidRoster(t *testing.T) {
	base := loadRosterFixture(t, "request/001-valid/roster.json")
	now := rosterTestNow(t)
	futureStart := now.Add(5 * time.Minute)
	future := signedTestRoster(t, base, func(r *roster.Roster) {
		r.IssuedAt = futureStart
		r.NotBefore = futureStart
		r.NotAfter = futureStart.Add(30 * 24 * time.Hour)
	}, "coord-1")

	dir := t.TempDir()
	anchorPath := filepath.Join(dir, "anchor.json")
	rosterPath := filepath.Join(dir, "roster.json")
	if err := os.WriteFile(anchorPath, loadRosterFixture(t, "anchor.json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rosterPath, future, 0o600); err != nil {
		t.Fatal(err)
	}
	clock := now
	cfg := RosterConfig{
		Path: rosterPath, AnchorPath: anchorPath,
		NodeID: "node-a", AgentID: "agent-build",
		Skew: 60 * time.Second, ScopeTable: DefaultScopeTable(),
		RoleBaseline:  map[string]Level{"operator": LevelRuntime},
		StartedAt:     now.Add(-time.Hour),
		Now:           func() time.Time { return clock },
		ForkStateFile: filepath.Join(dir, "fork.json"),
		Logger:        testLogger(),
	}
	p, err := NewRosterProvider(cfg)
	if p == nil || roster.ErrorCode(err) != roster.CodeNotYetValid {
		t.Fatalf("initial premature roster: p=%v err=%v", p, err)
	}
	ctx := context.Background()
	beforeDue := futureStart.Add(-60*time.Second - time.Second)
	clock = beforeDue
	reqEarly := makeSignedRequest(t, signedReqOpts{
		node: "node-c", cred: "cred-read-1", ts: beforeDue,
		nonce: "00000000000000000000000000000062",
	})
	if _, err := p.Authenticate(ctx, reqEarly); err == nil {
		t.Fatal("premature roster accepted before its retry time")
	}
	clock = futureStart.Add(-60 * time.Second)
	reqReady := makeSignedRequest(t, signedReqOpts{
		node: "node-c", cred: "cred-read-1", ts: clock,
		nonce: "00000000000000000000000000000063",
	})
	if _, d, err := p.VerifyRequest(ctx, reqReady, LevelProgress); err != nil || d.Level != LevelProgress {
		t.Fatalf("roster did not recover when clock advanced: level=%v err=%v", d.Level, err)
	}
}

func TestRosterProviderPersistsAcceptedStateAcrossRestart(t *testing.T) {
	base := loadRosterFixture(t, "request/001-valid/roster.json")
	now := rosterTestNow(t)
	coord1Priv, coord1Pub := loadRosterKey(t, "coord-1")
	_, coord2Pub := loadRosterKey(t, "coord-2")
	anchorBytes, err := roster.CanonicalAnchorBytes(&roster.Anchor{
		Version: 1, Threshold: 1,
		SigningKeys: []roster.SigningKey{{KID: roster.KeyID(coord1Pub), Key: roster.PublicKeyText(coord1Pub)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	anchorPath := filepath.Join(dir, "anchor.json")
	rosterPath := filepath.Join(dir, "roster.json")
	statePath := filepath.Join(dir, "fork.json")
	if err := os.WriteFile(anchorPath, anchorBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rosterPath, base, 0o600); err != nil {
		t.Fatal(err)
	}
	clock := now
	cfg := RosterConfig{
		Path: rosterPath, AnchorPath: anchorPath,
		NodeID: "node-a", AgentID: "agent-build",
		Skew: 60 * time.Second, ScopeTable: DefaultScopeTable(),
		RoleBaseline:  map[string]Level{"operator": LevelRuntime},
		StartedAt:     now.Add(-time.Hour),
		Now:           func() time.Time { return clock },
		ForkStateFile: statePath,
		Logger:        testLogger(),
	}
	p1, err := NewRosterProvider(cfg)
	if err != nil {
		t.Fatal(err)
	}
	seq2 := signedTestRoster(t, base, func(r *roster.Roster) {
		r.Seq = 2
		r.IssuedAt = now.Add(-2 * time.Minute)
		kept := make([]roster.Credential, 0, len(r.Credentials))
		for _, c := range r.Credentials {
			if c.ID != "cred-read-1" {
				kept = append(kept, c)
			}
		}
		r.Credentials = kept
		r.RevokedCredentials = append(r.RevokedCredentials, roster.RevokedCredential{ID: "cred-read-1", Seq: 2})
		r.SigningKeys = []roster.SigningKey{
			{KID: roster.KeyID(coord1Pub), Key: roster.PublicKeyText(coord1Pub)},
			{KID: roster.KeyID(coord2Pub), Key: roster.PublicKeyText(coord2Pub)},
		}
	}, "coord-1")
	if err := os.WriteFile(rosterPath, seq2, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p1.Reload(); err != nil {
		t.Fatalf("seq2 reload: %v", err)
	}
	ctx := context.Background()
	if _, _, err := p1.VerifyRequest(ctx, makeSignedRequest(t, signedReqOpts{
		node: "node-c", cred: "cred-read-1",
		nonce: "00000000000000000000000000000064",
	}), LevelProgress); err == nil {
		t.Fatal("cred-read-1 still active after seq2")
	}

	// Roll the roster file back to the anchor-valid old roster and restart.
	if err := os.WriteFile(rosterPath, base, 0o600); err != nil {
		t.Fatal(err)
	}
	p2, err := NewRosterProvider(cfg)
	if err != nil {
		t.Fatalf("restart with persisted state: %v", err)
	}
	_, _, err = p2.VerifyRequest(ctx, makeSignedRequest(t, signedReqOpts{
		node: "node-c", cred: "cred-read-1",
		nonce: "00000000000000000000000000000065",
	}), LevelProgress)
	requireAuthCode(t, err, "revoked_credential", 401)

	// A successor signed only by the rotated key must verify against the
	// restored previous trust base, not the original anchor.
	coord2Priv, _ := loadRosterKey(t, "coord-2")
	seq3Roster, err := roster.ParseRoster(seq2)
	if err != nil {
		t.Fatal(err)
	}
	seq3Roster.Seq = 3
	seq3Roster.IssuedAt = now.Add(-time.Minute)
	seq3Roster.SigningKeys = []roster.SigningKey{{KID: roster.KeyID(coord2Pub), Key: roster.PublicKeyText(coord2Pub)}}
	seq3Roster.Signatures = nil
	roster.CanonicalizeRoster(seq3Roster)
	if err := roster.SignRoster(seq3Roster, coord2Priv); err != nil {
		t.Fatal(err)
	}
	seq3, err := roster.CanonicalRosterBytes(seq3Roster)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rosterPath, seq3, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p2.Reload(); err != nil {
		t.Fatalf("rotated successor reload: %v", err)
	}
	_, d, err := p2.VerifyRequest(ctx, makeSignedRequest(t, signedReqOpts{
		node: "node-b", nonce: "00000000000000000000000000000066",
	}), LevelRuntime)
	if err != nil || d.Level != LevelRuntime {
		t.Fatalf("after rotated successor: level=%v err=%v", d.Level, err)
	}
	_ = coord1Priv
}

func TestRosterProviderFailsClosedWhenStatePersistFails(t *testing.T) {
	base := loadRosterFixture(t, "request/001-valid/roster.json")
	dir := t.TempDir()
	anchorPath := filepath.Join(dir, "anchor.json")
	rosterPath := filepath.Join(dir, "roster.json")
	if err := os.WriteFile(anchorPath, loadRosterFixture(t, "anchor.json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rosterPath, base, 0o600); err != nil {
		t.Fatal(err)
	}
	now := rosterTestNow(t)
	cfg := RosterConfig{
		Path: rosterPath, AnchorPath: anchorPath,
		NodeID: "node-a", AgentID: "agent-build",
		Skew: 60 * time.Second, ScopeTable: DefaultScopeTable(),
		RoleBaseline:  map[string]Level{"operator": LevelRuntime},
		StartedAt:     now.Add(-time.Hour),
		Now:           func() time.Time { return now },
		ForkStateFile: filepath.Join(dir, "missing-dir", "fork.json"),
		Logger:        testLogger(),
	}
	p, err := NewRosterProvider(cfg)
	if p == nil || roster.ErrorCode(err) != roster.CodeIOError {
		t.Fatalf("persistence failure: p=%v err=%v", p, err)
	}
	if _, _, err := p.VerifyRequest(context.Background(), makeSignedRequest(t, signedReqOpts{
		node: "node-b", nonce: "00000000000000000000000000000067",
	}), LevelRuntime); err == nil {
		t.Fatal("provider accepted a roster without persisting state")
	}
}

func TestRosterProviderAcceptedPersistFailureFailsClosedAndRetriesUnchanged(t *testing.T) {
	ctx := context.Background()
	env := newRosterTestEnv(t, nil)
	now := rosterTestNow(t)

	if _, _, err := env.provider.VerifyRequest(ctx, makeSignedRequest(t, signedReqOpts{
		node: "node-c", cred: "cred-read-1", nonce: "00000000000000000000000000000068",
	}), LevelProgress); err != nil {
		t.Fatalf("initial request: %v", err)
	}

	// Successor revokes cred-read-1 while the initial accepted state exists.
	successor := signedTestRoster(t, loadRosterFixture(t, "request/001-valid/roster.json"), func(r *roster.Roster) {
		r.Seq = 2
		r.IssuedAt = now.Add(-2 * time.Minute)
		kept := make([]roster.Credential, 0, len(r.Credentials))
		for _, c := range r.Credentials {
			if c.ID != "cred-read-1" {
				kept = append(kept, c)
			}
		}
		r.Credentials = kept
		r.RevokedCredentials = append(r.RevokedCredentials, roster.RevokedCredential{ID: "cred-read-1", Seq: 2})
	}, "coord-1")

	statePath := acceptedStatePath(env.forkPath)
	if err := os.Remove(statePath); err != nil {
		t.Fatalf("remove accepted state: %v", err)
	}
	if err := os.Mkdir(statePath, 0o700); err != nil {
		t.Fatalf("replace accepted state with directory: %v", err)
	}
	if err := os.WriteFile(env.rosterPath, successor, 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(env.rosterPath, future, future)

	_, _, err := env.provider.VerifyRequest(ctx, makeSignedRequest(t, signedReqOpts{
		node: "node-c", cred: "cred-read-1", nonce: "00000000000000000000000000000069",
	}), LevelProgress)
	requireAuthCode(t, err, roster.CodeIOError, 401)

	// Recovery retries the same candidate even though its metadata is unchanged.
	if err := os.RemoveAll(statePath); err != nil {
		t.Fatalf("restore accepted state path: %v", err)
	}
	_, _, err = env.provider.VerifyRequest(ctx, makeSignedRequest(t, signedReqOpts{
		node: "node-c", cred: "cred-read-1", nonce: "00000000000000000000000000000070",
	}), LevelProgress)
	requireAuthCode(t, err, "revoked_credential", 401)
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("accepted state was not persisted after recovery: %v", err)
	}
}
