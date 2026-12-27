package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTokenFile(t *testing.T, path string, entries []Entry) {
	t.Helper()
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func bearerRequest(token string, audience string) *Request {
	return &Request{
		Method:   "POST",
		Path:     "/mcp",
		Headers:  map[string][]string{"Authorization": {"Bearer " + token}},
		Audience: audience,
	}
}

func TestStaticTokensAcceptWrongExpiredRevoked(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tokens.json")
	now := time.Now().UTC().Truncate(time.Second)
	token := "ast_test_token_123"
	entries := []Entry{
		NewEntry("alice", LevelProgress, token, []string{"agent-1"}, nil, now.Add(-time.Hour), now.Add(time.Hour)),
		NewEntry("expired", LevelProgress, "ast_expired", []string{"agent-1"}, nil, now.Add(-2*time.Hour), now.Add(-time.Minute)),
		NewEntry("future", LevelProgress, "ast_future", []string{"agent-1"}, nil, now.Add(time.Hour), now.Add(2*time.Hour)),
	}
	writeTokenFile(t, path, entries)

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	p, err := NewStaticTokens(path, logger)
	if err != nil {
		t.Fatalf("NewStaticTokens: %v", err)
	}

	// Accept valid token.
	principal, err := p.Authenticate(context.Background(), bearerRequest(token, "agent-1"))
	if err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	if principal.ID != "alice" || principal.Holder {
		t.Errorf("principal = %+v", principal)
	}
	d, err := p.Authorize(context.Background(), principal, "agent-1")
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if d.Level != LevelProgress {
		t.Errorf("decision level = %v, want progress", d.Level)
	}
	if d.Until.IsZero() || d.Until.After(principal.NotAfter) {
		t.Errorf("decision Until = %v, principal NotAfter = %v", d.Until, principal.NotAfter)
	}
	// Wrong agent is denied.
	d, err = p.Authorize(context.Background(), principal, "agent-2")
	if err != nil {
		t.Fatalf("Authorize wrong agent: %v", err)
	}
	if d.Level != LevelNone {
		t.Errorf("wrong agent level = %v, want none", d.Level)
	}

	// Wrong token rejected, error must not leak the token.
	badToken := "ast_wrong_secret_value"
	_, err = p.Authenticate(context.Background(), bearerRequest(badToken, "agent-1"))
	if !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("wrong token err = %v, want ErrUnauthenticated", err)
	}
	if strings.Contains(err.Error(), badToken) {
		t.Errorf("error leaks token")
	}
	// Missing or malformed Authorization header rejected.
	for _, h := range []map[string][]string{
		nil,
		{"Authorization": {token}},
		{"Authorization": {"Basic abc"}},
		{"Authorization": {"Bearer "}},
	} {
		_, err := p.Authenticate(context.Background(), &Request{Headers: h, Audience: "agent-1"})
		if !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("headers %v: err = %v, want ErrUnauthenticated", h, err)
		}
	}

	// Expired and not-yet-valid tokens refused.
	for _, tok := range []string{"ast_expired", "ast_future"} {
		if _, err := p.Authenticate(context.Background(), bearerRequest(tok, "agent-1")); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("token %q err = %v, want ErrUnauthenticated", tok, err)
		}
	}

	// Delete alice's entry: revokes on the next request via content/mtime reload.
	writeTokenFile(t, path, entries[1:])
	if _, err := p.Authenticate(context.Background(), bearerRequest(token, "agent-1")); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("deleted entry still accepted: %v", err)
	}
	// Old principal is also refused by Authorize after deletion.
	principal.NotAfter = time.Time{}
	d, err = p.Authorize(context.Background(), principal, "agent-1")
	if err != nil {
		t.Fatalf("Authorize after delete: %v", err)
	}
	if d.Level != LevelNone {
		t.Errorf("revoked principal level = %v, want none", d.Level)
	}

	// Source unavailable fails closed, and recovers when valid again.
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Authenticate(context.Background(), bearerRequest("ast_expired", "agent-1")); err == nil {
		t.Errorf("malformed token file should fail")
	}
	if err := p.Reload(); err == nil {
		t.Errorf("Reload on malformed file should fail")
	}
	writeTokenFile(t, path, entries)
	if _, err := p.Authenticate(context.Background(), bearerRequest(token, "agent-1")); err != nil {
		t.Errorf("provider did not recover after file fixed: %v", err)
	}
	if strings.Contains(logBuf.String(), token) {
		t.Errorf("logs contain raw token")
	}
}

func TestStaticTokensLevel4HolderCap(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tokens.json")
	now := time.Now().UTC().Truncate(time.Second)
	token := "ast_holder_token"
	entries := []Entry{
		NewEntry("holder", LevelHolder, token, []string{"agent-1"}, []string{"agent-1"}, now.Add(-time.Hour), now.Add(time.Hour)),
	}
	writeTokenFile(t, path, entries)

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	p, err := NewStaticTokens(path, logger)
	if err != nil {
		t.Fatal(err)
	}
	principal, err := p.Authenticate(context.Background(), bearerRequest(token, "agent-1"))
	if err != nil {
		t.Fatal(err)
	}
	if !principal.Holder {
		t.Fatalf("named holder should get Principal.Holder=true: %+v", principal)
	}
	d, err := p.Authorize(context.Background(), principal, "agent-1")
	if err != nil {
		t.Fatal(err)
	}
	if d.Level != LevelHolder {
		t.Errorf("holder decision level = %v, want holder", d.Level)
	}

	// Same entry but Principal.Holder false: level 4 must be capped at 3 with warning.
	nonHolder := principal
	nonHolder.Holder = false
	d, err = p.Authorize(context.Background(), nonHolder, "agent-1")
	if err != nil {
		t.Fatal(err)
	}
	if d.Level != LevelRuntime {
		t.Errorf("level 4 without holder flag = %v, want runtime (3)", d.Level)
	}
	if !strings.Contains(strings.ToLower(logBuf.String()), "capped") {
		t.Errorf("expected cap warning in logs, got %q", logBuf.String())
	}
	if strings.Contains(logBuf.String(), token) {
		t.Errorf("logs contain raw token")
	}

	// Principal.Holder true but holder_for does not name this agent: capped at 3.
	entries = append(entries, NewEntry("holder-all", LevelHolder, "ast_holder_all", []string{"*"}, []string{"agent-1"}, now.Add(-time.Hour), now.Add(time.Hour)))
	writeTokenFile(t, path, entries)
	p2, err := NewStaticTokens(path, logger)
	if err != nil {
		t.Fatal(err)
	}
	holderAll, err := p2.Authenticate(context.Background(), bearerRequest("ast_holder_all", "agent-1"))
	if err != nil {
		t.Fatal(err)
	}
	if !holderAll.Holder {
		t.Fatalf("holder-all should be holder for agent-1: %+v", holderAll)
	}
	d, err = p2.Authorize(context.Background(), holderAll, "agent-2")
	if err != nil {
		t.Fatal(err)
	}
	if d.Level != LevelRuntime {
		t.Errorf("holder for wrong agent = %v, want runtime (3)", d.Level)
	}
}

func TestStaticTokensExactTokenMatchBehavior(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tokens.json")
	now := time.Now().UTC().Truncate(time.Second)
	tokenA := "ast_token_alpha_0123456789"
	tokenB := "ast_token_beta_0123456789"
	writeTokenFile(t, path, []Entry{
		NewEntry("a", LevelProgress, tokenA, []string{"agent-1"}, nil, now.Add(-time.Hour), now.Add(time.Hour)),
		NewEntry("b", LevelPresence, tokenB, []string{"agent-1"}, nil, now.Add(-time.Hour), now.Add(time.Hour)),
	})
	p, err := NewStaticTokens(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	pa, err := p.Authenticate(context.Background(), bearerRequest(tokenA, "agent-1"))
	if err != nil || pa.ID != "a" {
		t.Fatalf("token A auth = %+v, %v", pa, err)
	}
	pb, err := p.Authenticate(context.Background(), bearerRequest(tokenB, "agent-1"))
	if err != nil || pb.ID != "b" {
		t.Fatalf("token B auth = %+v, %v", pb, err)
	}
	for _, wrong := range []string{tokenA + "x", tokenA[:len(tokenA)-1], "x" + tokenA, tokenA + " "} {
		if _, err := p.Authenticate(context.Background(), &Request{Headers: map[string][]string{"Authorization": {"Bearer " + wrong}}, Audience: "agent-1"}); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("near-miss token %q accepted or wrong error: %v", wrong, err)
		}
	}
}

func TestStaticTokensRotationBindsPrincipalToEntry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tokens.json")
	now := time.Now().UTC().Truncate(time.Second)
	oldToken := "ast_old_rotation_token"
	newToken := "ast_new_rotation_token"
	oldEntry := NewEntry("alice", LevelPresence, oldToken, []string{"agent-1"}, nil, now.Add(-time.Hour), now.Add(time.Hour))
	writeTokenFile(t, path, []Entry{oldEntry})
	p, err := NewStaticTokens(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	oldPrincipal, err := p.Authenticate(context.Background(), bearerRequest(oldToken, "agent-1"))
	if err != nil {
		t.Fatal(err)
	}
	d, err := p.Authorize(context.Background(), oldPrincipal, "agent-1")
	if err != nil || d.Level != LevelPresence {
		t.Fatalf("old entry authorize = %v, %v", d.Level, err)
	}

	// Replace the entry under the same name with a different token and a
	// higher level between Authenticate and Authorize. The old principal must
	// not inherit the replacement entry's level.
	newEntry := NewEntry("alice", LevelProgress, newToken, []string{"agent-1"}, nil, now.Add(-time.Hour), now.Add(time.Hour))
	writeTokenFile(t, path, []Entry{newEntry})
	d, err = p.Authorize(context.Background(), oldPrincipal, "agent-1")
	if err != nil {
		t.Fatalf("Authorize after token replacement: %v", err)
	}
	if d.Level != LevelNone {
		t.Fatalf("old credential got replacement level %v, want none", d.Level)
	}
	if _, err := p.Authenticate(context.Background(), bearerRequest(oldToken, "agent-1")); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("old token still accepted after replacement: %v", err)
	}
	newPrincipal, err := p.Authenticate(context.Background(), bearerRequest(newToken, "agent-1"))
	if err != nil {
		t.Fatal(err)
	}
	if d, err := p.Authorize(context.Background(), newPrincipal, "agent-1"); err != nil || d.Level != LevelProgress {
		t.Fatalf("new credential authorize = %v, %v, want progress", d.Level, err)
	}

	// Replacing the entry with the same token hash but a higher level also
	// invalidates the old authentication binding.
	beforeHashChange, err := p.Authenticate(context.Background(), bearerRequest(newToken, "agent-1"))
	if err != nil {
		t.Fatal(err)
	}
	upgraded := newEntry
	upgraded.Level = LevelRuntime
	writeTokenFile(t, path, []Entry{upgraded})
	if d, err := p.Authorize(context.Background(), beforeHashChange, "agent-1"); err != nil || d.Level != LevelNone {
		t.Fatalf("old binding after level change = %v, %v, want none", d.Level, err)
	}
	fresh, err := p.Authenticate(context.Background(), bearerRequest(newToken, "agent-1"))
	if err != nil {
		t.Fatal(err)
	}
	if d, err := p.Authorize(context.Background(), fresh, "agent-1"); err != nil || d.Level != LevelRuntime {
		t.Fatalf("fresh credential after upgrade = %v, %v, want runtime", d.Level, err)
	}
}

func TestBearerTokenStrictSyntax(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tokens.json")
	now := time.Now().UTC().Truncate(time.Second)
	token := "ast_header_token"
	writeTokenFile(t, path, []Entry{
		NewEntry("h", LevelProgress, token, []string{"agent-1"}, nil, now.Add(-time.Hour), now.Add(time.Hour)),
	})
	p, err := NewStaticTokens(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"Bearer " + token, "bearer " + token, "BEARER " + token} {
		if _, err := p.Authenticate(context.Background(), &Request{Headers: map[string][]string{"Authorization": {value}}, Audience: "agent-1"}); err != nil {
			t.Errorf("valid header %q rejected: %v", value, err)
		}
	}
	badHeaders := []map[string][]string{
		nil,
		{},
		{"Authorization": nil},
		{"Authorization": {}},
		{"Authorization": {"Bearer " + token, "Bearer " + token}},
		{"Authorization": {"Bearer " + token}, "authorization": {"Bearer " + token}},
		{"Authorization": {"Bearer " + token + ", Bearer " + token}},
		{"Authorization": {"Bearer " + token + ",extra"}},
		{"Authorization": {"Bearer  " + token}},
		{"Authorization": {"Bearer	" + token}},
		{"Authorization": {" Bearer " + token}},
		{"Authorization": {"Bearer " + token + " "}},
		{"Authorization": {"Bearer " + token + "	"}},
		{"Authorization": {"Bearer"}},
		{"Authorization": {"Bearer "}},
		{"Authorization": {"Basic " + token}},
		{"Authorization": {"Bearer " + token + "\r\n"}},
	}
	for _, h := range badHeaders {
		if _, err := p.Authenticate(context.Background(), &Request{Headers: h, Audience: "agent-1"}); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("ambiguous/malformed headers %#v: err = %v, want ErrUnauthenticated", h, err)
		}
	}
}

func TestBearerTokenCharacterSetAndPadding(t *testing.T) {
	valid := []string{"A", "abc", "AZaz09-._~+/", "abc=", "abc==", "A===="}
	for _, tok := range valid {
		req := &Request{Headers: map[string][]string{"Authorization": {"Bearer " + tok}}}
		got, err := bearerToken(req)
		if err != nil || got != tok {
			t.Errorf("bearerToken(%q) = %q, %v; want accepted", tok, got, err)
		}
	}
	invalid := []string{
		"abc!",
		"abc#",
		"abc@",
		"abc:",
		"abc;",
		"abc*",
		"abc?",
		"abc\\",
		"abc\"",
		"abc'",
		"abc(",
		"abc)",
		"abc<",
		"abc>",
		"abc[",
		"abc]",
		"abc{",
		"abc}",
		"abc|",
		"abc^",
		"abc`",
		"abc%",
		"abc&",
		"abc$",
		"abc,",
		"ab=c",
		"abc=def",
		"ab==cd",
		"a=b",
		"=abc",
		"==",
		"abc\xc3\xa9",
		"abc\xff",
		"abc\x80",
		"abc\x00",
		"abc\x7f",
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "tokens.json")
	entries := make([]Entry, 0, len(invalid))
	for i, tok := range invalid {
		req := &Request{Headers: map[string][]string{"Authorization": {"Bearer " + tok}}}
		if _, err := bearerToken(req); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("bearerToken(%q) error = %v, want ErrUnauthenticated", tok, err)
		}
		entries = append(entries, NewEntry(fmt.Sprintf("invalid-%d", i), LevelProgress, tok, []string{"agent-1"}, nil, time.Time{}, time.Time{}))
	}
	writeTokenFile(t, path, entries)
	p, err := NewStaticTokens(path, nil)
	if err != nil {
		t.Fatalf("NewStaticTokens: %v", err)
	}
	for _, tok := range invalid {
		if _, err := p.Authenticate(context.Background(), bearerRequest(tok, "agent-1")); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("Authenticate accepted invalid bearer token %q: err = %v", tok, err)
		}
	}
}

func TestEntryPreservesFractionalTimestamps(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tokens.json")
	token := "ast_fractional_token"
	notBefore := time.Date(2026, 12, 27, 10, 0, 0, 500_000_000, time.UTC)
	notAfter := notBefore.Add(time.Millisecond)
	entry := NewEntry("short", LevelProgress, token, []string{"agent-1"}, nil, notBefore, notAfter)
	if !entry.NotBefore.Equal(notBefore) || !entry.NotAfter.Equal(notAfter) {
		t.Fatalf("NewEntry truncated timestamps: %+v", entry)
	}
	writeTokenFile(t, path, []Entry{entry})
	p, err := NewStaticTokens(path, nil)
	if err != nil {
		t.Fatalf("short validity token file rejected: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var parsed []Entry
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("unmarshal token file: %v", err)
	}
	if len(parsed) != 1 || !parsed[0].NotBefore.Equal(notBefore) || !parsed[0].NotAfter.Equal(notAfter) {
		t.Fatalf("timestamp precision lost: %+v", parsed)
	}
	p.now = func() time.Time { return notBefore }
	principal, err := p.Authenticate(context.Background(), bearerRequest(token, "agent-1"))
	if err != nil {
		t.Fatalf("short validity token rejected during its interval: %v", err)
	}
	if !principal.NotAfter.Equal(notAfter) {
		t.Errorf("principal NotAfter = %v, want %v", principal.NotAfter, notAfter)
	}
}

func TestHolderForAgentExactMatch(t *testing.T) {
	if !holderForAgent([]string{"agent-1"}, "agent-1") {
		t.Error("exact agent ID should match")
	}
	if holderForAgent([]string{"agent-1"}, "agent-1@host") {
		t.Error("holderForAgent must not strip an @ suffix")
	}
	if holderForAgent([]string{"agent-1"}, "agent-10") {
		t.Error("prefix agent ID must not match")
	}
	if id, ok := parseAudience("agent-1@host"); !ok || id != "agent-1" {
		t.Errorf("parseAudience(agent-1@host) = %q, %v", id, ok)
	}
	if _, ok := parseAudience("agent-1@a@b"); ok {
		t.Error("parseAudience accepted multiple @ separators")
	}
	if _, ok := parseAudience("@host"); ok {
		t.Error("parseAudience accepted empty agent ID")
	}
}

func TestStaticHolderAudienceSeparationAndExactAuthorizeMatch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tokens.json")
	now := time.Now().UTC().Truncate(time.Second)
	token := "ast_holder_audience"
	writeTokenFile(t, path, []Entry{
		NewEntry("holder", LevelHolder, token, []string{"*"}, []string{"agent-1"}, now.Add(-time.Hour), now.Add(time.Hour)),
	})
	p, err := NewStaticTokens(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	withHost, err := p.Authenticate(context.Background(), bearerRequest(token, "agent-1@node-a"))
	if err != nil {
		t.Fatal(err)
	}
	if !withHost.Holder {
		t.Errorf("parsed audience agent-1@node-a should match holder_for agent-1: %+v", withHost)
	}
	// Authorize matches the agent ID exactly: agent-1@node-a is not holder_for agent-1.
	d, err := p.Authorize(context.Background(), withHost, "agent-1@node-a")
	if err != nil {
		t.Fatal(err)
	}
	if d.Level != LevelRuntime {
		t.Errorf("exact holder mismatch level = %v, want runtime", d.Level)
	}
}

func TestStaticTokensAcceptsObjectEntriesAndStringLevels(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tokens.json")
	token := "ast_object_form"
	now := time.Now().UTC().Truncate(time.Second)
	raw := map[string]any{
		"entries": []map[string]any{{
			"name":            "obj",
			"sha256_of_token": HashToken(token),
			"level":           "progress",
			"agents":          []string{"agent-1"},
			"holder_for":      []string{},
			"not_before":      now.Add(-time.Hour).Format(time.RFC3339),
			"not_after":       now.Add(time.Hour).Format(time.RFC3339),
		}},
	}
	data, _ := json.Marshal(raw)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := NewStaticTokens(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	p_, err := p.Authenticate(context.Background(), bearerRequest(token, "agent-1"))
	if err != nil {
		t.Fatal(err)
	}
	d, err := p.Authorize(context.Background(), p_, "agent-1")
	if err != nil {
		t.Fatal(err)
	}
	if d.Level != LevelProgress {
		t.Errorf("level = %v, want progress", d.Level)
	}
}
