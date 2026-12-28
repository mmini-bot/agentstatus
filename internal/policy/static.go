package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Entry is one static-token entry in the token file. Only the SHA-256 hash of
// the token is stored. Agents empty means all agents; HolderFor is always an
// explicit list of agent IDs.
type Entry struct {
	Name          string    `json:"name"`
	SHA256OfToken string    `json:"sha256_of_token"`
	Level         Level     `json:"level"`
	Agents        []string  `json:"agents"`
	HolderFor     []string  `json:"holder_for"`
	NotBefore     time.Time `json:"not_before"`
	NotAfter      time.Time `json:"not_after"`
}

type entryWire struct {
	Name          string   `json:"name"`
	SHA256OfToken string   `json:"sha256_of_token"`
	Level         Level    `json:"level"`
	Agents        []string `json:"agents"`
	HolderFor     []string `json:"holder_for"`
	NotBefore     string   `json:"not_before,omitempty"`
	NotAfter      string   `json:"not_after,omitempty"`
}

// MarshalJSON encodes the entry with RFC3339 timestamps and numeric level.
func (e Entry) MarshalJSON() ([]byte, error) {
	w := entryWire{
		Name:          e.Name,
		SHA256OfToken: e.SHA256OfToken,
		Level:         e.Level,
		Agents:        e.Agents,
		HolderFor:     e.HolderFor,
	}
	if w.Agents == nil {
		w.Agents = []string{}
	}
	if w.HolderFor == nil {
		w.HolderFor = []string{}
	}
	if !e.NotBefore.IsZero() {
		w.NotBefore = e.NotBefore.UTC().Format(time.RFC3339Nano)
	}
	if !e.NotAfter.IsZero() {
		w.NotAfter = e.NotAfter.UTC().Format(time.RFC3339Nano)
	}
	return json.Marshal(w)
}

// UnmarshalJSON accepts numeric or named levels, RFC3339 timestamps, and
// empty or null timestamps.
func (e *Entry) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("token entry is not a JSON object: %w", err)
	}
	if raw == nil {
		return errors.New("token entry is null")
	}
	var out Entry
	var err error
	if out.Name, err = rawString(raw["name"]); err != nil {
		return fmt.Errorf("token entry name: %w", err)
	}
	if out.SHA256OfToken, err = rawString(raw["sha256_of_token"]); err != nil {
		return fmt.Errorf("token entry sha256_of_token: %w", err)
	}
	lv, ok := raw["level"]
	if !ok || len(bytes.TrimSpace(lv)) == 0 {
		return errors.New("token entry level is required")
	}
	trimmed := bytes.TrimSpace(lv)
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return fmt.Errorf("token entry level: %w", err)
		}
		out.Level, err = ParseLevel(s)
		if err != nil {
			return err
		}
	} else {
		var n int
		if err := json.Unmarshal(trimmed, &n); err != nil {
			return fmt.Errorf("token entry level: %w", err)
		}
		out.Level = Level(n)
		if !out.Level.Valid() {
			return fmt.Errorf("token entry level %d out of range 0..4", n)
		}
	}
	if out.Agents, err = rawStringSlice(raw["agents"]); err != nil {
		return fmt.Errorf("token entry agents: %w", err)
	}
	if out.HolderFor, err = rawStringSlice(raw["holder_for"]); err != nil {
		return fmt.Errorf("token entry holder_for: %w", err)
	}
	if out.NotBefore, err = rawTime(raw["not_before"]); err != nil {
		return fmt.Errorf("token entry not_before: %w", err)
	}
	if out.NotAfter, err = rawTime(raw["not_after"]); err != nil {
		return fmt.Errorf("token entry not_after: %w", err)
	}
	*e = out
	return nil
}

func rawString(raw json.RawMessage) (string, error) {
	if len(bytes.TrimSpace(raw)) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return "", nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", fmt.Errorf("expected string")
	}
	return s, nil
}

func rawStringSlice(raw json.RawMessage) ([]string, error) {
	if len(bytes.TrimSpace(raw)) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, nil
	}
	var out []string
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("expected array of strings")
	}
	for _, s := range out {
		if strings.TrimSpace(s) == "" {
			return nil, fmt.Errorf("empty value")
		}
	}
	return out, nil
}

func rawTime(raw json.RawMessage) (time.Time, error) {
	s, err := rawString(raw)
	if err != nil {
		return time.Time{}, err
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("expected RFC3339 timestamp")
	}
	return t.UTC(), nil
}

type parsedEntry struct {
	entry     Entry
	hash      [32]byte
	notBefore time.Time
	notAfter  time.Time
}

// StaticTokens is the static-token PolicyProvider. It reloads the token file
// on SIGHUP through Reload or whenever its contents change on disk.
type StaticTokens struct {
	path   string
	logger *slog.Logger

	mu         sync.Mutex
	entries    []parsedEntry
	loaded     bool
	lastBytes  []byte
	generation uint64
	now        func() time.Time

	changeGen  uint64
	changeWait chan struct{}
}

// NewStaticTokens creates a static-token provider and attempts an initial
// load. The returned provider is never nil; if the initial load fails the
// provider stays fail-closed and retries on later calls.
func NewStaticTokens(path string, logger *slog.Logger) (*StaticTokens, error) {
	if logger == nil {
		logger = slog.Default()
	}
	p := &StaticTokens{
		path:       path,
		logger:     logger,
		now:        time.Now,
		changeWait: make(chan struct{}),
	}
	err := p.Reload()
	return p, err
}

// Path returns the token file path.
func (p *StaticTokens) Path() string { return p.path }

// Reload forces the token file to be read and parsed. On any error the
// provider drops all entries so every caller fails closed.
func (p *StaticTokens) Reload() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	err := p.reloadLocked()
	// An explicit reload is a policy event even if the file bytes are
	// unchanged, for example on SIGHUP.
	p.notifyChangeLocked()
	return err
}

func (p *StaticTokens) notifyChangeLocked() {
	p.changeGen++
	if p.changeWait != nil {
		close(p.changeWait)
	}
	p.changeWait = make(chan struct{})
}

// Changes implements PolicyChanges. The generation increases on every token
// file reload or content change that can affect a decision.
func (p *StaticTokens) Changes() (uint64, <-chan struct{}) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.changeWait == nil {
		p.changeWait = make(chan struct{})
	}
	return p.changeGen, p.changeWait
}

func (p *StaticTokens) reloadLocked() error {
	data, err := os.ReadFile(p.path)
	if err != nil {
		changed := p.loaded || len(p.entries) > 0 || p.lastBytes != nil
		p.entries = nil
		p.loaded = false
		p.lastBytes = nil
		if changed {
			p.notifyChangeLocked()
		}
		return fmt.Errorf("reading token file: %w", err)
	}
	entries, err := parseTokenFile(data)
	if err != nil {
		changed := p.loaded || len(p.entries) > 0 || p.lastBytes != nil
		p.entries = nil
		p.loaded = false
		p.lastBytes = nil
		if changed {
			p.notifyChangeLocked()
		}
		return err
	}
	p.entries = entries
	p.loaded = true
	p.lastBytes = append(p.lastBytes[:0], data...)
	p.generation++
	return nil
}

// ensureFresh reloads the file if it changed on disk. The file is small, so
// content comparison is used in addition to mtime to avoid missing rapid edits.
func (p *StaticTokens) ensureFresh() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	data, err := os.ReadFile(p.path)
	if err != nil {
		changed := p.loaded || len(p.entries) > 0 || p.lastBytes != nil
		p.entries = nil
		p.loaded = false
		p.lastBytes = nil
		if changed {
			p.notifyChangeLocked()
		}
		return fmt.Errorf("reading token file: %w", err)
	}
	if p.loaded && bytes.Equal(data, p.lastBytes) {
		return nil
	}
	entries, err := parseTokenFile(data)
	if err != nil {
		p.entries = nil
		p.loaded = false
		p.lastBytes = nil
		p.notifyChangeLocked()
		return err
	}
	p.entries = entries
	p.loaded = true
	p.lastBytes = append(p.lastBytes[:0], data...)
	p.generation++
	p.notifyChangeLocked()
	return nil
}

func parseTokenFile(data []byte) ([]parsedEntry, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("token file is empty")
	}
	var entries []Entry
	switch trimmed[0] {
	case '[':
		if err := json.Unmarshal(trimmed, &entries); err != nil {
			return nil, fmt.Errorf("parsing token file: %w", err)
		}
	case '{':
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return nil, fmt.Errorf("parsing token file: %w", err)
		}
		if raw, ok := obj["entries"]; ok {
			if err := json.Unmarshal(raw, &entries); err != nil {
				return nil, fmt.Errorf("parsing token file entries: %w", err)
			}
		} else {
			var e Entry
			if err := json.Unmarshal(trimmed, &e); err != nil {
				return nil, fmt.Errorf("parsing token file: %w", err)
			}
			entries = []Entry{e}
		}
	default:
		return nil, errors.New("token file must be a JSON array, object with entries, or a single entry object")
	}
	seenNames := make(map[string]struct{}, len(entries))
	seenHashes := make(map[[32]byte]struct{}, len(entries))
	out := make([]parsedEntry, 0, len(entries))
	for i, e := range entries {
		e.Name = strings.TrimSpace(e.Name)
		e.SHA256OfToken = strings.ToLower(strings.TrimSpace(e.SHA256OfToken))
		if e.Name == "" {
			return nil, fmt.Errorf("token entry %d: empty name", i)
		}
		if !e.Level.Valid() {
			return nil, fmt.Errorf("token entry %d: invalid level", i)
		}
		hashBytes, err := hex.DecodeString(e.SHA256OfToken)
		if err != nil || len(hashBytes) != sha256.Size {
			return nil, fmt.Errorf("token entry %q: invalid sha256_of_token", e.Name)
		}
		var h [32]byte
		copy(h[:], hashBytes)
		if _, dup := seenNames[e.Name]; dup {
			return nil, fmt.Errorf("duplicate token entry name %q", e.Name)
		}
		if _, dup := seenHashes[h]; dup {
			return nil, fmt.Errorf("duplicate token hash in token file")
		}
		seenNames[e.Name] = struct{}{}
		seenHashes[h] = struct{}{}
		if !e.NotBefore.IsZero() && !e.NotAfter.IsZero() && !e.NotBefore.Before(e.NotAfter) {
			return nil, fmt.Errorf("token entry %q: not_before must be before not_after", e.Name)
		}
		out = append(out, parsedEntry{
			entry:     e,
			hash:      h,
			notBefore: e.NotBefore,
			notAfter:  e.NotAfter,
		})
	}
	return out, nil
}

func authorizationHeader(h httpHeader) (string, bool) {
	if h == nil {
		return "", false
	}
	var value string
	found := false
	for k, vs := range h {
		if strings.EqualFold(k, "Authorization") {
			if found || len(vs) != 1 {
				return "", false
			}
			found = true
			value = vs[0]
		}
	}
	if !found {
		return "", false
	}
	return value, true
}

// httpHeader is the subset of http.Header we need; using the concrete map
// type keeps the helper testable without importing net/http here.
type httpHeader map[string][]string

func bearerToken(r *Request) (string, error) {
	if r == nil {
		return "", ErrUnauthenticated
	}
	v, ok := authorizationHeader(httpHeader(r.Headers))
	if !ok {
		return "", ErrUnauthenticated
	}
	if strings.ContainsRune(v, ',') {
		return "", ErrUnauthenticated
	}
	const scheme = "Bearer"
	if len(v) <= len(scheme) || !strings.EqualFold(v[:len(scheme)], scheme) || v[len(scheme)] != ' ' {
		return "", ErrUnauthenticated
	}
	token := v[len(scheme)+1:]
	if !validBearerToken(token) {
		return "", ErrUnauthenticated
	}
	return token, nil
}

// validBearerToken checks RFC 6750 b64token syntax: one or more base
// characters, optionally followed only by trailing "=" padding.
func validBearerToken(token string) bool {
	if token == "" {
		return false
	}
	baseChars := 0
	padding := false
	for i := 0; i < len(token); i++ {
		c := token[i]
		if c == '=' {
			padding = true
			continue
		}
		if padding {
			return false
		}
		if !isB64TokenChar(c) {
			return false
		}
		baseChars++
	}
	return baseChars > 0
}

func isB64TokenChar(c byte) bool {
	switch {
	case c >= 'A' && c <= 'Z':
		return true
	case c >= 'a' && c <= 'z':
		return true
	case c >= '0' && c <= '9':
		return true
	case c == '-' || c == '.' || c == '_' || c == '~' || c == '+' || c == '/':
		return true
	default:
		return false
	}
}

// Authenticate verifies the bearer token against the configured entries.
func (p *StaticTokens) Authenticate(ctx context.Context, r *Request) (Principal, error) {
	token, err := bearerToken(r)
	if err != nil {
		return Principal{}, err
	}
	if err := p.ensureFresh(); err != nil {
		return Principal{}, err
	}
	digest := sha256.Sum256([]byte(token))
	now := p.now()

	p.mu.Lock()
	var match *parsedEntry
	for i := range p.entries {
		e := &p.entries[i]
		if subtle.ConstantTimeCompare(digest[:], e.hash[:]) == 1 && match == nil {
			match = e
		}
	}
	if match == nil {
		p.mu.Unlock()
		return Principal{}, ErrUnauthenticated
	}
	e := *match
	generation := p.generation
	p.mu.Unlock()

	if !e.notBefore.IsZero() && now.Before(e.notBefore) {
		return Principal{}, ErrUnauthenticated
	}
	if !e.notAfter.IsZero() && !now.Before(e.notAfter) {
		return Principal{}, ErrUnauthenticated
	}
	holder := false
	if r.Audience != "" {
		if agentID, ok := parseAudience(r.Audience); ok {
			holder = holderForAgent(e.entry.HolderFor, agentID)
		}
	}
	return Principal{
		ID:              e.entry.Name,
		Holder:          holder,
		NotAfter:        e.notAfter,
		boundHash:       e.hash,
		boundGeneration: generation,
		bound:           true,
	}, nil
}

// Authorize maps a principal to a level for agentID based on the current file.
func (p *StaticTokens) Authorize(ctx context.Context, principal Principal, agentID string) (Decision, error) {
	if err := p.ensureFresh(); err != nil {
		return Decision{Level: LevelNone, Reason: "token source unavailable"}, err
	}
	if !principal.bound {
		return Decision{Level: LevelNone, Reason: "principal lacks authentication binding"}, nil
	}
	now := p.now()
	p.mu.Lock()
	if p.generation != principal.boundGeneration {
		p.mu.Unlock()
		return Decision{Level: LevelNone, Reason: "token file changed after authentication"}, nil
	}
	var match parsedEntry
	found := false
	for i := range p.entries {
		e := &p.entries[i]
		if e.entry.Name == principal.ID &&
			subtle.ConstantTimeCompare(e.hash[:], principal.boundHash[:]) == 1 {
			match = *e
			found = true
			break
		}
	}
	p.mu.Unlock()
	if !found {
		return Decision{Level: LevelNone, Reason: "token entry revoked or unknown"}, nil
	}
	if !principal.NotAfter.IsZero() && !now.Before(principal.NotAfter) {
		return Decision{Level: LevelNone, Reason: "credential expired"}, nil
	}
	_, d := p.evaluateStaticEntry(match, principal.ID, principal.Holder, agentID, now)
	return d, nil
}

func staticDeadline(entry parsedEntry) time.Time {
	return entry.notAfter
}

// evaluateStaticEntry is shared by Authorize and Reauthorize so the request
// path and re-authorization cannot drift apart. It applies not_before,
// not_after, agents, holder_for and the design 5.2 invariants.
func (p *StaticTokens) evaluateStaticEntry(entry parsedEntry, principalID string, holder bool, agentID string, now time.Time) (Principal, Decision) {
	principal := Principal{
		ID:       entry.entry.Name,
		Holder:   holder,
		NotAfter: entry.notAfter,
	}
	levelNone := func(reason string) (Principal, Decision) {
		return principal, Decision{Level: LevelNone, Reason: reason}
	}
	if !entry.notBefore.IsZero() && now.Before(entry.notBefore) {
		return levelNone("credential not yet valid")
	}
	if !entry.notAfter.IsZero() && !now.Before(entry.notAfter) {
		return levelNone("credential expired")
	}
	if len(entry.entry.Agents) > 0 && !containsWildcard(entry.entry.Agents, agentID) {
		return levelNone("agent not permitted for token")
	}
	level := entry.entry.Level
	reason := "static token"
	if level == LevelHolder {
		if holder && holderForAgent(entry.entry.HolderFor, agentID) {
			// Allowed as a named holder.
		} else {
			level = LevelRuntime
			reason = "holder required for level 4"
			if p.logger != nil {
				p.logger.Warn("policy: level 4 without holder flag capped at level 3",
					"principal", principalID, "agent_id", agentID)
			}
		}
	}
	d := Decision{Level: level, Until: staticDeadline(entry), Reason: reason}
	return principal, EnforceInvariants(principal, d, p.logger)
}

func containsWildcard(list []string, value string) bool {
	for _, s := range list {
		if s == "*" || s == value {
			return true
		}
	}
	return false
}

func holderForAgent(list []string, agent string) bool {
	if agent == "" {
		return false
	}
	for _, s := range list {
		if s == agent {
			return true
		}
	}
	return false
}

// parseAudience separates the endpoint's agent ID from an optional @host
// suffix. ID matching itself is exact and lives in holderForAgent.
func parseAudience(audience string) (string, bool) {
	audience = strings.TrimSpace(audience)
	if audience == "" {
		return "", false
	}
	i := strings.IndexByte(audience, '@')
	if i < 0 {
		return audience, true
	}
	if i == 0 || i == len(audience)-1 || strings.IndexByte(audience[i+1:], '@') >= 0 {
		return "", false
	}
	host := audience[i+1:]
	if strings.ContainsAny(host, " \t\r\n/") {
		return "", false
	}
	return audience[:i], true
}

// HashToken returns the lowercase hex SHA-256 of a token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// NewEntry builds an Entry for a brand-new token and returns the raw token and
// the entry that stores only its hash. The raw token is never stored.
func NewEntry(name string, level Level, token string, agents, holderFor []string, notBefore, notAfter time.Time) Entry {
	if agents == nil {
		agents = []string{}
	}
	if holderFor == nil {
		holderFor = []string{}
	}
	return Entry{
		Name:          name,
		SHA256OfToken: HashToken(token),
		Level:         level,
		Agents:        agents,
		HolderFor:     holderFor,
		NotBefore:     notBefore.UTC(),
		NotAfter:      notAfter.UTC(),
	}
}

// ParseLevelInt is a helper for numeric flags.
func ParseLevelInt(s string) (Level, error) {
	n, err := strconv.Atoi(s)
	if err != nil {
		return LevelNone, fmt.Errorf("invalid level %q", s)
	}
	l := Level(n)
	if !l.Valid() {
		return LevelNone, fmt.Errorf("level %d out of range 0..4", n)
	}
	return l, nil
}
