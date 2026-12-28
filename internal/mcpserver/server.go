// Package mcpserver is the only package that imports the MCP SDK. It exposes
// the filtered status snapshot as a resource and two tools over Streamable
// HTTP and stdio transports, with authentication in plain net/http middleware.
package mcpserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/policy"
	"github.com/mmini-bot/agentstatus/internal/version"
)

const (
	// StatusURI is the resource URI of the filtered status snapshot.
	StatusURI = "status://self"
	// MCPPath is the Streamable HTTP path.
	MCPPath = "/mcp"
	// maxRequestBodyBytes matches the SDK's default request body limit.
	maxRequestBodyBytes = 4 << 20
)

// SnapshotStore supplies the unfiltered status snapshot. *endpoint.Store is
// the normal implementation; stdio attach uses a local-socket-backed one.
type SnapshotStore interface {
	Snapshot() endpoint.Snapshot
}

// Config configures a Service.
type Config struct {
	AgentID    string
	Store      SnapshotStore
	Policy     policy.PolicyProvider // nil means HTTP callers get level 0
	Logger     *slog.Logger
	StdioLevel policy.Level
	// MaxLevel is the highest level granted by this service. Zero selects
	// LevelHolder (4); the embedded M1 wrapper sets it to LevelProgress (2)
	// explicitly to keep its original ceiling.
	MaxLevel policy.Level
}

type authInfo struct {
	principal policy.Principal
	level     policy.Level
	until     time.Time
}

type authKey struct{}

func withAuthInfo(ctx context.Context, info authInfo) context.Context {
	return context.WithValue(ctx, authKey{}, info)
}

func authInfoFromContext(ctx context.Context) authInfo {
	if ctx == nil {
		return authInfo{level: policy.LevelNone}
	}
	if v, ok := ctx.Value(authKey{}).(authInfo); ok {
		return v
	}
	return authInfo{level: policy.LevelNone}
}

// Service owns the MCP server and its stateless HTTP transport.
type Service struct {
	cfg      Config
	logger   *slog.Logger
	maxLevel policy.Level
	server   *mcp.Server
	http     *mcp.StreamableHTTPHandler
}

// New builds the MCP service. M1 exposes a stateless Streamable HTTP server:
// every HTTP request authenticates and authorizes from scratch, so credential
// changes take effect within an existing client session.
func New(cfg Config) (*Service, error) {
	if cfg.Store == nil {
		return nil, errors.New("mcpserver: nil store")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	maxLevel := cfg.MaxLevel
	if maxLevel == 0 {
		maxLevel = policy.LevelHolder
	}
	if !maxLevel.Valid() {
		return nil, fmt.Errorf("mcpserver: invalid max level %d", int(maxLevel))
	}
	s := &Service{
		cfg:      cfg,
		logger:   logger,
		maxLevel: maxLevel,
	}
	s.server = mcp.NewServer(&mcp.Implementation{
		Name:    "agentstatus",
		Version: version.Version,
	}, &mcp.ServerOptions{
		Logger: logger,
	})
	s.server.AddResource(&mcp.Resource{
		URI:         StatusURI,
		Name:        "status",
		Description: "Filtered status snapshot for this agent as JSON.",
		MIMEType:    "application/json",
	}, s.handleReadStatus)
	s.server.AddTool(&mcp.Tool{
		Name:        "get_status",
		Description: "Return the filtered status snapshot as JSON. Optional fields narrow the output.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"fields": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Optional dotted field paths to keep. Can only narrow the snapshot.",
				},
			},
		},
	}, s.handleGetStatus)
	s.server.AddTool(&mcp.Tool{
		Name:        "whoami",
		Description: "Return the authenticated principal, effective level and credential expiry.",
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
	}, s.handleWhoami)

	s.http = mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return s.server
	}, &mcp.StreamableHTTPOptions{
		Logger:    logger,
		Stateless: true,
	})
	return s, nil
}

// Close releases the service. M1 has no background work to stop.
func (s *Service) Close() {}

// Handler returns the hardened HTTP handler serving Streamable HTTP at /mcp.
func (s *Service) Handler() http.Handler {
	return http.HandlerFunc(s.serveHTTP)
}

// ServeStdio serves MCP over stdin/stdout with the fixed stdio caller level.
func (s *Service) ServeStdio(ctx context.Context) error {
	if policyCapabilities(s.cfg.Policy).Roster {
		return errors.New("mcpserver: stdio is not available with the roster policy backend; use authenticated HTTP")
	}
	level := s.cfg.StdioLevel
	if !level.Valid() {
		level = policy.LevelNone
	}
	if level > s.maxLevel {
		level = s.maxLevel
	}
	principal := policy.Principal{ID: "stdio"}
	if level == policy.LevelHolder && !principal.Holder {
		level = policy.LevelRuntime
		s.logger.Warn("policy: level 4 without holder flag capped at level 3",
			"principal", principal.ID)
	}
	info := authInfo{
		principal: principal,
		level:     level,
	}
	ctx = withAuthInfo(ctx, info)
	return s.server.Run(ctx, &mcp.StdioTransport{})
}

var errLevelZero = errors.New("permission denied: level 0 may read server information only")

func requireStatusAccess(ctx context.Context) (authInfo, error) {
	info := authInfoFromContext(ctx)
	if !info.level.Valid() || info.level < policy.LevelPresence {
		return authInfo{level: policy.LevelNone}, errLevelZero
	}
	return info, nil
}

func (s *Service) handleReadStatus(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
	info, err := requireStatusAccess(ctx)
	if err != nil {
		return nil, err
	}
	if req.Params.URI != StatusURI {
		return nil, mcp.ResourceNotFoundError(req.Params.URI)
	}
	data, err := s.cfg.Store.Snapshot().MarshalFiltered(info.level)
	if err != nil {
		return nil, err
	}
	return &mcp.ReadResourceResult{
		Contents: []*mcp.ResourceContents{{
			URI:      StatusURI,
			MIMEType: "application/json",
			Text:     string(data),
		}},
	}, nil
}

func (s *Service) handleGetStatus(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	info, err := requireStatusAccess(ctx)
	if err != nil {
		return nil, err
	}
	fields, err := parseFieldsArg(req.Params.Arguments)
	if err != nil {
		return nil, fmt.Errorf("get_status: %w", err)
	}
	data, err := s.cfg.Store.Snapshot().MarshalFilteredFields(info.level, fields)
	if err != nil {
		return nil, err
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: string(data)}},
	}, nil
}

func parseFieldsArg(raw json.RawMessage) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte("{}")) {
		return nil, nil
	}
	var obj struct {
		Fields json.RawMessage `json:"fields"`
	}
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, errors.New("invalid arguments")
	}
	f := bytes.TrimSpace(obj.Fields)
	if len(f) == 0 || bytes.Equal(f, []byte("null")) {
		return nil, nil
	}
	if f[0] == '"' {
		var str string
		if err := json.Unmarshal(f, &str); err != nil {
			return nil, errors.New("fields must be an array of strings")
		}
		if strings.TrimSpace(str) == "" {
			return nil, nil
		}
		parts := strings.Split(str, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" {
				out = append(out, p)
			}
		}
		return out, nil
	}
	if f[0] != '[' {
		return nil, errors.New("fields must be an array of strings")
	}
	var vals []any
	if err := json.Unmarshal(f, &vals); err != nil {
		return nil, errors.New("fields must be an array of strings")
	}
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		str, ok := v.(string)
		if !ok {
			return nil, errors.New("fields must be an array of strings")
		}
		out = append(out, str)
	}
	return out, nil
}

func (s *Service) handleWhoami(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	info, err := requireStatusAccess(ctx)
	if err != nil {
		return nil, err
	}
	var expires *string
	if !info.until.IsZero() {
		v := endpoint.FormatTime(info.until)
		expires = &v
	}
	resp := struct {
		Principal string  `json:"principal"`
		Holder    bool    `json:"holder"`
		Level     string  `json:"level"`
		ExpiresAt *string `json:"expires_at"`
	}{
		Principal: info.principal.ID,
		Holder:    info.principal.Holder,
		Level:     info.level.String(),
		ExpiresAt: expires,
	}
	data, err := json.Marshal(resp)
	if err != nil {
		return nil, err
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: string(data)}},
	}, nil
}

func (s *Service) serveHTTP(w http.ResponseWriter, r *http.Request) {
	caps := policyCapabilities(s.cfg.Policy)
	rosterBackend := caps.Roster
	if !rosterBackend && r.URL.Path != MCPPath {
		http.NotFound(w, r)
		return
	}
	if addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if err := VerifyLoopbackListenerAddr(addr); err != nil {
			http.Error(w, "forbidden: non-loopback listener", http.StatusForbidden)
			return
		}
	}
	if !validHostHeader(r.Host) {
		http.Error(w, "forbidden: invalid Host header", http.StatusForbidden)
		return
	}
	if !validOriginHeader(r.Header.Values("Origin")) {
		http.Error(w, "forbidden: invalid Origin header", http.StatusForbidden)
		return
	}
	var info authInfo
	if s.cfg.Policy == nil {
		info = authInfo{
			principal: policy.Principal{ID: "anonymous"},
			level:     policy.LevelNone,
		}
	} else {
		bodyHash, bodySize, ok := s.readAndRestoreBody(w, r, caps)
		if !ok {
			return
		}
		path, query := rawRequestTargetParts(r)
		aud := s.cfg.AgentID
		if ap, ok := s.cfg.Policy.(interface{ ExpectedAudience() string }); ok {
			if a := ap.ExpectedAudience(); a != "" {
				aud = a
			}
		}
		req := &policy.Request{
			Method:   r.Method,
			Path:     path,
			Query:    query,
			Headers:  r.Header.Clone(),
			BodyHash: bodyHash,
			BodySize: bodySize,
			Audience: aud,
		}
		p, err := s.cfg.Policy.Authenticate(r.Context(), req)
		if err != nil {
			if code, status, retryAfter, ok := policy.AuthErrorInfo(err); ok {
				writePolicyRefusal(w, code, status, retryAfter)
				return
			}
			if errors.Is(err, policy.ErrUnauthenticated) {
				w.Header().Set("WWW-Authenticate", "Bearer")
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			s.logger.Error("policy authentication error; failing closed to level 0", "error", err)
			info = authInfo{
				principal: policy.Principal{ID: "anonymous"},
				level:     policy.LevelNone,
			}
		} else {
			d, aerr := s.cfg.Policy.Authorize(r.Context(), p, s.cfg.AgentID)
			if aerr != nil {
				if code, status, retryAfter, ok := policy.AuthErrorInfo(aerr); ok {
					writePolicyRefusal(w, code, status, retryAfter)
					return
				}
				s.logger.Warn("policy authorization error; failing closed to level 0",
					"principal", p.ID, "error", aerr)
				d = policy.Decision{Level: policy.LevelNone, Reason: "authorization error"}
			}
			d = policy.EnforceInvariants(p, d, s.logger)
			if !caps.AuthoritativeCredentialWindow && !p.NotAfter.IsZero() && !time.Now().Before(p.NotAfter) {
				d = policy.Decision{Level: policy.LevelNone, Reason: "credential expired"}
			}
			if d.Level > s.maxLevel {
				d.Level = s.maxLevel
			}
			if caps.RequireNonZeroLevel && d.Level == policy.LevelNone {
				writePolicyRefusal(w, "insufficient_level", http.StatusForbidden, 0)
				return
			}
			info = authInfo{
				principal: p,
				level:     d.Level,
				until:     policy.CapUntil(d.Until, p.NotAfter),
			}
			s.logger.Debug("request authorized",
				"principal", p.ID, "level", d.Level.String(), "reason", d.Reason)
		}
	}
	if r.URL.Path != MCPPath {
		http.NotFound(w, r)
		return
	}
	r = r.WithContext(withAuthInfo(r.Context(), info))
	s.http.ServeHTTP(w, r)
}

func policyCapabilities(p policy.PolicyProvider) policy.Capabilities {
	if p == nil {
		return policy.Capabilities{}
	}
	if cp, ok := p.(policy.CapabilityProvider); ok {
		return cp.Capabilities()
	}
	return policy.Capabilities{}
}

func writePolicyRefusal(w http.ResponseWriter, code string, status, retryAfter int) {
	if status == 0 {
		status = http.StatusUnauthorized
	}
	w.Header().Set("AgentStatus-Error", code)
	if retryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	}
	w.WriteHeader(status)
}

func rawRequestTargetParts(r *http.Request) (string, string) {
	target := r.RequestURI
	if target == "" {
		p := r.URL.EscapedPath()
		if p == "" {
			p = "/"
		}
		return p, r.URL.RawQuery
	}
	if target == "*" {
		return "*", ""
	}
	if strings.HasPrefix(target, "/") {
		if i := strings.IndexByte(target, '?'); i >= 0 {
			return target[:i], target[i+1:]
		}
		return target, ""
	}
	if i := strings.Index(target, "://"); i >= 0 {
		rest := target[i+3:]
		if j := strings.IndexAny(rest, "/?"); j >= 0 {
			if rest[j] == '?' {
				return "/", rest[j+1:]
			}
			sub := rest[j:]
			if k := strings.IndexByte(sub, '?'); k >= 0 {
				return sub[:k], sub[k+1:]
			}
			return sub, ""
		}
		return "/", ""
	}
	return target, ""
}

func (s *Service) readAndRestoreBody(w http.ResponseWriter, r *http.Request, caps policy.Capabilities) ([32]byte, int, bool) {
	limit := maxRequestBodyBytes
	rosterBackend := caps.Roster
	if n := caps.MaxBodyBytes; n > 0 {
		// Read at least the SDK limit so the policy backend can enforce
		// its own (possibly smaller) body limit at step 8 of the
		// verification algorithm, in the specified order. If the policy
		// limit is larger, honour it up to the configured value.
		if n > limit {
			limit = n
		}
	}
	if r.Body == nil {
		return sha256.Sum256(nil), 0, true
	}
	lr := http.MaxBytesReader(w, r.Body, int64(limit))
	data, err := io.ReadAll(lr)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			if rosterBackend {
				writePolicyRefusal(w, "body_too_large", http.StatusRequestEntityTooLarge, 0)
			} else {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			}
		} else {
			http.Error(w, "failed to read request body", http.StatusBadRequest)
		}
		return [32]byte{}, 0, false
	}
	_ = lr.Close()
	r.Body = io.NopCloser(bytes.NewReader(data))
	return sha256.Sum256(data), len(data), true
}

func validHostHeader(hostport string) bool {
	host, ok := splitHost(hostport)
	if !ok {
		return false
	}
	return isLoopbackHost(host)
}

func splitHost(hostport string) (string, bool) {
	h := strings.TrimSpace(hostport)
	if h == "" {
		return "", false
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host, host != ""
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		return h[1 : len(h)-1], len(h) > 2
	}
	if ip := net.ParseIP(h); ip != nil {
		return h, true
	}
	if !strings.Contains(h, ":") {
		return h, true
	}
	return "", false
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "localhost" {
		return true
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func validOriginHeader(origins []string) bool {
	if len(origins) == 0 {
		return true
	}
	if len(origins) != 1 {
		return false
	}
	origin := strings.TrimSpace(origins[0])
	if origin == "" || strings.EqualFold(origin, "null") {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if u.User != nil {
		return false
	}
	if u.Path != "" && u.Path != "/" {
		return false
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	return isLoopbackHost(u.Hostname())
}

// ValidateLoopbackListenAddr validates that addr is a loopback listen address
// for M1, maps localhost explicitly to 127.0.0.1, and returns a numeric
// loopback address for the listener to bind.
func ValidateLoopbackListenAddr(addr string) (string, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return "", fmt.Errorf("invalid --http address %q: %w", addr, err)
	}
	if port == "" {
		return "", fmt.Errorf("invalid --http address %q: missing port", addr)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		return "", fmt.Errorf("invalid --http address %q: port must be numeric 0..65535", addr)
	}
	if host == "" {
		return "", fmt.Errorf("invalid --http address %q: M1 only allows a loopback address such as 127.0.0.1:0", addr)
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "localhost" {
		return net.JoinHostPort("127.0.0.1", strconv.Itoa(n)), nil
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil || !ip.IsLoopback() {
		return "", fmt.Errorf("refusing non-loopback --http address %q: M1 allows loopback only", addr)
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(n)), nil
}

// VerifyLoopbackListenerAddr checks the actual address a listener bound.
func VerifyLoopbackListenerAddr(addr net.Addr) error {
	if addr == nil {
		return errors.New("listener has no address")
	}
	tcp, ok := addr.(*net.TCPAddr)
	if !ok {
		return fmt.Errorf("listener address %v is not a TCP address", addr)
	}
	if tcp.IP == nil || !tcp.IP.IsLoopback() {
		return fmt.Errorf("refusing non-loopback listener address %q", addr.String())
	}
	return nil
}
