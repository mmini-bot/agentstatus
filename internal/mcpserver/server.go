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
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/notifier"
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
	// defaultRequestBodyReadTimeout bounds reading a request body so a slow
	// client cannot hold a connection indefinitely.
	defaultRequestBodyReadTimeout = 10 * time.Second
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
	// AllowNonLoopback permits requests over a TLS listener bound to a
	// non-loopback address. It is false by default so the embedded M1
	// transport and plain HTTP listeners remain loopback-only.
	AllowNonLoopback bool
	// AllowedHosts lists explicit external endpoint authorities (host or
	// host:port) accepted in Host and Origin headers when AllowNonLoopback is
	// true. Unrelated external authorities are refused.
	AllowedHosts []string
	// AllowedAuthorities is an alias for AllowedHosts.
	AllowedAuthorities []string
	// AllowedOrigins lists explicit external origin URLs accepted in the
	// Origin header when AllowNonLoopback is true.
	AllowedOrigins []string
	// RequestBodyReadTimeout bounds how long reading one request body may
	// take. Zero selects the default of 10 seconds; a negative value disables
	// the bound.
	RequestBodyReadTimeout time.Duration

	// Resource subscription configuration. Zero values select the design
	// defaults; subscriptions are enabled unless DisableSubscriptions is set.
	DisableSubscriptions         bool
	SubscriptionMinInterval      time.Duration
	SubscriptionSweepInterval    time.Duration
	CloseGrace                   time.Duration
	MaxSubscriptionsPerPrincipal int
	MaxSubscriptionsPerEndpoint  int
	MaxSessions                  int
	IdleSessionTimeout           time.Duration
	MaxSendBlock                 time.Duration
	NotifyWorkers                int
	// Clock drives notifier coalescing and authorization deadlines. Nil uses
	// the system clock.
	Clock notifier.Clock
}

type authInfo struct {
	principal policy.Principal
	level     policy.Level
	until     time.Time
	binding   policy.Binding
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

type endpointAuthority struct {
	scheme string
	host   string
	port   string
}

type allowedOrigin struct {
	scheme string
	host   string
	port   string
}

// Service owns the MCP server, its stateful Streamable HTTP transport and
// the subscription runtime.
type Service struct {
	cfg      Config
	logger   *slog.Logger
	maxLevel policy.Level
	server   *mcp.Server
	http     *mcp.StreamableHTTPHandler
	settings subscriptionSettings

	allowedHosts       []endpointAuthority
	allowedOrigins     []allowedOrigin
	requestBodyTimeout time.Duration

	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once

	sessions *sessionManager
	notifier *notifier.Notifier
	delivery *deliveryManager
	clock    notifier.Clock

	admissionMu sync.Mutex
	admissions  map[string]*sessionAdmission

	stdioMu         sync.Mutex
	stdio           *stdioWriter
	sdkBroadcasts   atomic.Uint64
	middlewareCalls atomic.Uint64

	keyMu       sync.RWMutex
	keyCache    [5][32]byte
	keyCacheSet bool

	localMu     sync.Mutex
	localReauth *policy.LocalReauthorizer

	notifyMu    sync.Mutex
	roundMu     sync.Mutex
	activeRound *notificationRound
	roundSeq    uint64
}

// New builds the MCP service. It serves stateful Streamable HTTP sessions so
// resource subscriptions, session binding and the standalone GET stream work.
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
	settings := settingsFromConfig(cfg)
	authorities := append([]string(nil), cfg.AllowedHosts...)
	authorities = append(authorities, cfg.AllowedAuthorities...)
	clock := cfg.Clock
	if clock == nil {
		clock = notifier.SystemClock
	}
	bodyTimeout := cfg.RequestBodyReadTimeout
	if bodyTimeout == 0 {
		bodyTimeout = defaultRequestBodyReadTimeout
	} else if bodyTimeout < 0 {
		bodyTimeout = 0
	}
	s := &Service{
		cfg:                cfg,
		logger:             logger,
		maxLevel:           maxLevel,
		settings:           settings,
		allowedHosts:       parseEndpointAuthorities(authorities),
		requestBodyTimeout: bodyTimeout,
		clock:              clock,
		admissions:         make(map[string]*sessionAdmission),
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.sessions = newSessionManager(s, settings.maxSessions, settings.idleTimeout)
	for _, raw := range cfg.AllowedOrigins {
		if o, ok := parseAllowedOrigin(raw); ok {
			s.allowedOrigins = append(s.allowedOrigins, o)
		}
	}
	opts := &mcp.ServerOptions{
		Logger:                    logger,
		SupportedProtocolVersions: legacyProtocolVersions(),
		Capabilities: &mcp.ServerCapabilities{
			Logging:   &mcp.LoggingCapabilities{},
			Tools:     &mcp.ToolCapabilities{},
			Resources: &mcp.ResourceCapabilities{Subscribe: settings.enabled, ListChanged: false},
		},
	}
	if settings.enabled {
		opts.SubscribeHandler = s.handleSubscribe
		opts.UnsubscribeHandler = s.handleUnsubscribe
	}
	s.server = mcp.NewServer(&mcp.Implementation{
		Name:    "agentstatus",
		Version: version.Version,
	}, opts)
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
	s.server.AddReceivingMiddleware(s.receivingMiddleware())
	if settings.enabled {
		s.server.AddSendingMiddleware(s.sendingMiddleware())
	}

	s.http = mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return s.server
	}, &mcp.StreamableHTTPOptions{
		Logger:                     logger,
		Stateless:                  false,
		DisableLocalhostProtection: true,
	})
	s.startSubscriptionRuntime(s.ctx)
	return s, nil
}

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
	decision := policy.Decision{Level: level, Reason: "local stdio"}
	binding := policy.Binding{Backend: "local", Principal: principal.ID}
	if s.settings.enabled {
		l := s.setLocalAuth(principal, decision)
		if b, ok := l.BindingFor(principal); ok {
			binding = b
		}
		defer s.clearLocalAuth()
	}
	info := authInfo{
		principal: principal,
		level:     level,
		binding:   binding,
	}
	ctx = withAuthInfo(ctx, info)
	stdout := newStdioWriter(os.Stdout, s.settings.maxSendBlock)
	s.setStdioWriter(stdout)
	defer s.clearStdioWriter(stdout)
	reader := &stdioReader{r: os.Stdin}
	transport := &mcp.IOTransport{Reader: reader, Writer: stdout}
	err := s.server.Run(ctx, transport)
	if rec := s.sessions.lookup(stdioSessionKey); rec != nil {
		s.sessions.removeStdio(stdioSessionKey)
	} else if s.settings.enabled {
		s.clearLocalAuth()
	}
	return err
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
		if !s.cfg.AllowNonLoopback {
			if err := VerifyLoopbackListenerAddr(addr); err != nil {
				http.Error(w, "forbidden: non-loopback listener", http.StatusForbidden)
				return
			}
		} else if _, ok := addr.(*net.TCPAddr); !ok {
			http.Error(w, "forbidden: invalid listener address", http.StatusForbidden)
			return
		}
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if !s.validHostHeaderForScheme(r.Host, scheme) {
		http.Error(w, "forbidden: invalid Host header", http.StatusForbidden)
		return
	}
	if !s.validOriginHeader(r.Header.Values("Origin")) {
		http.Error(w, "forbidden: invalid Origin header", http.StatusForbidden)
		return
	}
	sessionID := r.Header.Get("Mcp-Session-Id")
	if sessionID != "" && s.sessions.lookup(sessionID) == nil {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	var bodyData []byte
	var bodyHash [32]byte
	var bodySize int
	if s.cfg.Policy != nil || r.Method == http.MethodPost {
		var ok bool
		bodyData, bodyHash, bodySize, ok = s.readAndRestoreBody(w, r, caps)
		if !ok {
			return
		}
	}
	var info authInfo
	if s.cfg.Policy == nil {
		info = authInfo{
			principal: policy.Principal{ID: "anonymous"},
			level:     policy.LevelNone,
		}
	} else {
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
				writeBearerFailure(w, r, bodyData)
				return
			}
			s.logger.Error("policy authentication error; failing closed", "error", err)
			writeBearerFailure(w, r, bodyData)
			return
		}
		{
			d, aerr := s.cfg.Policy.Authorize(r.Context(), p, s.cfg.AgentID)
			if aerr != nil {
				if code, status, retryAfter, ok := policy.AuthErrorInfo(aerr); ok {
					writePolicyRefusal(w, code, status, retryAfter)
					return
				}
				s.logger.Warn("policy authorization error; failing closed",
					"principal", p.ID, "error", aerr)
				writeBearerFailure(w, r, bodyData)
				return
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
			if b, ok := s.bindingFor(p); ok {
				info.binding = b
			}
			s.logger.Debug("request authorized",
				"principal", p.ID, "level", d.Level.String(), "reason", d.Reason)
		}
	}
	if r.URL.Path != MCPPath {
		http.NotFound(w, r)
		return
	}

	// Stateful session handling: enforce binding, idle activity, the session
	// cap and find the session's standalone stream.
	if sessionID != "" {
		rec := s.sessions.lookup(sessionID)
		if rec == nil {
			http.Error(w, "session not found", http.StatusNotFound)
			return
		}
		if !s.sessions.matches(sessionID, info) {
			http.Error(w, "session not found", http.StatusNotFound)
			return
		}
		if r.Method == http.MethodGet {
			if !supportsWriteDeadline(w) {
				http.Error(w, "streaming requires write deadlines", http.StatusInternalServerError)
				return
			}
			writeTimeout := s.settings.maxSendBlock
			if writeTimeout > 0 {
				// Give the sender's max-send-block timer priority so it can
				// close the session before the transport deadline fires.
				writeTimeout += 100 * time.Millisecond
			}
			dw := newDeadlineWriter(w, writeTimeout)
			s.sessions.streamOpened(sessionID, dw)
			defer s.sessions.streamClosed(sessionID, dw)
			w = dw
		} else {
			s.sessions.touch(sessionID)
		}
	} else if r.Method == http.MethodPost && jsonRPCBodyMethod(bodyData) == "initialize" {
		res := s.sessions.reserve()
		if res == nil {
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		defer res.release()
		r = r.WithContext(context.WithValue(r.Context(), reservationKey{}, res))
	}
	r.Header.Set(internalAuthHeader, encodeAuthInfo(info))
	r = r.WithContext(withAuthInfo(r.Context(), info))
	s.http.ServeHTTP(w, r)
}

func jsonRPCBodyMethod(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	var msg struct {
		Method string `json:"method"`
	}
	if err := json.Unmarshal(data, &msg); err != nil {
		return ""
	}
	return msg.Method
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

func writeBearerFailure(w http.ResponseWriter, r *http.Request, bodyData []byte) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	if r.Method == http.MethodPost {
		var req struct {
			ID json.RawMessage `json:"id"`
		}
		if len(bodyData) > 0 && json.Unmarshal(bodyData, &req) == nil && len(req.ID) > 0 && string(req.ID) != "null" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32000,"message":"unauthorized"}}`, req.ID)
			return
		}
	}
	http.Error(w, "unauthorized", http.StatusUnauthorized)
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

func (s *Service) readAndRestoreBody(w http.ResponseWriter, r *http.Request, caps policy.Capabilities) ([]byte, [32]byte, int, bool) {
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
		return nil, sha256.Sum256(nil), 0, true
	}
	var rc *http.ResponseController
	deadlineSet := false
	if s.requestBodyTimeout > 0 {
		rc = http.NewResponseController(w)
		if err := rc.SetReadDeadline(time.Now().Add(s.requestBodyTimeout)); err == nil {
			deadlineSet = true
		}
	}
	lr := http.MaxBytesReader(w, r.Body, int64(limit))
	data, err := io.ReadAll(lr)
	if err != nil {
		if deadlineSet {
			// Keep the read deadline expired so the server does not block
			// draining an unread slow body after the handler returns.
			_ = rc.SetReadDeadline(time.Now())
		}
		var mbe *http.MaxBytesError
		var ne net.Error
		if errors.As(err, &mbe) {
			if rosterBackend {
				writePolicyRefusal(w, "body_too_large", http.StatusRequestEntityTooLarge, 0)
			} else {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			}
		} else if errors.As(err, &ne) && ne.Timeout() {
			http.Error(w, "request body read timeout", http.StatusRequestTimeout)
		} else {
			http.Error(w, "failed to read request body", http.StatusBadRequest)
		}
		return nil, [32]byte{}, 0, false
	}
	if deadlineSet {
		_ = rc.SetReadDeadline(time.Time{})
	}
	_ = lr.Close()
	r.Body = io.NopCloser(bytes.NewReader(data))
	return data, sha256.Sum256(data), len(data), true
}

func validHostHeader(hostport string) bool {
	return validHostHeaderMode(hostport, false)
}

func (s *Service) validHostHeader(hostport string) bool {
	return s.validHostHeaderForScheme(hostport, "https")
}

func (s *Service) validHostHeaderForScheme(hostport, scheme string) bool {
	host, port, ok := splitAuthority(hostport)
	if !ok {
		return false
	}
	if isLoopbackHost(host) {
		return true
	}
	if !s.cfg.AllowNonLoopback {
		return false
	}
	if !validExternalHost(host) {
		return false
	}
	for _, a := range s.allowedHosts {
		if authorityMatches(a, host, port, scheme) {
			return true
		}
	}
	return false
}

func validHostHeaderMode(hostport string, _ bool) bool {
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
	return validOriginHeaderMode(origins, false)
}

func (s *Service) validOriginHeader(origins []string) bool {
	if len(origins) == 0 {
		return true
	}
	if len(origins) != 1 {
		return false
	}
	u, ok := parseOriginURL(origins[0])
	if !ok {
		return false
	}
	if isLoopbackHost(u.Hostname()) {
		return true
	}
	if !s.cfg.AllowNonLoopback {
		return false
	}
	if !validExternalHost(u.Hostname()) {
		return false
	}
	host := normalizeAuthorityHost(u.Hostname())
	port := u.Port()
	scheme := strings.ToLower(u.Scheme)
	for _, o := range s.allowedOrigins {
		if originMatchesAllowed(o, host, port, scheme) {
			return true
		}
	}
	for _, a := range s.allowedHosts {
		if authorityMatchesOrigin(a, host, port, scheme) {
			return true
		}
	}
	return false
}

func validOriginHeaderMode(origins []string, _ bool) bool {
	if len(origins) == 0 {
		return true
	}
	if len(origins) != 1 {
		return false
	}
	u, ok := parseOriginURL(origins[0])
	if !ok {
		return false
	}
	return isLoopbackHost(u.Hostname())
}

func parseOriginURL(raw string) (*url.URL, bool) {
	origin := strings.TrimSpace(raw)
	if origin == "" || strings.EqualFold(origin, "null") {
		return nil, false
	}
	u, err := url.Parse(origin)
	if err != nil {
		return nil, false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, false
	}
	if u.User != nil {
		return nil, false
	}
	if u.Path != "" && u.Path != "/" {
		return nil, false
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, false
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, false
	}
	return u, true
}

func splitAuthority(hostport string) (string, string, bool) {
	h := strings.TrimSpace(hostport)
	if h == "" {
		return "", "", false
	}
	if host, port, err := net.SplitHostPort(h); err == nil {
		if host == "" {
			return "", "", false
		}
		return normalizeAuthorityHost(host), port, true
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		host := h[1 : len(h)-1]
		if host == "" {
			return "", "", false
		}
		return normalizeAuthorityHost(host), "", true
	}
	if ip := net.ParseIP(h); ip != nil {
		return normalizeAuthorityHost(h), "", true
	}
	if !strings.Contains(h, ":") {
		return normalizeAuthorityHost(h), "", true
	}
	return "", "", false
}

func normalizeAuthorityHost(host string) string {
	h := strings.TrimSpace(strings.ToLower(host))
	h = strings.TrimPrefix(strings.TrimSuffix(h, "."), "[")
	h = strings.TrimSuffix(h, "]")
	return h
}

func parseEndpointAuthorities(entries []string) []endpointAuthority {
	out := make([]endpointAuthority, 0, len(entries))
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "://") {
			u, err := url.Parse(entry)
			if err != nil || u.Host == "" || u.Hostname() == "" {
				continue
			}
			scheme := strings.ToLower(u.Scheme)
			if scheme != "http" && scheme != "https" {
				continue
			}
			host := normalizeAuthorityHost(u.Hostname())
			if !validExternalHost(host) && !isLoopbackHost(host) {
				continue
			}
			out = append(out, endpointAuthority{scheme: scheme, host: host, port: u.Port()})
			continue
		}
		host, port, ok := splitAuthority(entry)
		if !ok || (!validExternalHost(host) && !isLoopbackHost(host)) {
			continue
		}
		out = append(out, endpointAuthority{host: host, port: port})
	}
	return out
}

func parseAllowedOrigin(raw string) (allowedOrigin, bool) {
	u, ok := parseOriginURL(raw)
	if !ok {
		return allowedOrigin{}, false
	}
	host := normalizeAuthorityHost(u.Hostname())
	if !validExternalHost(host) && !isLoopbackHost(host) {
		return allowedOrigin{}, false
	}
	return allowedOrigin{scheme: strings.ToLower(u.Scheme), host: host, port: u.Port()}, true
}

func defaultPort(scheme string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "http":
		return "80", true
	case "https":
		return "443", true
	}
	return "", false
}

func effectivePort(port, scheme string) (string, bool) {
	p := strings.TrimSpace(port)
	if p == "" {
		return defaultPort(scheme)
	}
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return "", false
		}
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return "", false
	}
	return strconv.Itoa(n), true
}

func authorityMatches(a endpointAuthority, host, port, scheme string) bool {
	if a.host != normalizeAuthorityHost(host) {
		return false
	}
	reqPort, ok := effectivePort(port, scheme)
	if !ok {
		return false
	}
	allowedScheme := a.scheme
	if allowedScheme == "" {
		allowedScheme = scheme
	}
	allowedPort, ok := effectivePort(a.port, allowedScheme)
	if !ok {
		return false
	}
	return reqPort == allowedPort
}

func authorityMatchesOrigin(a endpointAuthority, host, port, scheme string) bool {
	if a.host != normalizeAuthorityHost(host) {
		return false
	}
	allowedScheme := a.scheme
	if allowedScheme == "" {
		allowedScheme = "https"
	}
	if allowedScheme != strings.ToLower(scheme) {
		return false
	}
	reqPort, ok := effectivePort(port, scheme)
	if !ok {
		return false
	}
	allowedPort, ok := effectivePort(a.port, allowedScheme)
	if !ok {
		return false
	}
	return reqPort == allowedPort
}

func originMatchesAllowed(o allowedOrigin, host, port, scheme string) bool {
	if o.scheme != strings.ToLower(scheme) || o.host != normalizeAuthorityHost(host) {
		return false
	}
	reqPort, ok := effectivePort(port, scheme)
	if !ok {
		return false
	}
	allowedPort, ok := effectivePort(o.port, o.scheme)
	if !ok {
		return false
	}
	return reqPort == allowedPort
}

func authorityInList(list []endpointAuthority, host, port string) bool {
	host = normalizeAuthorityHost(host)
	for _, a := range list {
		if authorityMatches(a, host, port, "https") {
			return true
		}
	}
	return false
}

// validExternalHost accepts a DNS name or IP literal for a TLS listener on a
// non-loopback address. It rejects control characters, whitespace and other
// malformed host values.
func validExternalHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" || len(h) > 253 {
		return false
	}
	if ip := net.ParseIP(h); ip != nil {
		return true
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return false
		}
	}
	return true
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
