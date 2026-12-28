package serve

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/mcpserver"
	"github.com/mmini-bot/agentstatus/internal/policy"
)

// Endpoint is a running standalone endpoint process state.
type Endpoint struct {
	cfg    Config
	layout Layout
	logger *slog.Logger

	store      *endpoint.Store
	svc        *mcpserver.Service
	httpServer *http.Server
	httpLn     net.Listener
	adapterSrv *adapter.Server
	statusSrv  *statusServer
	lockFile   *os.File

	addr string
	tls  bool

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	mu        sync.Mutex
	err       error
	normal    atomic.Bool
	retired   atomic.Bool
	persisted bool
	lastVer   uint64
	lastAt    time.Time
	now       func() time.Time

	persistMu sync.Mutex
	writeMu   sync.Mutex

	adapterMu      sync.Mutex
	adapterGen     uint64
	startedAtFixed bool

	reloadPolicy func() error
}

func rosterLevelMap(in map[string]int) map[string]policy.Level {
	if in == nil {
		return nil
	}
	out := make(map[string]policy.Level, len(in))
	for k, v := range in {
		out[k] = policy.Level(v)
	}
	return out
}

const rosterBackendMarker = "roster-backend"

func rosterMarkerPath(layout Layout) string {
	return filepath.Join(layout.AgentDir, rosterBackendMarker)
}

// Start starts an endpoint: HTTP listener (unless StdioOnly), adapter socket,
// local status socket, process monitor, persistence, and retention timer.
func Start(parent context.Context, cfg Config, logger *slog.Logger) (*Endpoint, error) {
	if parent == nil {
		parent = context.Background()
	}
	if err := cfg.DefaultConfig(); err != nil {
		return nil, err
	}
	if cfg.StdioOnly && cfg.IsRosterBackend() {
		return nil, fmt.Errorf("roster backend cannot serve unauthenticated fixed-level stdio")
	}
	transport, err := prepareTransport(cfg)
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if err := os.MkdirAll(cfg.RuntimeDir, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(cfg.RuntimeDir, 0o700)
	layout := LayoutFor(cfg.RuntimeDir, cfg.AgentID)
	if err := os.MkdirAll(layout.AgentDir, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(layout.AgentDir, 0o700)
	lockFile, err := acquireFileLock(layout.LockFile)
	if err != nil {
		return nil, fmt.Errorf("endpoint %s is already running: %w", cfg.AgentID, err)
	}
	releaseLock := func() {
		if lockFile != nil {
			_ = lockFile.Close()
			lockFile = nil
		}
	}
	_ = os.Remove(layout.RetentionMarker)

	rosterMarker := ""
	keepMarker := false
	if cfg.IsRosterBackend() {
		rosterMarker = rosterMarkerPath(layout)
		if err := os.WriteFile(rosterMarker, []byte("roster\n"), 0o600); err != nil {
			releaseLock()
			return nil, fmt.Errorf("writing roster policy marker: %w", err)
		}
		defer func() {
			if !keepMarker {
				_ = os.Remove(rosterMarker)
			}
		}()
	}

	redactor, err := cfg.BuildRedactor()
	if err != nil {
		releaseLock()
		return nil, err
	}
	store := endpoint.NewStore(endpoint.Config{
		AgentID:         cfg.AgentID,
		StaleAfter:      cfg.StaleAfter.Std(),
		LostAfter:       cfg.LostAfter.Std(),
		HangAfter:       cfg.HangAfter.Std(),
		AdapterTracking: true,
		Redactor:        redactor,
	})

	configuredPID := cfg.AgentPID
	configuredStart := cfg.AgentStart
	if configuredPID > 0 && configuredStart == "" {
		if s, err := adapter.ProcessStartTime(configuredPID); err == nil {
			configuredStart = s
		}
	}

	startedAtFixed := false
	if cfg.StateFile != "" {
		if data, err := os.ReadFile(cfg.StateFile); err == nil {
			var ps endpoint.PersistedState
			if json.Unmarshal(data, &ps) == nil &&
				persistedMatchesConfiguredIdentity(ps, configuredPID, configuredStart) &&
				store.RestorePersisted(ps) {
				logger.Info("reloaded persisted endpoint state", "agent_id", cfg.AgentID, "state_file", cfg.StateFile)
				if !ps.Gone && !ps.StartedAt.IsZero() {
					startedAtFixed = true
				}
			} else {
				logger.Warn("ignoring unreadable or mismatched persisted state", "state_file", cfg.StateFile)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			logger.Warn("reading persisted state failed", "error", err)
		}
	}

	// Apply configured agent identity without overwriting a matching restored
	// identity (which carries the original started_at).
	if configuredPID > 0 {
		curPID, curStart := store.ProcessIdentity()
		if curPID != configuredPID || (configuredStart != "" && curStart != configuredStart) || (configuredStart == "" && curPID != configuredPID) {
			store.SetProcess(configuredPID, configuredStart, time.Now())
			startedAtFixed = false
		}
	}

	var provider policy.PolicyProvider
	var reloadPolicy func() error
	if cfg.IsRosterBackend() {
		rc := policy.RosterConfig{
			Path:                 cfg.ResolveRosterFile(),
			AnchorPath:           cfg.ResolveAnchorFile(),
			NodeID:               cfg.ResolveNodeID(),
			AgentID:              cfg.AgentID,
			Skew:                 cfg.ResolveRosterSkew().Std(),
			ScopeTable:           rosterLevelMap(cfg.ResolveScopeTable()),
			RoleBaseline:         rosterLevelMap(cfg.ResolveRoleBaseline()),
			NonceCapacity:        cfg.ResolveNonceCapacity(),
			NoncePerNodeCapacity: cfg.ResolveNoncePerNodeCapacity(),
			BodyLimit:            cfg.ResolveRequestBodyLimit(),
			StartedAt:            time.Now().UTC(),
			Logger:               logger,
			ForkStateFile:        filepath.Join(layout.AgentDir, "roster-fork.json"),
			SuppressErrorCodes:   cfg.SuppressErrorCodes || (cfg.Policy != nil && cfg.Policy.SuppressErrorCodes),
		}
		rp, rerr := policy.NewRosterProvider(rc)
		if rp == nil {
			releaseLock()
			return nil, rerr
		}
		if rerr != nil {
			logger.Error("roster policy source unavailable; callers fail closed to level 0 until it is valid", "error", rerr)
		}
		provider = rp
		reloadPolicy = rp.Reload
	} else if tf := cfg.ResolveTokenFile(); strings.TrimSpace(tf) != "" {
		p, err := policy.NewStaticTokens(tf, logger)
		if err != nil {
			logger.Error("static token source unavailable; callers fail closed to level 0 until it is valid", "error", err)
		}
		provider = p
		reloadPolicy = p.Reload
	}

	allowedAuthorities := cfg.ResolveAllowedAuthorities()
	if host, port, err := splitListenHostPort(cfg.Listen); err == nil && host != "" {
		ip := net.ParseIP(strings.Trim(host, "[]"))
		if ip == nil || !ip.IsUnspecified() {
			allowedAuthorities = append(allowedAuthorities, net.JoinHostPort(host, port))
		}
	}
	if cfg.IsRosterBackend() {
		if rp, ok := provider.(*policy.RosterProvider); ok {
			snap, serr := rp.CurrentSnapshot()
			if serr != nil {
				if err := transport.authorizeRoster(cfg.AgentID, cfg.ResolveNodeID(), nil); err != nil {
					releaseLock()
					return nil, fmt.Errorf("%w: %v", err, serr)
				}
			} else {
				if err := transport.authorizeRoster(cfg.AgentID, cfg.ResolveNodeID(), snap); err != nil {
					releaseLock()
					return nil, err
				}
				if node, ok := snap.NodeByID(cfg.ResolveNodeID()); ok && node.HasListen {
					allowedAuthorities = append(allowedAuthorities, node.Listen)
				}
			}
		} else if err := transport.authorizeRoster(cfg.AgentID, cfg.ResolveNodeID(), nil); err != nil {
			releaseLock()
			return nil, err
		}
	}

	if cfg.Harness != "" {
		store.SetRuntimeInfo(endpoint.Runtime{Harness: cfg.Harness})
	}
	if h, err := os.Hostname(); err == nil {
		store.SetRuntimeInfo(endpoint.Runtime{Host: h})
	}

	stdioLevel := policy.LevelRuntime
	if cfg.StdioLevelSet || cfg.StdioLevel != 0 {
		stdioLevel = policy.Level(cfg.StdioLevel)
		if !stdioLevel.Valid() || stdioLevel > policy.LevelRuntime {
			if cfg.StdioLevel > int(policy.LevelRuntime) {
				stdioLevel = policy.LevelRuntime
			} else {
				stdioLevel = policy.LevelNone
			}
		}
	}
	subs := cfg.Subscriptions
	if subs == nil {
		d := DefaultSubscriptionsConfig()
		subs = &d
	}
	svc, err := mcpserver.New(mcpserver.Config{
		AgentID:                      cfg.AgentID,
		Store:                        store,
		Policy:                       provider,
		Logger:                       logger,
		StdioLevel:                   stdioLevel,
		MaxLevel:                     policy.LevelHolder,
		AllowNonLoopback:             transport.allowNonLoopback,
		AllowedHosts:                 allowedAuthorities,
		AllowedOrigins:               cfg.ResolveAllowedOrigins(),
		DisableSubscriptions:         !cfg.SubscriptionsEnabled(),
		SubscriptionMinInterval:      subs.MinInterval.Std(),
		MaxSubscriptionsPerPrincipal: subs.MaxSubscriptionsPerPrincipal,
		MaxSubscriptionsPerEndpoint:  subs.MaxSubscriptionsPerEndpoint,
		MaxSessions:                  subs.MaxSessions,
		IdleSessionTimeout:           subs.IdleTimeout.Std(),
		MaxSendBlock:                 subs.MaxSendBlock.Std(),
		NotifyWorkers:                subs.Workers,
	})
	if err != nil {
		releaseLock()
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	e := &Endpoint{
		cfg:            cfg,
		layout:         layout,
		logger:         logger,
		store:          store,
		svc:            svc,
		lockFile:       lockFile,
		ctx:            ctx,
		cancel:         cancel,
		done:           make(chan struct{}),
		now:            time.Now,
		startedAtFixed: startedAtFixed,
		reloadPolicy:   reloadPolicy,
		tls:            transport.tlsEnabled,
	}
	e.lastVer = store.Version()

	if !cfg.StdioOnly {
		ln, err := net.Listen("tcp", transport.normalizedListen)
		if err != nil {
			cancel()
			svc.Close()
			releaseLock()
			return nil, fmt.Errorf("listening on %s: %w", transport.normalizedListen, err)
		}
		if !transport.tlsEnabled {
			if err := mcpserver.VerifyLoopbackListenerAddr(ln.Addr()); err != nil {
				_ = ln.Close()
				cancel()
				svc.Close()
				releaseLock()
				return nil, err
			}
		}
		if transport.tlsConfig != nil {
			ln = tls.NewListener(ln, transport.tlsConfig)
		}
		e.httpLn = ln
		e.addr = ln.Addr().String()
		e.httpServer = &http.Server{
			Handler:                      svc.Handler(),
			ReadHeaderTimeout:            10 * time.Second,
			DisableGeneralOptionsHandler: cfg.IsRosterBackend(),
		}
	}

	// Verify any configured identity against the OS before advertising health.
	e.checkProcess(time.Now())

	if err := e.startSockets(); err != nil {
		e.closeListeners()
		cancel()
		svc.Close()
		releaseLock()
		return nil, err
	}
	if err := e.publishIdentity(); err != nil {
		e.closeListeners()
		cancel()
		svc.Close()
		_ = os.Remove(e.layout.IdentityFile)
		_ = os.Remove(e.layout.PidFile)
		_ = os.Remove(e.layout.PidStartFile)
		releaseLock()
		return nil, err
	}
	// Persist the initial state immediately rather than treating the startup
	// version as already written.
	e.persistState(cfg.PersistInterval.Std(), false)
	if e.httpServer != nil {
		go func() {
			if err := e.httpServer.Serve(e.httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				logger.Error("HTTP transport terminated", "error", err)
				e.normal.Store(false)
				e.cancel()
			}
		}()
	}
	go e.runLoop()
	keepMarker = true
	return e, nil
}

// persistedMatchesConfiguredIdentity reports whether persisted state belongs
// to the process identity named by the current configuration. State from a
// different configured process must not be restored, especially a terminal
// gone snapshot from a previous agent that happened to use the same id.
func persistedMatchesConfiguredIdentity(ps endpoint.PersistedState, configuredPID int, configuredStart string) bool {
	if configuredPID <= 0 {
		return true
	}
	if ps.PID != configuredPID {
		return false
	}
	if configuredStart != "" && ps.ExpectedStart != configuredStart {
		return false
	}
	return true
}

// Addr returns the bound HTTP address, or empty when HTTP is disabled.
func (e *Endpoint) Addr() string { return e.addr }

// TLSEnabled reports whether the endpoint serves HTTP over TLS.
func (e *Endpoint) TLSEnabled() bool { return e.tls }

// Store returns the underlying endpoint store (useful in tests).
func (e *Endpoint) Store() *endpoint.Store { return e.store }

// Service returns the MCP service for stdio serving in this process.
func (e *Endpoint) Service() *mcpserver.Service { return e.svc }

// ReloadPolicy reloads the configured policy source (token or roster file),
// for example on SIGHUP.
func (e *Endpoint) ReloadPolicy() error {
	if e == nil || e.reloadPolicy == nil {
		return nil
	}
	return e.reloadPolicy()
}

// RetentionExpired reports whether this endpoint exited because the agent-gone
// retention period elapsed.
func (e *Endpoint) RetentionExpired() bool { return e.retired.Load() }

// ServeStdio serves MCP over stdio using this endpoint's state.
func (e *Endpoint) ServeStdio(ctx context.Context) error {
	return e.svc.ServeStdio(ctx)
}

// Stop requests a normal shutdown (not a crash) and waits for cleanup. It is
// safe to call multiple times and concurrently with Wait.
func (e *Endpoint) Stop() {
	e.normal.Store(true)
	e.cancel()
}

// Wait blocks until the endpoint stops. It returns nil for retention or Stop
// shutdown and the context error for parent cancellation.
func (e *Endpoint) Wait() error {
	<-e.done
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.err
}

func (e *Endpoint) setErr(err error) {
	e.mu.Lock()
	e.err = err
	e.mu.Unlock()
}

func (e *Endpoint) startSockets() error {
	if e.cfg.AdapterSocket != "" {
		e.adapterSrv = adapter.NewServer(e.cfg.AdapterSocket, e, e.logger)
		if err := e.adapterSrv.Start(); err != nil {
			return fmt.Errorf("adapter socket: %w", err)
		}
	}
	if e.cfg.StatusSocket != "" {
		s, err := startStatusServer(e.cfg.StatusSocket, e.store, e.logger, e.cfg.IsRosterBackend())
		if err != nil {
			if e.adapterSrv != nil {
				_ = e.adapterSrv.Close()
			}
			return fmt.Errorf("status socket: %w", err)
		}
		e.statusSrv = s
	}
	return nil
}

func (e *Endpoint) publishIdentity() error {
	pid := os.Getpid()
	start, err := adapter.ProcessStartTime(pid)
	if err != nil || start == "" {
		if err == nil {
			err = errors.New("empty process start time")
		}
		return fmt.Errorf("publishing endpoint identity: %w", err)
	}
	if e.cfg.PidFile != "" {
		if err := writeFileAtomic(e.cfg.PidFile, []byte(strconv.Itoa(pid)+"\n"), 0o600); err != nil {
			return err
		}
		if err := writeFileAtomic(e.layout.PidStartFile, []byte(start+"\n"), 0o600); err != nil {
			return err
		}
	}
	identity := EndpointIdentity{
		AgentID: e.cfg.AgentID,
		PID:     pid,
		Start:   start,
		Address: e.addr,
	}
	data, err := json.MarshalIndent(identity, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic(e.layout.IdentityFile, data, 0o600)
}

func (e *Endpoint) closeListeners() {
	if e.httpLn != nil {
		_ = e.httpLn.Close()
	}
	// Close MCP sessions before shutting down the HTTP server so open SSE
	// streams end instead of holding Shutdown open until its timeout.
	if e.svc != nil {
		e.svc.Close()
	}
	if e.httpServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if err := e.httpServer.Shutdown(ctx); err != nil {
			_ = e.httpServer.Close()
		}
		cancel()
	}
	if e.adapterSrv != nil {
		_ = e.adapterSrv.Close()
	}
	if e.statusSrv != nil {
		e.statusSrv.Close()
	}
}

func (e *Endpoint) cleanup() {
	e.closeListeners()
	if e.cfg.PidFile != "" {
		_ = os.Remove(e.cfg.PidFile)
		_ = os.Remove(e.layout.PidStartFile)
	}
	_ = os.Remove(e.layout.IdentityFile)
	if e.lockFile != nil {
		_ = e.lockFile.Close()
		e.lockFile = nil
	}
	if e.cfg.IsRosterBackend() {
		_ = os.Remove(rosterMarkerPath(e.layout))
	}
}

func (e *Endpoint) runLoop() {
	defer close(e.done)
	defer e.cleanup()
	processInterval := e.cfg.ProcessCheckInterval.Std()
	if processInterval <= 0 {
		processInterval = 2 * time.Second
	}
	processTicker := time.NewTicker(processInterval)
	defer processTicker.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	retention := e.cfg.Retention.Std()
	persistInterval := e.cfg.PersistInterval.Std()
	if persistInterval <= 0 {
		persistInterval = 5 * time.Second
	}
	for {
		select {
		case <-e.ctx.Done():
			if !e.normal.Load() {
				e.setErr(e.ctx.Err())
			}
			e.persistState(persistInterval, true)
			return
		case now := <-processTicker.C:
			e.checkProcess(now)
		case now := <-tick.C:
			e.persistState(persistInterval, false)
			if gone, goneAt := e.store.IsGone(); gone {
				if now.Sub(goneAt) >= retention {
					if err := writeFileAtomic(e.layout.RetentionMarker, []byte(endpoint.FormatTime(now)+"\n"), 0o600); err != nil {
						e.logger.Warn("writing retention marker failed", "error", err)
					}
					e.retired.Store(true)
					e.logger.Info("retention elapsed after agent gone; endpoint exiting", "agent_id", e.cfg.AgentID, "gone_at", endpoint.FormatTime(goneAt))
					e.normal.Store(true)
					e.cancel()
					return
				}
			}
		}
	}
}

func (e *Endpoint) checkProcess(now time.Time) {
	pid, start := e.store.ProcessIdentity()
	if pid > 0 {
		obs, observedStart := adapter.CheckProcess(pid, start)
		e.store.ObserveProcess(obs, observedStart, now)
	}
	if e.store.AdapterConnected() {
		adapterPID := e.store.AdapterPID()
		if adapterPID > 0 && !adapter.PIDAlive(adapterPID) {
			e.store.SetAdapterDisconnected(now)
		}
	}
}

// persistState writes the persisted snapshot subject to a consistent minimum
// interval between successful writes. The first successful write happens
// immediately even if the startup version has not changed. A failed write is
// not recorded as persisted, so the next attempt retries immediately.
func (e *Endpoint) persistState(minInterval time.Duration, final bool) {
	if e.cfg.StateFile == "" {
		return
	}
	e.persistMu.Lock()
	defer e.persistMu.Unlock()
	ver := e.store.Version()
	e.mu.Lock()
	persisted := e.persisted
	lastVer := e.lastVer
	lastAt := e.lastAt
	e.mu.Unlock()
	now := e.now()
	if persisted {
		if ver == lastVer {
			return
		}
		if !lastAt.IsZero() && now.Sub(lastAt) < minInterval {
			return
		}
	}
	ps := e.store.ExportPersisted()
	data, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		e.logger.Warn("encoding persisted state failed", "error", err)
		return
	}
	if err := writeFileAtomic(e.cfg.StateFile, data, 0o600); err != nil {
		e.logger.Warn("persisting endpoint state failed", "error", err)
		return
	}
	e.mu.Lock()
	e.persisted = true
	e.lastVer = ver
	e.lastAt = now
	e.mu.Unlock()
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".state-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// --- adapter.MessageSink implementation ---

func (e *Endpoint) currentAdapter(peer adapter.Peer) bool {
	if peer.Generation != 0 {
		return peer.Generation == e.adapterGen
	}
	pid := e.store.AdapterPID()
	return pid == 0 || pid == peer.PID
}

// OnAdapterHello implements adapter.MessageSink.
func (e *Endpoint) OnAdapterHello(peer adapter.Peer, msg *adapter.Hello, at time.Time) error {
	e.adapterMu.Lock()
	defer e.adapterMu.Unlock()
	if msg.AgentStart != "" {
		if e.store.RedactionReject(msg.AgentStart) {
			return &adapter.RejectError{Rejected: []string{"hello.agent_start"}, Reason: "redaction"}
		}
		if !e.store.ValidStartToken(msg.AgentStart) {
			return &adapter.RejectError{Rejected: []string{"hello.agent_start"}, Reason: "invalid start token"}
		}
	}
	var helloStarted time.Time
	if msg.AgentStartedAt != "" {
		parsed, err := time.Parse(time.RFC3339, msg.AgentStartedAt)
		if err != nil {
			return &adapter.RejectError{Rejected: []string{"hello.agent_started_at"}, Reason: "must be an RFC3339 timestamp"}
		}
		helloStarted = parsed
	}
	curPID, curStart := e.store.ProcessIdentity()
	cfgPID := e.cfg.AgentPID
	monitoredPID, monitoredStart := curPID, curStart
	if monitoredPID == 0 && cfgPID > 0 {
		monitoredPID = cfgPID
		if monitoredStart == "" {
			monitoredStart = e.cfg.AgentStart
		}
	}
	reqPID, reqStart := msg.AgentPID, msg.AgentStart
	pid, start := monitoredPID, monitoredStart
	if reqPID > 0 {
		if cfgPID > 0 && reqPID != cfgPID {
			return &adapter.RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "agent_pid does not match registration"}
		}
		if monitoredPID > 0 && reqPID != monitoredPID {
			return &adapter.RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "agent_pid does not match monitored process"}
		}
		pid = reqPID
	} else if reqPID < 0 {
		return &adapter.RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "must not be negative"}
	}
	if gone, _ := e.store.IsGone(); gone {
		// The endpoint may have observed the agent's death during startup,
		// before the adapter connected. A terminal hello must present the
		// monitored identity so an unrelated adapter cannot become current and
		// inject late runtime metadata.
		if monitoredPID <= 0 {
			return &adapter.RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "no monitored process identity for terminal hello"}
		}
		if reqPID == 0 {
			return &adapter.RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "agent_pid is required after the agent is gone"}
		}
		if monitoredStart == "" || reqStart == "" {
			return &adapter.RejectError{Rejected: []string{"hello.agent_start"}, Reason: "agent_start is required after the agent is gone"}
		}
		if reqStart != monitoredStart {
			return &adapter.RejectError{Rejected: []string{"hello.agent_start"}, Reason: "agent_start does not match monitored process"}
		}
		if !helloStarted.IsZero() && e.startedAtFixed {
			existing := e.store.ProcessStartedAt()
			if existing.IsZero() || endpoint.FormatTime(existing) != endpoint.FormatTime(helloStarted) {
				return &adapter.RejectError{Rejected: []string{"hello.agent_started_at"}, Reason: "agent_started_at does not match monitored process"}
			}
		}
		e.store.SetAdapterHello(peer.PID, msg.Signals, at)
		e.adapterGen = peer.Generation
		return nil
	}
	if pid > 0 {
		obs, observed := adapter.CheckProcess(pid, "")
		if obs == endpoint.ProcessObservationGone {
			// The adapter declared an agent identity whose process is already
			// absent (or was observed gone while verifying it). The identity can
			// never be verified now, but confirmed absence must converge to gone
			// rather than leaving the endpoint at unknown forever. Record the
			// declared identity first so late exit metadata can still be matched.
			if curPID == pid && curStart != "" {
				if reqStart != "" && reqStart != curStart {
					return &adapter.RejectError{Rejected: []string{"hello.agent_start"}, Reason: "agent_start does not match monitored process"}
				}
			} else {
				token := reqStart
				if token == "" {
					token = observed
				}
				if curPID != pid || token != curStart {
					started := at
					if !helloStarted.IsZero() {
						started = helloStarted
					}
					e.store.SetProcess(pid, token, started)
					e.startedAtFixed = !helloStarted.IsZero()
				}
			}
			if !helloStarted.IsZero() {
				existing := e.store.ProcessStartedAt()
				if existing.IsZero() || endpoint.FormatTime(existing) != endpoint.FormatTime(helloStarted) {
					if e.startedAtFixed {
						return &adapter.RejectError{Rejected: []string{"hello.agent_started_at"}, Reason: "agent_started_at does not match monitored process"}
					}
					e.store.SetProcessStartedAt(helloStarted)
				}
				e.startedAtFixed = true
			}
			e.store.ObserveProcess(endpoint.ProcessObservationGone, observed, at)
			// Accept the hello so the adapter can deliver the exit metadata it
			// knows about; the store is already frozen in the gone state.
			e.store.SetAdapterHello(peer.PID, msg.Signals, at)
			e.adapterGen = peer.Generation
			return nil
		}
		if obs != endpoint.ProcessObservationAlive || observed == "" {
			return &adapter.RejectError{Rejected: []string{"hello.agent_pid"}, Reason: "cannot verify agent process identity"}
		}
		if reqStart != "" && reqStart != observed {
			return &adapter.RejectError{Rejected: []string{"hello.agent_start"}, Reason: "agent_start does not match process"}
		}
		if start != "" && start != observed {
			return &adapter.RejectError{Rejected: []string{"hello.agent_start"}, Reason: "agent_start does not match monitored process"}
		}
		identityChanged := curPID != pid || curStart != observed
		if identityChanged {
			started := at
			if !helloStarted.IsZero() {
				started = helloStarted
			}
			e.store.SetProcess(pid, observed, started)
			e.startedAtFixed = !helloStarted.IsZero()
		} else if !helloStarted.IsZero() {
			existing := e.store.ProcessStartedAt()
			if existing.IsZero() || endpoint.FormatTime(existing) != endpoint.FormatTime(helloStarted) {
				if e.startedAtFixed {
					return &adapter.RejectError{Rejected: []string{"hello.agent_started_at"}, Reason: "agent_started_at does not match monitored process"}
				}
				e.store.SetProcessStartedAt(helloStarted)
			}
			e.startedAtFixed = true
		}
		e.store.ObserveProcess(endpoint.ProcessObservationAlive, observed, at)
	} else {
		// No verified identity yet: a hello may still declare an adapter but
		// cannot make the agent healthy.
		if reqStart != "" && start != "" && reqStart != start {
			return &adapter.RejectError{Rejected: []string{"hello.agent_start"}, Reason: "agent_start does not match monitored process"}
		}
	}
	e.store.SetAdapterHello(peer.PID, msg.Signals, at)
	e.adapterGen = peer.Generation
	return nil
}

// OnAdapterHeartbeat implements adapter.MessageSink.
func (e *Endpoint) OnAdapterHeartbeat(peer adapter.Peer, msg *adapter.Heartbeat, at time.Time) error {
	e.adapterMu.Lock()
	defer e.adapterMu.Unlock()
	if !e.currentAdapter(peer) {
		return errors.New("stale adapter connection")
	}
	var lastOut, lastCPU time.Time
	if msg.LastOutputAt != "" {
		if t, err := time.Parse(time.RFC3339, msg.LastOutputAt); err == nil {
			lastOut = t
		}
	}
	if msg.LastCPUChangeAt != "" {
		if t, err := time.Parse(time.RFC3339, msg.LastCPUChangeAt); err == nil {
			lastCPU = t
		}
	}
	e.store.Heartbeat(endpoint.Heartbeat{
		At:              at,
		State:           msg.State,
		LastOutputAt:    lastOut,
		LastCPUChangeAt: lastCPU,
	})
	return nil
}

// OnAdapterProgress implements adapter.MessageSink.
func (e *Endpoint) OnAdapterProgress(peer adapter.Peer, msg *adapter.Progress, at time.Time) error {
	e.adapterMu.Lock()
	defer e.adapterMu.Unlock()
	if !e.currentAdapter(peer) {
		return errors.New("stale adapter connection")
	}
	p := endpoint.Progress{Phase: msg.Phase}
	if msg.Step != nil {
		v := *msg.Step
		p.Step = &v
	}
	if msg.StepsTotal != nil {
		v := *msg.StepsTotal
		p.StepsTotal = &v
	}
	if rejected := e.store.SetProgressFromAdapterChecked(p, at); len(rejected) > 0 {
		return &adapter.RejectError{Rejected: rejected, Reason: "redaction"}
	}
	return nil
}

// OnAdapterRuntime implements adapter.MessageSink. Runtime identity fields
// must agree with the verified process identity; they are never allowed to
// overwrite it.
func (e *Endpoint) OnAdapterRuntime(peer adapter.Peer, msg *adapter.Runtime, at time.Time) error {
	e.adapterMu.Lock()
	defer e.adapterMu.Unlock()
	if !e.currentAdapter(peer) {
		return errors.New("stale adapter connection")
	}
	pid, _ := e.store.ProcessIdentity()
	startedAt := e.store.ProcessStartedAt()
	if msg.PID != 0 {
		if pid <= 0 || msg.PID != pid {
			return &adapter.RejectError{Rejected: []string{"runtime.pid"}, Reason: "does not match verified process identity"}
		}
	}
	if msg.StartedAt != "" {
		if startedAt.IsZero() || msg.StartedAt != endpoint.FormatTime(startedAt) {
			return &adapter.RejectError{Rejected: []string{"runtime.started_at"}, Reason: "does not match verified process identity"}
		}
	}
	rt, redactionRejected := e.store.RedactRuntimeForIngestion(endpoint.Runtime{
		Harness:        msg.Harness,
		HarnessVersion: msg.HarnessVersion,
		Model:          msg.Model,
		Host:           msg.Host,
		PID:            msg.PID,
		StartedAt:      msg.StartedAt,
		RSSBytes:       msg.RSSBytes,
		ExitCode:       msg.ExitCode,
		Signal:         msg.Signal,
	})
	if rejected := e.store.SetRuntimeInfoChecked(rt); rejected != "" {
		return &adapter.RejectError{Rejected: []string{rejected}, Reason: "does not match recorded exit metadata"}
	}
	if len(redactionRejected) > 0 {
		return &adapter.RejectError{Rejected: redactionRejected, Reason: "redaction"}
	}
	return nil
}

// OnAdapterSummary implements adapter.MessageSink. The summary is redacted at
// ingestion and stored in memory in the sensitive block.
func (e *Endpoint) OnAdapterSummary(peer adapter.Peer, msg *adapter.Summary, at time.Time) error {
	e.adapterMu.Lock()
	defer e.adapterMu.Unlock()
	if !e.currentAdapter(peer) {
		return errors.New("stale adapter connection")
	}
	switch e.store.SetConversationSummary(msg.Text) {
	case endpoint.IngestRedactionRejected:
		return &adapter.RejectError{Rejected: []string{"sensitive.conversation_summary"}, Reason: "redaction"}
	case endpoint.IngestGone:
		return nil
	}
	return nil
}

// OnAdapterWorkItems implements adapter.MessageSink. The whole list is
// rejected if any item matches a detector.
func (e *Endpoint) OnAdapterWorkItems(peer adapter.Peer, msg *adapter.WorkItems, at time.Time) error {
	e.adapterMu.Lock()
	defer e.adapterMu.Unlock()
	if !e.currentAdapter(peer) {
		return errors.New("stale adapter connection")
	}
	switch e.store.SetWorkItems(msg.Items) {
	case endpoint.IngestRedactionRejected:
		return &adapter.RejectError{Rejected: []string{"sensitive.work_items"}, Reason: "redaction"}
	case endpoint.IngestGone:
		return nil
	}
	return nil
}

// OnAdapterOperator implements adapter.MessageSink. The operator field is
// redacted at ingestion and stored in memory in the sensitive block.
func (e *Endpoint) OnAdapterOperator(peer adapter.Peer, msg *adapter.Operator, at time.Time) error {
	e.adapterMu.Lock()
	defer e.adapterMu.Unlock()
	if !e.currentAdapter(peer) {
		return errors.New("stale adapter connection")
	}
	switch e.store.SetOperator(msg.Name) {
	case endpoint.IngestRedactionRejected:
		return &adapter.RejectError{Rejected: []string{"sensitive.operator"}, Reason: "redaction"}
	case endpoint.IngestGone:
		return nil
	}
	return nil
}

// OnAdapterDisconnect implements adapter.MessageSink. Connection generation,
// not PID, identifies which connection disconnected.
func (e *Endpoint) OnAdapterDisconnect(peer adapter.Peer) {
	e.adapterMu.Lock()
	defer e.adapterMu.Unlock()
	if peer.Generation != 0 {
		if peer.Generation != e.adapterGen {
			return
		}
	} else if e.store.AdapterPID() != peer.PID {
		return
	}
	e.adapterGen = 0
	e.store.SetAdapterDisconnected(time.Now())
}

// Run starts an endpoint and blocks until it exits, serving stdio too when the
// config has StdioOnly set. It returns nil on normal stop/retention exit.
func Run(ctx context.Context, cfg Config, logger *slog.Logger) error {
	ep, err := Start(ctx, cfg, logger)
	if err != nil {
		return err
	}
	if cfg.StdioOnly {
		stdioCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		stdioErr := make(chan error, 1)
		go func() {
			stdioErr <- ep.ServeStdio(stdioCtx)
		}()
		select {
		case err := <-stdioErr:
			ep.Stop()
			waitErr := ep.Wait()
			if waitErr != nil && !errors.Is(waitErr, context.Canceled) {
				return waitErr
			}
			if err != nil && !errors.Is(err, context.Canceled) {
				return err
			}
			return nil
		case <-ep.done:
			cancel()
			return ep.Wait()
		}
	}
	return ep.Wait()
}
