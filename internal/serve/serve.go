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

	store       *endpoint.Store
	svc         *mcpserver.Service
	httpServer  *http.Server
	httpLn      net.Listener
	adapterSrv  *adapter.Server
	observerSrv *observerControlServer
	statusSrv   *statusServer
	lockFile    *os.File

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

	ingest       *adapter.Ingest
	reloadPolicy func() error

	// checkProcessSample is an optional test hook replacing adapter.CheckProcess.
	checkProcessSample func(pid int, expectedStart string) (endpoint.ProcessObservation, string)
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
	if err := validateRosterBackendConfig(cfg); err != nil {
		return nil, err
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
	configuredHost, _ := os.Hostname()
	store := endpoint.NewStore(endpoint.Config{
		AgentID:         cfg.AgentID,
		StaleAfter:      cfg.StaleAfter.Std(),
		LostAfter:       cfg.LostAfter.Std(),
		HangAfter:       cfg.HangAfter.Std(),
		ToolHangAfter:   cfg.ToolHangAfter.Std(),
		AdapterTracking: true,
		Redactor:        redactor,
		Harness:         cfg.Harness,
		Host:            configuredHost,
		Retention:       cfg.Retention.Std(),
		ObserverGrace:   cfg.ObserverGrace.Std(),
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
			ForkStateFile:        RosterStateFile(cfg.RuntimeDir, cfg.AgentID),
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
					// The allowed hosts list is captured once at startup;
					// later roster listen changes require a restart.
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
	if configuredHost != "" {
		store.SetRuntimeInfo(endpoint.Runtime{Host: configuredHost})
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
		cfg:          cfg,
		layout:       layout,
		logger:       logger,
		store:        store,
		svc:          svc,
		lockFile:     lockFile,
		ctx:          ctx,
		cancel:       cancel,
		done:         make(chan struct{}),
		now:          time.Now,
		ingest:       adapter.NewIngest(adapter.IngestConfig{Store: store, AgentPID: cfg.AgentPID, AgentStart: cfg.AgentStart, StartedAtFixed: startedAtFixed, ReattachOnGone: cfg.ReattachOnGone, ObserverGrace: cfg.ObserverGrace.Std()}),
		reloadPolicy: reloadPolicy,
		tls:          transport.tlsEnabled,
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
	closeStarted := func() {
		if e.adapterSrv != nil {
			_ = e.adapterSrv.Close()
			e.adapterSrv = nil
		}
		if e.observerSrv != nil {
			_ = e.observerSrv.Close()
			e.observerSrv = nil
		}
	}
	if e.cfg.AdapterSocket != "" {
		e.adapterSrv = adapter.NewServer(e.cfg.AdapterSocket, e, e.logger)
		if err := e.adapterSrv.Start(); err != nil {
			return fmt.Errorf("adapter socket: %w", err)
		}
	}
	if e.cfg.ObserverSocket != "" {
		s, err := startObserverControlServer(e.cfg.ObserverSocket, e.cfg.AgentID, e.store, e.logger, e.cfg.observerPeerCredentials)
		if err != nil {
			if e.cfg.ObserverSocketRequired {
				closeStarted()
				return fmt.Errorf("observer control socket: %w", err)
			}
			if e.logger != nil {
				e.logger.Warn("observer control socket unavailable; continuing without it", "path", e.cfg.ObserverSocket, "error", err)
			}
		} else {
			e.observerSrv = s
		}
	}
	if e.cfg.StatusSocket != "" {
		s, err := startStatusServer(e.cfg.StatusSocket, e.store, e.logger, e.cfg.IsRosterBackend())
		if err != nil {
			closeStarted()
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
		if err := e.adapterSrv.Close(); err != nil && e.logger != nil {
			e.logger.Warn("closing adapter socket failed", "error", err)
		}
	}
	if e.observerSrv != nil {
		if err := e.observerSrv.Close(); err != nil && e.logger != nil {
			e.logger.Warn("closing observer control socket failed", "error", err)
		}
	}
	if e.statusSrv != nil {
		if err := e.statusSrv.Close(); err != nil && e.logger != nil {
			e.logger.Warn("closing status socket failed", "error", err)
		}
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
			goneBefore, _ := e.store.IsGone()
			e.ingest.CheckObserverGrace(now)
			if goneAfter, _ := e.store.IsGone(); !goneBefore && goneAfter {
				e.persistState(0, false)
			}
			e.persistState(persistInterval, false)
			if goneAt, expired := e.store.ExpireRetention(now); expired {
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

func (e *Endpoint) checkProcess(now time.Time) {
	goneBefore, _ := e.store.IsGone()
	pid, start := e.store.ProcessIdentity()
	if pid > 0 {
		check := e.checkProcessSample
		if check == nil {
			check = adapter.CheckProcess
		}
		obs, observedStart := check(pid, start)
		e.store.ObserveProcessForIdentity(pid, start, obs, observedStart, now)
	}
	if e.store.AdapterConnected() && !e.store.ExternalSupervision() {
		// External supervision enters observer-down grace from the adapter
		// connection's EOF handler so the last published state is frozen before
		// adapterAlive is cleared. Marking it disconnected here would recompute
		// availability as unobserved and lose that state.
		adapterPID := e.store.AdapterPID()
		if adapterPID > 0 && !adapter.PIDAlive(adapterPID) {
			e.store.SetAdapterDisconnected(now)
		}
	}
	if goneAfter, _ := e.store.IsGone(); !goneBefore && goneAfter {
		e.persistState(0, false)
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
//
// The endpoint delegates adapter ingestion to the shared adapter.Ingest
// validator so adapter-check produces the same verdict as the real path.

// OnAdapterHello implements adapter.MessageSink. Identity binds, re-attaches
// and gone transitions force an immediate state write rather than waiting for
// the periodic persist interval.
func (e *Endpoint) OnAdapterHello(peer adapter.Peer, msg *adapter.Hello, at time.Time) error {
	beforePID, beforeStart := e.store.ProcessIdentity()
	goneBefore, _ := e.store.IsGone()
	if err := e.ingest.OnAdapterHello(peer, msg, at); err != nil {
		return err
	}
	afterPID, afterStart := e.store.ProcessIdentity()
	goneAfter, _ := e.store.IsGone()
	if beforePID != afterPID || beforeStart != afterStart || goneBefore != goneAfter {
		e.persistState(0, false)
	}
	return nil
}

// OnAdapterHeartbeat implements adapter.MessageSink.
func (e *Endpoint) OnAdapterHeartbeat(peer adapter.Peer, msg *adapter.Heartbeat, at time.Time) error {
	return e.ingest.OnAdapterHeartbeat(peer, msg, at)
}

// OnAdapterProgress implements adapter.MessageSink.
func (e *Endpoint) OnAdapterProgress(peer adapter.Peer, msg *adapter.Progress, at time.Time) error {
	return e.ingest.OnAdapterProgress(peer, msg, at)
}

// OnAdapterRuntime implements adapter.MessageSink.
func (e *Endpoint) OnAdapterRuntime(peer adapter.Peer, msg *adapter.Runtime, at time.Time) error {
	goneBefore, _ := e.store.IsGone()
	err := e.ingest.OnAdapterRuntime(peer, msg, at)
	if goneAfter, _ := e.store.IsGone(); !goneBefore && goneAfter {
		e.persistState(0, false)
	}
	return err
}

// OnAdapterSummary implements adapter.MessageSink.
func (e *Endpoint) OnAdapterSummary(peer adapter.Peer, msg *adapter.Summary, at time.Time) error {
	return e.ingest.OnAdapterSummary(peer, msg, at)
}

// OnAdapterWorkItems implements adapter.MessageSink.
func (e *Endpoint) OnAdapterWorkItems(peer adapter.Peer, msg *adapter.WorkItems, at time.Time) error {
	return e.ingest.OnAdapterWorkItems(peer, msg, at)
}

// OnAdapterOperator implements adapter.MessageSink.
func (e *Endpoint) OnAdapterOperator(peer adapter.Peer, msg *adapter.Operator, at time.Time) error {
	return e.ingest.OnAdapterOperator(peer, msg, at)
}

// OnAdapterDisconnect implements adapter.MessageSink.
func (e *Endpoint) OnAdapterDisconnect(peer adapter.Peer) {
	goneBefore, _ := e.store.IsGone()
	e.ingest.OnAdapterDisconnect(peer)
	if goneAfter, _ := e.store.IsGone(); !goneBefore && goneAfter {
		e.persistState(0, false)
	}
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
